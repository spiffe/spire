package sqlstorev2

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/server/datastore/sqlcommon"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// PluginName is the catalog name of the GORM v2 SQL datastore.
const PluginName = "sql_v2"

// Plugin is a SQL datastore backed by GORM v2. It holds a read-write
// connection and, when ro_connection_string is set, a read-only one.
type Plugin struct {
	log logrus.FieldLogger

	// dialectFor selects the dialect for a database type. Tests replace it
	// to inject connection failures.
	dialectFor func(databaseType string, log logrus.FieldLogger) (dialect, error)

	mu   sync.Mutex
	db   *sqlDB
	roDb *sqlDB

	// useServerTimestamps rounds the timestamps GORM writes to the nearest
	// second, matching the precision some databases store, so tests get
	// deterministic timestamp data.
	useServerTimestamps bool

	now func() time.Time

	registrationEntryChanges changeTracker
	attestedNodeChanges      changeTracker

	eventTimeout         time.Duration
	pruneEventsOlderThan time.Duration
	stopPruner           func()
}

type sqlDB struct {
	*gorm.DB
	raw              *sql.DB
	databaseType     string
	connectionString string
	supportsCTE      bool
	dialect          dialect

	// opMu serializes write transactions on SQLite, which allows a single
	// writer at a time. It is shared by every sqlDB reusing the same pool.
	opMu *sync.Mutex
}

// New returns an unconfigured Plugin. Configure must be called before use.
func New(log logrus.FieldLogger) *Plugin {
	return &Plugin{
		log:          log,
		dialectFor:   newDialect,
		now:          time.Now,
		eventTimeout: defaultEventTimeout,
	}
}

// Close closes the read-write and read-only connections if open. It is safe
// to call multiple times.
func (ds *Plugin) Close() error {
	ds.stopEventPruner()

	ds.mu.Lock()
	defer ds.mu.Unlock()

	var errs error
	if ds.db != nil {
		errs = errors.Join(errs, ds.db.raw.Close())
		ds.db = nil
	}
	if ds.roDb != nil {
		errs = errors.Join(errs, ds.roDb.raw.Close())
		ds.roDb = nil
	}
	return errs
}

// RawScan runs a raw query on the read-write connection and scans the result
// into dest. It holds ds.mu for the whole query so a concurrent Configure or
// Close cannot swap or close the connection mid-scan. It is intended for
// tests, so blocking a reconfigure for the duration is acceptable.
func (ds *Plugin) RawScan(dest any, query string) error {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.db == nil {
		return sqlcommon.NewSQLError("datastore is not configured")
	}
	return ds.db.Raw(query).Scan(dest).Error
}

// RawExec runs a raw statement against the underlying *sql.DB.
// Test-support escape hatch for the shared sqltest suite.
func (ds *Plugin) RawExec(query string, args ...any) error {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.db == nil {
		return sqlcommon.NewSQLError("datastore is not configured")
	}
	_, err := ds.db.raw.Exec(query, args...)
	return err
}

// DatabaseType returns the configured database type (e.g. "sqlite3",
// "postgres", "mysql"), or "" when the datastore is not configured.
func (ds *Plugin) DatabaseType() string {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.db == nil {
		return ""
	}
	return ds.db.databaseType
}

// Rebind rewrites "?" placeholders to the configured dialect's positional
// placeholder form, for queries passed to RawExec, which runs on the bare
// sql.DB. Queries issued through gorm are rebound by gorm itself.
// Test-support escape hatch for the shared sqltest suite.
func (ds *Plugin) Rebind(query string) string {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.db == nil {
		return ""
	}
	return maybeRebind(ds.db.databaseType, query)
}

// SetUseServerTimestamps makes GORM's clock round timestamps to the second, so
// stored timestamps compare equal across databases that keep less precision.
// It is only intended for tests and must be called before Configure.
func (ds *Plugin) SetUseServerTimestamps(useServerTimestamps bool) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.useServerTimestamps = useServerTimestamps
}

// Configure parses the HCL config, validates it, and opens the connection(s).
func (ds *Plugin) Configure(ctx context.Context, hclConfiguration string) error {
	return ds.ConfigureFormat(ctx, hclConfiguration, catalog.ConfigFormatHCL)
}

// ConfigureFormat is Configure for a configuration in the given format.
func (ds *Plugin) ConfigureFormat(ctx context.Context, configuration string, format catalog.ConfigFormat) error {
	config, err := sqlcommon.BuildConfig(configuration, format)
	if err != nil {
		return err
	}
	if err := sqlcommon.ConfigValidate(config); err != nil {
		return err
	}

	ds.registrationEntryChanges.mu.Lock()
	defer ds.registrationEntryChanges.mu.Unlock()
	ds.attestedNodeChanges.mu.Lock()
	defer ds.attestedNodeChanges.mu.Unlock()

	if err := ds.openConnections(ctx, config); err != nil {
		return err
	}
	ds.registrationEntryChanges.reset()
	ds.attestedNodeChanges.reset()
	ds.startEventPruner()
	return nil
}

// Validate checks the configuration without connecting.
func (ds *Plugin) Validate(_ context.Context, _ catalog.CoreConfig, configuration string, format catalog.ConfigFormat) (*configv1.ValidateResponse, error) {
	config, err := sqlcommon.BuildConfig(configuration, format)
	if err == nil {
		err = sqlcommon.ConfigValidate(config)
	}
	if err == nil {
		err = validatePostgresConfig(config)
	}
	if err != nil {
		return &configv1.ValidateResponse{Notes: []string{err.Error()}}, err
	}
	return &configv1.ValidateResponse{Valid: true}, nil
}

// openConnections prepares the read-write and, when configured, read-only
// connections for config, and swaps them in only once both succeed, so a
// failed Configure leaves the current connections untouched.
func (ds *Plugin) openConnections(ctx context.Context, config *sqlcommon.Configuration) error {
	ds.mu.Lock()
	defer ds.mu.Unlock()

	db, err := ds.prepareConnection(ctx, config, ds.db, false)
	if err != nil {
		return err
	}

	var roDb *sqlDB
	if config.RoConnectionString != "" {
		roDb, err = ds.prepareConnection(ctx, config, ds.roDb, true)
		if err != nil {
			ds.closeUnlessReused(db, ds.db)
			return err
		}
	}

	ds.closeUnlessReused(ds.db, db)
	ds.closeUnlessReused(ds.roDb, roDb)
	ds.db = db
	ds.roDb = roDb
	return nil
}

// prepareConnection returns the connection to use for config. When neither
// the connection string nor the database type differs from current, it
// reuses current's pool with the configured log_sql setting applied;
// otherwise it opens a new pool. It does not modify current.
func (ds *Plugin) prepareConnection(ctx context.Context, config *sqlcommon.Configuration, current *sqlDB, isReadOnly bool) (*sqlDB, error) {
	connectionString := sqlcommon.GetConnectionString(config, isReadOnly)

	if current != nil && current.connectionString == connectionString &&
		current.databaseType == config.DBTypeConfig.DatabaseType {
		reused := *current
		reused.DB = withSQLLogging(current.DB, config.LogSQL, ds.log)
		return &reused, nil
	}

	var connMaxLifetime time.Duration
	if config.ConnMaxLifetime != nil {
		d, err := time.ParseDuration(*config.ConnMaxLifetime)
		if err != nil {
			return nil, fmt.Errorf("failed to parse conn_max_lifetime %q: %w", *config.ConnMaxLifetime, err)
		}
		connMaxLifetime = d
	}

	dia, err := ds.dialectFor(config.DBTypeConfig.DatabaseType, ds.log)
	if err != nil {
		return nil, err
	}

	gdb, version, supportsCTE, err := dia.connect(ctx, config, isReadOnly)
	if err != nil {
		return nil, sqlcommon.NewWrappedSQLError(err)
	}

	raw, err := gdb.DB()
	if err != nil {
		return nil, sqlcommon.NewWrappedSQLError(err)
	}

	if err := setupJoinTables(gdb); err != nil {
		return nil, errors.Join(sqlcommon.NewWrappedSQLError(err), raw.Close())
	}

	const maxOpenConns = 100
	raw.SetMaxOpenConns(maxOpenConns)
	if config.MaxOpenConns != nil {
		raw.SetMaxOpenConns(*config.MaxOpenConns)
	}
	const maxIdleConns = 100
	raw.SetMaxIdleConns(maxIdleConns)
	if config.MaxIdleConns != nil {
		raw.SetMaxIdleConns(*config.MaxIdleConns)
	}
	const connMaxIdleTime = time.Second * 30
	raw.SetConnMaxIdleTime(connMaxIdleTime)
	if config.ConnMaxLifetime != nil {
		raw.SetConnMaxLifetime(connMaxLifetime)
	}

	if ds.useServerTimestamps {
		gdb.Config.NowFunc = func() time.Time {
			return time.Now().Round(time.Second)
		}
	}

	gdb = withSQLLogging(gdb, config.LogSQL, ds.log)

	// The read-only connection points at the same schema and must not
	// attempt DDL, so only the read-write connection is migrated.
	if !isReadOnly {
		if err := migrateDB(gdb.WithContext(ctx), config.DBTypeConfig.DatabaseType, config.DisableMigration, ds.log); err != nil {
			return nil, errors.Join(err, raw.Close())
		}
	}

	ds.log.WithFields(logrus.Fields{
		telemetry.Type:     config.DBTypeConfig.DatabaseType,
		telemetry.Version:  version,
		telemetry.ReadOnly: isReadOnly,
	}).Info("Connected to SQL database")

	return &sqlDB{
		DB:               gdb,
		raw:              raw,
		databaseType:     config.DBTypeConfig.DatabaseType,
		dialect:          dia,
		connectionString: connectionString,
		supportsCTE:      supportsCTE,
		opMu:             new(sync.Mutex),
	}, nil
}

// closeUnlessReused closes db's pool unless other shares it. A close failure
// is logged rather than returned, since the connections that replace db are
// already in effect.
func (ds *Plugin) closeUnlessReused(db, other *sqlDB) {
	if db == nil || (other != nil && other.raw == db.raw) {
		return
	}
	if err := db.raw.Close(); err != nil {
		ds.log.WithError(err).Warn("Failed to close SQL database connection")
	}
}

func newDialect(databaseType string, log logrus.FieldLogger) (dialect, error) {
	switch {
	case sqlcommon.IsSQLiteDbType(databaseType):
		return sqliteDB{log: log}, nil
	case sqlcommon.IsPostgresDbType(databaseType):
		return postgresDB{}, nil
	case sqlcommon.IsMySQLDbType(databaseType):
		return mysqlDB{log: log}, nil
	default:
		return nil, sqlcommon.NewSQLError("unsupported database_type: %s", databaseType)
	}
}

// gormConfig is the config every dialect opens its connection with. SQL
// logging starts disabled so the connection probes run during connect are
// not logged; withSQLLogging applies log_sql once the connection is set up.
// Foreign keys are not created because gorm v1 created none, and the schema
// must match the one it left behind.
func gormConfig() *gorm.Config {
	return &gorm.Config{
		Logger:                                   gormlogger.Discard,
		DisableForeignKeyConstraintWhenMigrating: true,
		// gorm caches prepared statements without limit by default.
		PrepareStmtMaxSize: 100,
	}
}

// withSQLLogging returns a handle on db's connection pool that logs SQL
// statements through log, with a subsystem_name=gorm field, when logSQL is
// true, and discards them otherwise.
func withSQLLogging(db *gorm.DB, logSQL bool, log logrus.FieldLogger) *gorm.DB {
	lg := gormlogger.Discard
	if logSQL {
		lg = newLogrusGormLogger(log.WithField(telemetry.SubsystemName, "gorm"))
	}
	return db.Session(&gorm.Session{NewDB: true, Logger: lg})
}

// closeOnError closes db's connection pool and returns err joined with any
// error from closing. Dialects call it when connect fails after the pool is
// open.
func closeOnError(db *gorm.DB, err error) error {
	raw, rawErr := db.DB()
	if rawErr != nil {
		return errors.Join(err, rawErr)
	}
	return errors.Join(err, raw.Close())
}

// queryVersion runs the dialect version query on the raw *sql.DB.
func queryVersion(ctx context.Context, db *gorm.DB, query string) (string, error) {
	raw, err := db.DB()
	if err != nil {
		return "", err
	}
	var version string
	if err := raw.QueryRowContext(ctx, query).Scan(&version); err != nil {
		return "", err
	}
	return version, nil
}

// logrusGormLogger implements gorm.io/gorm/logger.Interface on top of logrus.
// SQL statements (Trace) and informational messages are logged at Debug;
// warnings and errors keep their level.
type logrusGormLogger struct {
	log logrus.FieldLogger
}

func newLogrusGormLogger(log logrus.FieldLogger) gormlogger.Interface {
	return logrusGormLogger{log: log}
}

func (l logrusGormLogger) LogMode(gormlogger.LogLevel) gormlogger.Interface { return l }

func (l logrusGormLogger) Info(_ context.Context, msg string, data ...any) {
	l.log.Debugf(msg, data...)
}

func (l logrusGormLogger) Warn(_ context.Context, msg string, data ...any) {
	l.log.Warnf(msg, data...)
}

func (l logrusGormLogger) Error(_ context.Context, msg string, data ...any) {
	l.log.Errorf(msg, data...)
}

func (l logrusGormLogger) Trace(_ context.Context, _ time.Time, fc func() (string, int64), err error) {
	sql, rows := fc()
	entry := l.log.WithField("rows", rows)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		entry.WithError(err).Debug(sql)
		return
	}
	entry.Debug(sql)
}

// maybeRebind rewrites "?" placeholders to PostgreSQL's positional form when
// dbType is a PostgreSQL variant, and returns query unchanged otherwise.
func maybeRebind(dbType, query string) string {
	if sqlcommon.IsPostgresDbType(dbType) {
		return bindVarsFn(func(n int) string {
			return "$" + strconv.Itoa(n)
		}, query)
	}
	return query
}

// bindVarsFn replaces each "?" in query with the placeholder fn returns for
// its 1-based position.
func bindVarsFn(fn func(int) string, query string) string {
	var buf strings.Builder
	var n int
	for i := strings.Index(query, "?"); i != -1; i = strings.Index(query, "?") {
		n++
		buf.WriteString(query[:i])
		buf.WriteString(fn(n))
		query = query[i+1:]
	}
	buf.WriteString(query)
	return buf.String()
}
