package sqlstorev2

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/spiffe/spire/pkg/server/datastore/sqlcommon"
	"github.com/spiffe/spire/pkg/server/datastore/sqldriver/awsrds"
	"github.com/spiffe/spire/pkg/server/datastore/sqldriver/azurerds"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type postgresDB struct{}

func (p postgresDB) connect(ctx context.Context, cfg *sqlcommon.Configuration, isReadOnly bool) (db *gorm.DB, version string, supportsCTE bool, err error) {
	if cfg.DBTypeConfig == nil {
		return nil, "", false, errors.New("missing datastore configuration")
	}

	switch {
	case cfg.DBTypeConfig.AWSPostgres != nil:
		dsn, err := sqlcommon.BuildAWSPostgresDSN(cfg, isReadOnly)
		if err != nil {
			return nil, "", false, err
		}
		db, err = openSQLDriver(awsrds.PostgresDriverName, dsn, newPostgresDialector)
		if err != nil {
			return nil, "", false, err
		}
	case cfg.DBTypeConfig.AzurePostgres != nil:
		dsn, err := sqlcommon.BuildAzurePostgresDSN(cfg, isReadOnly)
		if err != nil {
			return nil, "", false, err
		}
		db, err = openSQLDriver(azurerds.PostgresDriverName, dsn, newPostgresDialector)
		if err != nil {
			return nil, "", false, err
		}
	default:
		connConfig, err := postgresConnConfig(cfg, isReadOnly)
		if err != nil {
			return nil, "", false, err
		}
		sqlDB := stdlib.OpenDB(*connConfig)
		db, err = gorm.Open(newPostgresDialector(sqlDB), gormConfig())
		if err != nil {
			return nil, "", false, errors.Join(err, sqlDB.Close())
		}
	}

	version, err = queryVersion(ctx, db, sqlcommon.PostgresVersionQuery)
	if err != nil {
		return nil, "", false, closeOnError(db, err)
	}

	// Supported versions of PostgreSQL all support CTE.
	return db, version, true, nil
}

func (p postgresDB) isConstraintViolation(err error) bool {
	return sqlcommon.IsPostgresConstraintViolation(err)
}

func newPostgresDialector(conn *sql.DB) gorm.Dialector {
	return postgres.New(postgres.Config{Conn: conn})
}

func postgresConnConfig(cfg *sqlcommon.Configuration, isReadOnly bool) (*pgx.ConnConfig, error) {
	return parsePostgresConfig(withTLSRequiredByDefault(withDescribeExecMode(sqlcommon.GetConnectionString(cfg, isReadOnly))))
}

// validatePostgresConfig parses the connection strings of a PostgreSQL
// database_type as connect does, without connecting.
func validatePostgresConfig(cfg *sqlcommon.Configuration) error {
	if cfg.DBTypeConfig.DatabaseType != sqlcommon.PostgreSQL {
		return nil
	}
	if _, err := postgresConnConfig(cfg, false); err != nil {
		return err
	}
	if cfg.RoConnectionString == "" {
		return nil
	}
	_, err := postgresConnConfig(cfg, true)
	return err
}

// withTLSRequiredByDefault sets sslmode=require unless dsn or PGSSLMODE sets
// sslmode. lib/pq, the driver of the sql plugin, requires TLS by default;
// pgx falls back to plaintext.
func withTLSRequiredByDefault(dsn string) string {
	if os.Getenv("PGSSLMODE") != "" {
		return dsn
	}
	if !isPostgresURL(dsn) {
		// A later sslmode in dsn overrides this one.
		return "sslmode=require " + dsn
	}
	query, hasQuery := urlQuery(dsn)
	for pair := range strings.SplitSeq(query, "&") {
		key, _, _ := strings.Cut(pair, "=")
		if key, err := url.QueryUnescape(key); err == nil && (key == "sslmode" || key == "ssl") {
			return dsn
		}
	}
	switch {
	case !hasQuery:
		return dsn + "?sslmode=require"
	case query == "" || strings.HasSuffix(query, "&"):
		return dsn + "sslmode=require"
	default:
		return dsn + "&sslmode=require"
	}
}

// urlQuery returns the query of a postgres URL, found as pgx finds it: after
// the userinfo, which ends at the first '@' before any '/'.
func urlQuery(dsn string) (string, bool) {
	_, rest, _ := strings.Cut(dsn, "://")
	if i := strings.IndexAny(rest, "@/"); i >= 0 && rest[i] == '@' {
		rest = rest[i+1:]
	}
	_, query, ok := strings.Cut(rest, "?")
	return query, ok
}

// parsePostgresConfig parses dsn with pgx. As lib/pq does,
// fallback_application_name, which PostgreSQL rejects as a parameter, is used
// as application_name when that is unset.
func parsePostgresConfig(dsn string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if err := rejectPlaintextFallback(&cfg.Config); err != nil {
		return nil, err
	}
	if name, ok := cfg.RuntimeParams["fallback_application_name"]; ok {
		if _, ok := cfg.RuntimeParams["application_name"]; !ok {
			cfg.RuntimeParams["application_name"] = name
		}
		delete(cfg.RuntimeParams, "fallback_application_name")
	}
	return cfg, nil
}

// rejectPlaintextFallback rejects sslmode prefer, allow and empty values, which
// let pgx use a host without TLS, and with TLS skip the sslrootcert check.
func rejectPlaintextFallback(cfg *pgconn.Config) error {
	attempts := append([]*pgconn.FallbackConfig{{Host: cfg.Host, Port: cfg.Port, TLSConfig: cfg.TLSConfig}}, cfg.Fallbacks...)
	type hostPort struct {
		host string
		port uint16
	}
	withTLS := make(map[hostPort]bool)
	for _, a := range attempts {
		if a.TLSConfig != nil {
			withTLS[hostPort{a.Host, a.Port}] = true
		}
	}
	for _, a := range attempts {
		if a.TLSConfig == nil && withTLS[hostPort{a.Host, a.Port}] {
			return errors.New(`sslmode (or PGSSLMODE) "prefer", "allow" and empty values are not supported; use "require", "verify-ca", "verify-full" or "disable"`)
		}
	}
	return nil
}

func isPostgresURL(dsn string) bool {
	return strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
}

// withDescribeExecMode selects pgx's cache_describe mode unless dsn sets
// default_query_exec_mode. Its unnamed statements are planned with each
// execution's values; pgx's default named statements switch to generic plans.
func withDescribeExecMode(dsn string) string {
	if strings.Contains(dsn, "default_query_exec_mode") {
		return dsn
	}
	if isPostgresURL(dsn) {
		u, err := url.Parse(dsn)
		if err != nil {
			return dsn
		}
		q := u.Query()
		q.Set("default_query_exec_mode", "cache_describe")
		u.RawQuery = q.Encode()
		return u.String()
	}
	return dsn + " default_query_exec_mode=cache_describe"
}
