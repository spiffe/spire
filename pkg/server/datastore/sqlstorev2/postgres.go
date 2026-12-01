package sqlstorev2

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/spiffe/spire/pkg/server/datastore/sqlcommon"
	"github.com/spiffe/spire/pkg/server/datastore/sqldriver/awsrds"
	"github.com/spiffe/spire/pkg/server/datastore/sqldriver/azurerds"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

var (
	keywordSSLMode         = regexp.MustCompile(`(^|\s)sslmode\s*=`)
	keywordAppName         = regexp.MustCompile(`(^|\s)application_name\s*=`)
	keywordFallbackAppName = regexp.MustCompile(`(^|\s)fallback_application_name\s*=\s*('(?:\\.|[^'\\])*'|\S*)`)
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
		connString := withDescribeExecMode(withLibPQDefaults(sqlcommon.GetConnectionString(cfg, isReadOnly)))
		db, err = gorm.Open(postgres.Open(connString), gormConfig())
		if err != nil {
			return nil, "", false, err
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

// withLibPQDefaults makes pgx connect as lib/pq, the driver of the sql plugin,
// does: TLS is required unless sslmode or PGSSLMODE says otherwise, and
// fallback_application_name, which PostgreSQL rejects as a parameter, is used
// as application_name when that is unset.
func withLibPQDefaults(dsn string) string {
	setSSLMode := os.Getenv("PGSSLMODE") == ""
	if isPostgresURL(dsn) {
		u, err := url.Parse(dsn)
		if err != nil {
			return dsn
		}
		q := u.Query()
		if setSSLMode && !q.Has("sslmode") {
			q.Set("sslmode", "require")
		}
		if q.Has("fallback_application_name") {
			if !q.Has("application_name") {
				q.Set("application_name", q.Get("fallback_application_name"))
			}
			q.Del("fallback_application_name")
		}
		u.RawQuery = q.Encode()
		return u.String()
	}
	if keywordAppName.MatchString(dsn) {
		dsn = keywordFallbackAppName.ReplaceAllString(dsn, "$1")
	} else {
		dsn = keywordFallbackAppName.ReplaceAllString(dsn, "${1}application_name=$2")
	}
	if setSSLMode && !keywordSSLMode.MatchString(dsn) {
		dsn += " sslmode=require"
	}
	return dsn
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
