package sqlstorev2

import (
	"cmp"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/server/datastore/sqlcommon"
	"github.com/spiffe/spire/pkg/server/datastore/sqltest"
	"github.com/stretchr/testify/require"
)

// Schema versions exported to the external test package.
const (
	LatestSchemaVersion           = latestSchemaVersion
	LastMinorReleaseSchemaVersion = lastMinorReleaseSchemaVersion
)

// The following are set during integration tests to run the external-database
// tests against various SQL backends: TestDialect by the linker, and
// TestConnString by the linker or the SQLSTORE_TEST_CONN_STRING environment
// variable, which takes precedence.
var (
	TestDialect      string
	TestConnString   string
	TestROConnString string
)

func init() {
	TestConnString = cmp.Or(os.Getenv("SQLSTORE_TEST_CONN_STRING"), TestConnString)
}

var _ sqltest.DataStoreUnderTest = (*Plugin)(nil)

// TestPlugin runs the shared datastore conformance suite against the
// sqlstorev2 plugin.
func TestPlugin(t *testing.T) {
	sqltest.Run(t, sqltest.Config{
		NewDataStore: func(log logrus.FieldLogger) sqltest.DataStoreUnderTest {
			return New(log)
		},
		Dialect:               TestDialect,
		ConnString:            TestConnString,
		ROConnString:          cmp.Or(os.Getenv("SQLSTORE_TEST_RO_CONN_STRING"), TestROConnString),
		ExpectedSchemaVersion: latestSchemaVersion,
		ExpectedCodeVersion:   codeVersion.String(),
	})
}

func TestNewAndClose(t *testing.T) {
	log, _ := test.NewNullLogger()
	ds := New(log)
	require.NotNil(t, ds)
	// Close with no open connections must be a clean no-op.
	require.NoError(t, ds.Close())
}

func TestPluginName(t *testing.T) {
	require.Equal(t, "sql_v2", PluginName)
}

func TestNewDialect(t *testing.T) {
	log, _ := test.NewNullLogger()

	for _, tt := range []struct {
		databaseType string
		expected     dialect
	}{
		{databaseType: sqlcommon.SQLite, expected: sqliteDB{log: log}},
		{databaseType: sqlcommon.PostgreSQL, expected: postgresDB{}},
		{databaseType: sqlcommon.AWSPostgreSQL, expected: postgresDB{}},
		{databaseType: sqlcommon.AzurePostgreSQL, expected: postgresDB{}},
		{databaseType: sqlcommon.MySQL, expected: mysqlDB{log: log}},
		{databaseType: sqlcommon.AWSMySQL, expected: mysqlDB{log: log}},
		{databaseType: sqlcommon.AzureMySQL, expected: mysqlDB{log: log}},
	} {
		t.Run(tt.databaseType, func(t *testing.T) {
			dia, err := newDialect(tt.databaseType, log)
			require.NoError(t, err)
			require.Equal(t, tt.expected, dia)
		})
	}

	_, err := newDialect("unknown", log)
	require.EqualError(t, err, "datastore-sql: unsupported database_type: unknown")
}

func TestConfigureAzureRejectsPassword(t *testing.T) {
	isolatePostgresEnv(t)

	for _, tt := range []struct {
		name   string
		config string
		err    string
	}{
		{
			name: "azure_postgres",
			config: `
				database_type "azure_postgres" {
					auth_type = "system_managed_identity"
				}
				connection_string = "postgres://dbuser:secret@host:5432/spire"
			`,
			err: "datastore-sql: invalid postgres configuration: password should not be set when using Microsoft Entra ID authentication",
		},
		{
			name: "azure_mysql",
			config: `
				database_type "azure_mysql" {
					auth_type = "system_managed_identity"
				}
				connection_string = "dbuser:secret@tcp(host:3306)/spire?parseTime=true"
			`,
			err: "datastore-sql: invalid mysql configuration: password should not be set when using Microsoft Entra ID authentication",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log, _ := test.NewNullLogger()
			ds := New(log)
			require.EqualError(t, ds.Configure(context.Background(), tt.config), tt.err)
			requireNotConfigured(t, ds)
		})
	}
}

func TestConfigureInvalidConnMaxLifetime(t *testing.T) {
	log, _ := test.NewNullLogger()
	ds := New(log)

	// The duration is rejected before any connection is attempted, so the
	// unreachable host is never dialed.
	err := ds.Configure(context.Background(), `
		database_type = "postgres"
		connection_string = "postgres://dbuser@unreachable.invalid:5432/spire"
		conn_max_lifetime = "not-a-duration"
	`)
	require.ErrorContains(t, err, `failed to parse conn_max_lifetime "not-a-duration"`)
	requireNotConfigured(t, ds)
}

func TestRawScanNotConfigured(t *testing.T) {
	log, _ := test.NewNullLogger()
	requireNotConfigured(t, New(log))
}

func requireNotConfigured(t *testing.T, ds *Plugin) {
	t.Helper()
	var v int
	require.EqualError(t, ds.RawScan(&v, "SELECT 1"), "datastore-sql: datastore is not configured")
}

// isolatePostgresEnv keeps the developer's libpq environment out of the test:
// pgx.ParseConfig falls back to PGPASSWORD and the passfile for a password.
func isolatePostgresEnv(t *testing.T) {
	t.Setenv("PGPASSWORD", "")
	t.Setenv("PGPASSFILE", filepath.Join(t.TempDir(), "nonexistent"))
}

func TestValidateParsesPostgresConnectionStrings(t *testing.T) {
	isolatePostgresEnv(t)
	t.Setenv("PGSSLMODE", "")
	for _, tt := range []struct {
		config string
		valid  bool
	}{
		{config: `database_type = "postgres"
connection_string = "host=h sslmode=require"`, valid: true},
		{config: `database_type = "postgres"
connection_string = "host=h sslmode=prefer"`},
		{config: `database_type = "postgres"
connection_string = "host=h"
ro_connection_string = "host=h sslmode=''"`},
	} {
		resp, err := New(logrus.New()).Validate(context.Background(), catalog.CoreConfig{}, tt.config, catalog.ConfigFormatHCL)
		require.Equal(t, tt.valid, err == nil, tt.config)
		require.Equal(t, tt.valid, resp.Valid, tt.config)
	}
}

func TestWithDescribeExecMode(t *testing.T) {
	for _, tt := range []struct{ dsn, expected string }{
		{"postgres://u@h/db?sslmode=disable", "postgres://u@h/db?default_query_exec_mode=cache_describe&sslmode=disable"},
		{"postgresql://u@h/db", "postgresql://u@h/db?default_query_exec_mode=cache_describe"},
		{"host=h dbname=db", "host=h dbname=db default_query_exec_mode=cache_describe"},
		{"host=h default_query_exec_mode=exec", "host=h default_query_exec_mode=exec"},
		{"postgres://u@h:bad/db", "postgres://u@h:bad/db"},
	} {
		require.Equal(t, tt.expected, withDescribeExecMode(tt.dsn), tt.dsn)
	}
}

func TestPostgresConnectionDefaults(t *testing.T) {
	isolatePostgresEnv(t)
	t.Setenv("PGSSLMODE", "")
	for _, tt := range []struct {
		dsn       string
		plaintext []bool // per connection attempt: true if it skips TLS
		password  string
		appName   string
	}{
		{dsn: "host=db.example.org user=u", plaintext: []bool{false}},
		{dsn: "postgres://u@db.example.org/db", plaintext: []bool{false}},
		{dsn: "postgres://u@db.example.org/db?", plaintext: []bool{false}},
		{dsn: "postgres://u@db.example.org/db?connect_timeout=5", plaintext: []bool{false}},
		{dsn: "postgres://u:pa#ss@db.example.org/db", plaintext: []bool{false}, password: "pa#ss"},
		{dsn: "postgres://u:pa?ss@db.example.org/db", plaintext: []bool{false}, password: "pa?ss"},
		{dsn: "postgres://u@[::1]:5432,[::2]:5433/db", plaintext: []bool{false, false}},
		{dsn: "host=h1,h2 user=u", plaintext: []bool{false, false}},
		{dsn: "host=h user=u password='a sslmode=disable'", plaintext: []bool{false}, password: "a sslmode=disable"},
		{dsn: "host=/tmp user=u", plaintext: []bool{true}},
		{dsn: "host=/tmp,h user=u sslmode=require", plaintext: []bool{true, false}},
		{dsn: "host=h user=u sslmode=disable", plaintext: []bool{true}},
		{dsn: "postgres://u@h/db?sslmode=disable", plaintext: []bool{true}},
		{dsn: "postgres://u@h/db?ssl=true", plaintext: []bool{false}},
		{dsn: "host=h user=u sslmode=disable fallback_application_name=spire", plaintext: []bool{true}, appName: "spire"},
		{dsn: "postgres://u@h/db?sslmode=disable&fallback_application_name=spire", plaintext: []bool{true}, appName: "spire"},
		{dsn: "host=h user=u sslmode=disable application_name=a fallback_application_name=b", plaintext: []bool{true}, appName: "a"},
		{dsn: "host=h user=u sslmode=disable password='x fallback_application_name=y'", plaintext: []bool{true}, password: "x fallback_application_name=y"},
	} {
		cfg, err := parsePostgresConfig(withTLSRequiredByDefault(withDescribeExecMode(tt.dsn)))
		require.NoError(t, err, tt.dsn)
		plaintext := []bool{cfg.TLSConfig == nil}
		for _, f := range cfg.Fallbacks {
			plaintext = append(plaintext, f.TLSConfig == nil)
		}
		require.Equal(t, tt.plaintext, plaintext, tt.dsn)
		if tt.password != "" {
			require.Equal(t, tt.password, cfg.Password, tt.dsn)
		}
		require.Equal(t, tt.appName, cfg.RuntimeParams["application_name"], tt.dsn)
		require.NotContains(t, cfg.RuntimeParams, "fallback_application_name", tt.dsn)
	}

	for _, dsn := range []string{
		"host=h user=u sslmode=prefer",
		"host=h user=u sslmode=allow",
		"host=h user=u sslmode=''",
		"host=h1,h2 user=u sslmode=prefer",
		"postgres://u@h/db?sslmode=",
		"postgres://u@h/db?ssl=",
	} {
		_, err := parsePostgresConfig(withTLSRequiredByDefault(withDescribeExecMode(dsn)))
		require.ErrorContains(t, err, `sslmode (or PGSSLMODE) "prefer", "allow" and empty values are not supported`, dsn)
	}

	t.Setenv("PGSSLMODE", "prefer")
	_, err := parsePostgresConfig(withTLSRequiredByDefault("host=h user=u"))
	require.ErrorContains(t, err, "not supported")

	t.Setenv("PGSSLMODE", "disable")
	require.Equal(t, "host=h", withTLSRequiredByDefault("host=h"))
}
