package catalog_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	commoncatalog "github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/health"
	"github.com/spiffe/spire/pkg/server/catalog"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/stretchr/testify/require"
)

func Test(t *testing.T) {
	for _, tt := range []struct {
		desc          string
		prepareConfig func(dir string, config *catalog.Config)
		expectErr     string
		expectLogs    []spiretest.LogEntry
		// expectDDL appears in the bundles table DDL: v1 writes varchar(255), v2 writes text.
		expectDDL string
	}{
		{
			desc: "join_token node attestor cannot be overridden",
			prepareConfig: func(dir string, config *catalog.Config) {
				for i, pluginConfig := range config.PluginConfigs {
					if pluginConfig.Type == "NodeAttestor" && pluginConfig.Name == "join_token" {
						config.PluginConfigs[i].Path = filepath.Join(dir, "does-not-exist")
					}
				}
			},
			expectErr: "the built-in join_token node attestor cannot be overridden by an external plugin",
		},
		{
			desc: "datastore cannot be overridden",
			prepareConfig: func(dir string, config *catalog.Config) {
				for i, pluginConfig := range config.PluginConfigs {
					if pluginConfig.Type == "DataStore" {
						config.PluginConfigs[i].Path = filepath.Join(dir, "does-not-exist")
					}
				}
			},
			expectErr: `pluggability for the DataStore is deprecated; only the built-in "sql" and "sql_v2" plugins are supported`,
		},
		{
			desc:      "sql datastore",
			expectDDL: `"trust_domain" varchar(255)`,
		},
		{
			desc: "sql_v2 datastore",
			prepareConfig: func(_ string, config *catalog.Config) {
				setDataStoreName(config, "sql_v2")
			},
			expectLogs: []spiretest.LogEntry{{
				Level:   logrus.WarnLevel,
				Message: `DataStore "sql_v2" is experimental. Please see doc/upgrading.md for upgrade and compatibility considerations for experimental features.`,
			}},
			expectDDL: `"trust_domain" text`,
		},
		{
			desc: "unknown datastore",
			prepareConfig: func(_ string, config *catalog.Config) {
				setDataStoreName(config, "other")
			},
			expectErr: `pluggability for the DataStore is deprecated; only the built-in "sql" and "sql_v2" plugins are supported`,
		},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			dir := t.TempDir()
			log, hook := test.NewNullLogger()

			config := catalog.Config{
				Log:           log,
				TrustDomain:   spiffeid.RequireTrustDomainFromString("example.org"),
				HealthChecker: fakeHealthChecker{},
				PluginConfigs: catalog.PluginConfigs{
					{
						Type: "DataStore",
						Name: "sql",
						DataSource: commoncatalog.FixedData{
							Data: fmt.Sprintf(`
						database_type = "sqlite3"
						connection_string = %q
					`, filepath.Join(dir, "test.sql")),
							Format: commoncatalog.ConfigFormatHCL,
						},
					},
					{
						Type: "KeyManager",
						Name: "memory",
					},
					{
						Type: "NodeAttestor",
						Name: "join_token",
					},
				},
			}
			if tt.prepareConfig != nil {
				tt.prepareConfig(dir, &config)
			}
			repo, err := catalog.Load(context.Background(), config)
			if repo != nil {
				repo.Close()
			}
			spiretest.AssertLogsContainEntries(t, hook.AllEntries(), tt.expectLogs)
			if tt.expectErr != "" {
				require.EqualError(t, err, tt.expectErr)
				return
			}
			require.NoError(t, err)
			db, err := sql.Open("sqlite3", filepath.Join(dir, "test.sql"))
			require.NoError(t, err)
			defer db.Close()
			var ddl string
			require.NoError(t, db.QueryRow("SELECT sql FROM sqlite_master WHERE name = 'bundles'").Scan(&ddl))
			require.Contains(t, ddl, tt.expectDDL)
		})
	}
}

func TestValidateConfigDataStore(t *testing.T) {
	pluggability := `pluggability for the DataStore is deprecated; only the built-in "sql" and "sql_v2" plugins are supported`
	for _, tt := range []struct {
		desc        string
		name        string
		config      string
		external    bool
		extraBlock  bool
		expectNotes []string
	}{
		{desc: "sql valid", name: "sql", config: `database_type = "sqlite3"
connection_string = "test.db"`},
		{desc: "sql_v2 valid", name: "sql_v2", config: `database_type = "sqlite3"
connection_string = "test.db"`},
		{desc: "sql missing connection string", name: "sql", config: `database_type = "sqlite3"`, expectNotes: []string{"datastore-sql: connection_string must be set"}},
		{desc: "sql_v2 missing connection string", name: "sql_v2", config: `database_type = "sqlite3"`, expectNotes: []string{"datastore-sql: connection_string must be set"}},
		{desc: "sql_v2 invalid HCL", name: "sql_v2", config: `database_type = "sqlite3`, expectNotes: []string{"At 1:25: literal not terminated"}},
		{desc: "sql_v2 external", name: "sql_v2", external: true, expectNotes: []string{pluggability}},
		{desc: "unknown", name: "other", expectNotes: []string{pluggability}},
		{desc: "sql and sql_v2 blocks", name: "sql", extraBlock: true, expectNotes: []string{"only one DataStore plugin is allowed"}},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			log, _ := test.NewNullLogger()
			pluginConfig := commoncatalog.PluginConfig{
				Type:       "DataStore",
				Name:       tt.name,
				DataSource: commoncatalog.FixedData{Data: tt.config, Format: commoncatalog.ConfigFormatHCL},
			}
			if tt.external {
				pluginConfig.Path = "does-not-exist"
			}
			pluginConfigs := catalog.PluginConfigs{pluginConfig}
			if tt.extraBlock {
				extra := pluginConfig
				extra.Name = "sql_v2"
				pluginConfigs = append(pluginConfigs, extra)
			}
			notes, _, err := catalog.ValidateConfig(context.Background(), catalog.Config{
				Log:           log,
				PluginConfigs: pluginConfigs,
			})
			require.NoError(t, err)
			require.Equal(t, tt.expectNotes, notes[fmt.Sprintf("DataStore %q", tt.name)])
		})
	}
}

func setDataStoreName(config *catalog.Config, name string) {
	for i, pluginConfig := range config.PluginConfigs {
		if pluginConfig.Type == "DataStore" {
			config.PluginConfigs[i].Name = name
		}
	}
}

type fakeHealthChecker struct{}

func (fakeHealthChecker) AddCheck(string, health.Checkable) error { return nil }
