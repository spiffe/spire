package sqlstorev2_test

import (
	"path/filepath"
	"testing"

	"github.com/jinzhu/gorm"
	"github.com/sirupsen/logrus/hooks/test"
	v1 "github.com/spiffe/spire/pkg/server/datastore/sqlstore"
	v2 "github.com/spiffe/spire/pkg/server/datastore/sqlstorev2"
	"github.com/spiffe/spire/pkg/server/datastore/sqltest"
	"github.com/stretchr/testify/require"
)

func TestV1OpensV2DatabaseSQLite(t *testing.T) {
	dbPath := filepath.ToSlash(filepath.Join(t.TempDir(), "v2.sqlite3"))
	logV2, _ := test.NewNullLogger()
	configureAndClose(t, v2.New(logV2), sqliteConfig(dbPath))
	want := sqliteDDL(t, dbPath)

	logV1, _ := test.NewNullLogger()
	configureAndClose(t, v1.New(logV1), sqliteConfig(dbPath))

	// A later v1 migration step may AutoMigrate any model, so gorm v1 must find
	// every column and index v2 created.
	db, err := gorm.Open("sqlite3", dbPath)
	require.NoError(t, err)
	err = db.AutoMigrate(&v1.Bundle{}, &v1.AttestedNode{}, &v1.AttestedNodeEvent{},
		&v1.NodeSelector{}, &v1.RegisteredEntry{}, &v1.RegisteredEntryEvent{}, &v1.JoinToken{},
		&v1.Selector{}, &v1.Migration{}, &v1.DNSName{}, &v1.FederatedTrustDomain{},
		&v1.CAJournal{}).Error
	require.NoError(t, err)
	require.NoError(t, db.Close())
	require.Equal(t, want, sqliteDDL(t, dbPath))
}

func TestV1OpensV2DatabaseExternalDB(t *testing.T) {
	requireExternalDB(t)
	log, _ := test.NewNullLogger()
	sqltest.WipeDatabase(t, v2.TestDialect, v2.TestConnString)
	configureAndClose(t, v2.New(log), externalDBConfig())
	want := describeExternalSchema(t)

	configureAndClose(t, v1.New(log), externalDBConfig())
	require.Equal(t, want, describeExternalSchema(t))
}

// sqliteDDL returns the CREATE statements stored in the database at dbPath.
func sqliteDDL(t *testing.T, dbPath string) []string {
	t.Helper()
	db, err := gorm.Open("sqlite3", dbPath)
	require.NoError(t, err)
	defer db.Close()
	var ddl []string
	err = db.Raw("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name").Pluck("sql", &ddl).Error
	require.NoError(t, err)
	return ddl
}
