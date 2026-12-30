//go:build cgo

package sqlstorev2

import (
	"context"
	"fmt"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/server/datastore/sqlcommon"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type sqliteDB struct {
	log logrus.FieldLogger
}

func (s sqliteDB) connect(ctx context.Context, cfg *sqlcommon.Configuration, isReadOnly bool) (db *gorm.DB, version string, supportsCTE bool, err error) {
	if isReadOnly {
		s.log.Warn("Read-only connection is not applicable for sqlite3. Falling back to primary connection")
	}

	embellished, err := sqlcommon.EmbellishSQLite3ConnString(cfg.ConnectionString)
	if err != nil {
		return nil, "", false, err
	}

	db, err = gorm.Open(sqliteDialector{sqlite.Open(embellished).(*sqlite.Dialector)}, gormConfig())
	if err != nil {
		return nil, "", false, err
	}

	version, err = queryVersion(ctx, db, sqlcommon.SQLiteVersionQuery)
	if err != nil {
		return nil, "", false, closeOnError(db, err)
	}

	// The embedded version of SQLite3 unconditionally supports CTE.
	return db, version, true, nil
}

func (s sqliteDB) isConstraintViolation(err error) bool {
	return sqlcommon.IsSQLiteConstraintViolation(err)
}

// sqliteDialector writes the schema the way gorm v1 does: double-quoted names
// and unquoted index names. gorm v1 finds columns and indexes by matching that
// text, so v1 can keep opening a database v2 created.
type sqliteDialector struct {
	*sqlite.Dialector
}

func (d sqliteDialector) QuoteTo(writer clause.Writer, str string) {
	parts := strings.Split(str, ".")
	for i, part := range parts {
		parts[i] = `"` + strings.ReplaceAll(part, `"`, `""`) + `"`
	}
	_, _ = writer.WriteString(strings.Join(parts, "."))
}

func (d sqliteDialector) Migrator(db *gorm.DB) gorm.Migrator {
	return sqliteMigrator{DB: db, Dialector: d, CreateIndexAfterCreateTable: true}
}

type sqliteMigrator struct {
	sqlite.Migrator
}

func (m sqliteMigrator) CreateIndex(value any, name string) error {
	return m.RunWithValue(value, func(stmt *gorm.Statement) error {
		idx := stmt.Schema.LookIndex(name)
		if idx == nil {
			return fmt.Errorf("failed to create index with name %v", name)
		}
		sql := "CREATE "
		if idx.Class != "" {
			sql += idx.Class + " "
		}
		sql += "INDEX " + idx.Name + " ON ??"
		return m.DB.Exec(sql, clause.Table{Name: stmt.Table}, m.BuildIndexOptions(idx.Fields, stmt)).Error
	})
}
