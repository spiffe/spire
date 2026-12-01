package sqlstorev2

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/spiffe/spire/pkg/server/datastore/sqltest"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"gorm.io/gorm"
)

func TestEntryReadsAcrossChunks(t *testing.T) {
	old := entryFetchChunk
	entryFetchChunk = 3
	t.Cleanup(func() { entryFetchChunk = old })

	ds := newNodeTestPlugin(t)
	ctx := context.Background()
	_, err := ds.CreateBundle(ctx, &common.Bundle{TrustDomainId: "spiffe://other.org"})
	require.NoError(t, err)

	const parent = "spiffe://example.org/agent"
	var created []*common.RegistrationEntry
	var ids []string
	for i := range 12 {
		entry, err := ds.CreateRegistrationEntry(ctx, &common.RegistrationEntry{
			ParentId:      parent,
			SpiffeId:      fmt.Sprintf("spiffe://example.org/w%02d", i),
			Selectors:     []*common.Selector{{Type: "a", Value: fmt.Sprint(i)}, {Type: "b", Value: "x"}},
			DnsNames:      []string{fmt.Sprintf("w%02d.example.org", i)},
			FederatesWith: []string{"spiffe://other.org"},
		})
		require.NoError(t, err)
		created = append(created, entry)
		ids = append(ids, entry.EntryId)
	}

	// A deleted id and one that never existed are left out.
	deleted, err := ds.CreateRegistrationEntry(ctx, &common.RegistrationEntry{
		ParentId: parent, SpiffeId: "spiffe://example.org/deleted", Selectors: []*common.Selector{{Type: "c", Value: "x"}},
	})
	require.NoError(t, err)
	_, err = ds.DeleteRegistrationEntry(ctx, deleted.EntryId)
	require.NoError(t, err)
	fetched, err := ds.FetchRegistrationEntries(ctx, append(slices.Clone(ids), deleted.EntryId, "missing"))
	require.NoError(t, err)
	require.Len(t, fetched, len(created))
	for _, e := range created {
		require.True(t, proto.Equal(e, fetched[e.EntryId]), "fetched %v, want %v", fetched[e.EntryId], e)
	}

	// Text order of these values (0, 1, 10, 11, 2, …) differs from id order.
	var each []*common.Selector
	for i := range created {
		each = append(each, &common.Selector{Type: "a", Value: fmt.Sprint(i)})
	}
	for name, req := range map[string]*datastore.ListRegistrationEntriesRequest{
		"match any":        {BySelectors: &datastore.BySelectors{Match: datastore.MatchAny, Selectors: each}},
		"unfiltered":       {},
		"by parent":        {ByParentID: parent},
		"by selector":      {BySelectors: &datastore.BySelectors{Match: datastore.Superset, Selectors: []*common.Selector{{Type: "b", Value: "x"}}}},
		"by federatesWith": {ByFederatesWith: &datastore.ByFederatesWith{Match: datastore.MatchAny, TrustDomains: []string{"spiffe://other.org"}}},
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := ds.ListRegistrationEntries(ctx, req)
			require.NoError(t, err)
			require.Len(t, resp.Entries, len(created))
			for i, e := range created {
				require.True(t, proto.Equal(e, resp.Entries[i]), "entry %d: got %v, want %v", i, resp.Entries[i], e)
			}
		})
	}

	// The loader returns id order whatever order the database gives the ids in.
	var rowIDs []uint
	require.NoError(t, ds.db.Model(&RegisteredEntry{}).Order("id DESC").Pluck("id", &rowIDs).Error)
	loaded, err := loadEntriesByID(ds.db.DB, rowIDs)
	require.NoError(t, err)
	require.Len(t, loaded, len(created))
	for i, e := range created {
		require.Equal(t, e.EntryId, loaded[i].EntryId)
	}

	// Prune the first 7.
	require.NoError(t, ds.RawExec("UPDATE registered_entries SET expiry = 1 WHERE spiffe_id < 'spiffe://example.org/w07'"))
	before, err := ds.ListRegistrationEntryEvents(ctx, &datastore.ListRegistrationEntryEventsRequest{})
	require.NoError(t, err)
	require.NoError(t, ds.PruneRegistrationEntries(ctx, time.Now()))

	resp, err := ds.ListRegistrationEntries(ctx, &datastore.ListRegistrationEntriesRequest{})
	require.NoError(t, err)
	require.Len(t, resp.Entries, 5)
	require.Equal(t, created[7].EntryId, resp.Entries[0].EntryId)

	after, err := ds.ListRegistrationEntryEvents(ctx, &datastore.ListRegistrationEntryEventsRequest{
		GreaterThanEventID: before.Events[len(before.Events)-1].EventID,
	})
	require.NoError(t, err)
	var pruned []string
	for _, e := range after.Events {
		pruned = append(pruned, e.EntryID)
	}
	require.ElementsMatch(t, ids[:7], pruned)

	var children int64
	require.NoError(t, ds.db.Model(&Selector{}).Count(&children).Error)
	require.EqualValues(t, 10, children, "pruned entries' selectors are deleted")
}

func TestFilteredEntryListReadsOneSnapshot(t *testing.T) {
	ds := newNodeTestPlugin(t)
	ctx := context.Background()
	entry := createSnapshotTestEntry(t, ds, 0)
	moveOnFirstQuery(t, ds, entry)

	resp, err := ds.ListRegistrationEntries(ctx, &datastore.ListRegistrationEntriesRequest{ByParentID: entry.ParentId})
	require.NoError(t, err)
	spiretest.RequireProtoListEqual(t, []*common.RegistrationEntry{entry}, resp.Entries)
}

func TestEntryFetchReadsOneSnapshot(t *testing.T) {
	ds := newNodeTestPlugin(t)
	ctx := context.Background()
	want := make(map[string]*common.RegistrationEntry)
	var ids []string
	for i := range fetchOneStatementMax + 1 {
		entry := createSnapshotTestEntry(t, ds, i)
		want[entry.EntryId] = entry
		ids = append(ids, entry.EntryId)
	}
	moveOnFirstQuery(t, ds, want[ids[0]])

	got, err := ds.FetchRegistrationEntries(ctx, ids)
	require.NoError(t, err)
	spiretest.RequireProtoEqual(t, want[ids[0]], got[ids[0]])
	require.Len(t, got, len(want))
}

func TestDeleteEntryEventUsesStoredID(t *testing.T) {
	if TestDialect != "mysql" {
		t.Skip("only MySQL matches entry IDs ignoring case")
	}
	ds := newNodeTestPlugin(t)
	ctx := context.Background()
	_, err := ds.CreateRegistrationEntry(ctx, &common.RegistrationEntry{
		EntryId:   "abc",
		ParentId:  "spiffe://example.org/a",
		SpiffeId:  "spiffe://example.org/w",
		Selectors: []*common.Selector{{Type: "a", Value: "1"}},
	})
	require.NoError(t, err)

	deleted, err := ds.DeleteRegistrationEntry(ctx, "ABC")
	require.NoError(t, err)
	require.Equal(t, "abc", deleted.EntryId)
	resp, err := ds.ListRegistrationEntryEvents(ctx, &datastore.ListRegistrationEntryEventsRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, resp.Events)
	require.Equal(t, "abc", resp.Events[len(resp.Events)-1].EntryID)
}

func TestDisableMigrationAllowsRegistrationEntryWritesOnPreviousSchema(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.ToSlash(filepath.Join(t.TempDir(), "v26.sqlite3"))
	if runtime.GOOS == "windows" {
		dbPath = "/" + dbPath
	}
	db, err := sql.Open("sqlite3", dbPath)
	require.NoError(t, err)
	_, err = db.Exec(sqltest.MigrationDumps[26])
	require.NoError(t, err)
	require.NoError(t, db.Close())

	log, _ := test.NewNullLogger()
	ds := New(log)
	t.Cleanup(func() { require.NoError(t, ds.Close()) })
	require.NoError(t, ds.Configure(ctx, fmt.Sprintf(`
		database_type = "sqlite3"
		connection_string = %q
		disable_migration = true
	`, "file://"+dbPath)))

	created, err := ds.CreateRegistrationEntry(ctx, &common.RegistrationEntry{
		SpiffeId:    "spiffe://example.org/workload",
		ParentId:    "spiffe://example.org/agent",
		Selectors:   []*common.Selector{{Type: "unix", Value: "uid:1000"}},
		X509SvidTtl: 1,
		JwtSvidTtl:  2,
	})
	require.NoError(t, err)

	created.JwtSvidTtl = 3
	updated, err := ds.UpdateRegistrationEntry(ctx, created, nil)
	require.NoError(t, err)
	require.Equal(t, int32(3), updated.JwtSvidTtl)

	fetched, err := ds.FetchRegistrationEntries(ctx, []string{created.EntryId})
	require.NoError(t, err)
	spiretest.RequireProtoEqual(t, updated, fetched[created.EntryId])

	resp, err := ds.ListRegistrationEntries(ctx, &datastore.ListRegistrationEntriesRequest{})
	require.NoError(t, err)
	spiretest.RequireProtoListEqual(t, []*common.RegistrationEntry{updated}, resp.Entries)
}

// The shared suite can't see leftover join rows: entry reads skip rows whose
// bundle is gone.
func TestDeleteBundleDissociateRemovesJoinRows(t *testing.T) {
	ds := newNodeTestPlugin(t)
	ctx := context.Background()
	_, err := ds.CreateBundle(ctx, &common.Bundle{TrustDomainId: "spiffe://other.org"})
	require.NoError(t, err)
	_, err = ds.CreateRegistrationEntry(ctx, &common.RegistrationEntry{
		ParentId:      "spiffe://example.org/a",
		SpiffeId:      "spiffe://example.org/w",
		Selectors:     []*common.Selector{{Type: "a", Value: "1"}},
		FederatesWith: []string{"spiffe://other.org"},
	})
	require.NoError(t, err)

	require.NoError(t, ds.DeleteBundle(ctx, "spiffe://other.org", datastore.Dissociate))
	var joinRows int64
	require.NoError(t, ds.db.Model(&FederatedRegistrationEntry{}).Count(&joinRows).Error)
	require.Zero(t, joinRows)
}

func createSnapshotTestEntry(t *testing.T, ds *Plugin, i int) *common.RegistrationEntry {
	entry, err := ds.CreateRegistrationEntry(context.Background(), &common.RegistrationEntry{
		ParentId:  "spiffe://example.org/a",
		SpiffeId:  fmt.Sprintf("spiffe://example.org/w%d", i),
		Selectors: []*common.Selector{{Type: "a", Value: "1"}},
	})
	require.NoError(t, err)
	return entry
}

// moveOnFirstQuery moves entry to another parent right after the next query
// runs, from another connection.
func moveOnFirstQuery(t *testing.T, ds *Plugin, entry *common.RegistrationEntry) {
	moved := false
	callbacks := ds.db.DB.Callback().Query()
	require.NoError(t, callbacks.After("gorm:query").Register("test:move_entry", func(*gorm.DB) {
		if moved {
			return
		}
		moved = true
		update := proto.CloneOf(entry)
		update.ParentId = "spiffe://example.org/b"
		_, err := ds.UpdateRegistrationEntry(context.Background(), update, &common.RegistrationEntryMask{ParentId: true})
		require.NoError(t, err)
	}))
	t.Cleanup(func() {
		_ = callbacks.Remove("test:move_entry")
		require.True(t, moved, "no query ran")
	})
}
