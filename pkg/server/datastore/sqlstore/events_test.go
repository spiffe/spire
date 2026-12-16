package sqlstore

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/stretchr/testify/require"
)

func TestFetchChangesCancellationDoesNotAdvanceCursor(t *testing.T) {
	ds := newTestPlugin(t)
	cursor := startEntryChanges(t, ds)
	require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{
		EventID: 1,
		EntryID: "entry",
	}))

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := fetchEntryChanges(canceled, ds, &cursor)
	require.ErrorIs(t, err, context.Canceled)

	resp, err := fetchEntryChanges(context.Background(), ds, &cursor)
	require.NoError(t, err)
	require.Equal(t, []string{"entry"}, resp.EntryIDs)
}

func TestFetchChangesUsesReplicaOnlyForForwardScan(t *testing.T) {
	primary := newTestPlugin(t)
	replica := newTestPlugin(t)
	primary.roDb = replica.db
	cursor := startEntryChanges(t, primary)

	require.NoError(t, primary.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "primary-startup"}))
	require.NoError(t, replica.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 2, EntryID: "replica"}))

	resp, err := fetchEntryChanges(context.Background(), primary, &cursor)
	require.NoError(t, err)
	require.Equal(t, []string{"replica"}, resp.EntryIDs)

	// Lower-ID startup backfill is resolved against the primary.
	resp, err = fetchEntryChanges(context.Background(), primary, &cursor)
	require.NoError(t, err)
	require.Equal(t, []string{"primary-startup"}, resp.EntryIDs)

	require.NoError(t, primary.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 3, EntryID: "primary-gap"}))
	require.NoError(t, replica.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 4, EntryID: "replica-next"}))
	resp, err = fetchEntryChanges(context.Background(), primary, &cursor)
	require.NoError(t, err)
	require.Equal(t, []string{"replica-next"}, resp.EntryIDs)

	// Missing IDs are also resolved against the primary.
	resp, err = fetchEntryChanges(context.Background(), primary, &cursor)
	require.NoError(t, err)
	require.Equal(t, []string{"primary-gap"}, resp.EntryIDs)
}

func TestConfigureResetsCursorsOnlyOnSuccess(t *testing.T) {
	// Register the temporary directory cleanup before closing the datastore so
	// the SQLite file is not still open when Windows removes the directory.
	tempDir := t.TempDir()
	log, _ := test.NewNullLogger()
	ds := New(log)
	t.Cleanup(func() { ds.Close() })
	dbPath := filepath.ToSlash(filepath.Join(tempDir, "events.sqlite3"))
	configuration := fmt.Sprintf(`database_type = "sqlite3"
connection_string = %q`, dbPath)
	require.NoError(t, ds.Configure(context.Background(), configuration))
	cursor := startEntryChanges(t, ds)

	require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "one"}))
	resp, err := fetchEntryChanges(context.Background(), ds, &cursor)
	require.NoError(t, err)
	require.Equal(t, []string{"one"}, resp.EntryIDs)

	require.Error(t, ds.Configure(context.Background(), `database_type = "invalid"`))
	resp, err = fetchEntryChanges(context.Background(), ds, &cursor)
	require.NoError(t, err)
	require.False(t, resp.Reset)
	require.Empty(t, resp.EntryIDs)

	require.NoError(t, ds.Configure(context.Background(), configuration))
	resp, err = fetchEntryChanges(context.Background(), ds, &cursor)
	require.NoError(t, err)
	require.True(t, resp.Reset)
	require.Empty(t, resp.EntryIDs)
}

func TestPruneEventsTablesIndependently(t *testing.T) {
	ds := newTestPlugin(t)
	require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "entry"}))
	require.NoError(t, ds.CreateAttestedNodeEventForTesting(context.Background(), &datastore.AttestedNodeEvent{EventID: 1, SpiffeID: "node"}))
	require.NoError(t, ds.RawExec(`CREATE TRIGGER fail_node_event_delete BEFORE DELETE ON attested_node_entries_events BEGIN SELECT RAISE(ABORT, 'fail'); END`))

	err := ds.pruneEvents(context.Background(), -time.Hour)
	require.Error(t, err)

	var entryEvents, nodeEvents int
	require.NoError(t, ds.db.Raw("SELECT COUNT(*) FROM registered_entries_events").Row().Scan(&entryEvents))
	require.NoError(t, ds.db.Raw("SELECT COUNT(*) FROM attested_node_entries_events").Row().Scan(&nodeEvents))
	require.Equal(t, 0, entryEvents)
	require.Equal(t, 1, nodeEvents)
}

func TestEventPrunerRemovesOldEvents(t *testing.T) {
	tempDir := t.TempDir()
	setMinPruneInterval(t, 0)
	log, _ := test.NewNullLogger()
	ds := New(log)
	ds.SetPruneEventsOlderThan(50 * time.Millisecond)
	t.Cleanup(func() { ds.Close() })

	dbPath := filepath.ToSlash(filepath.Join(tempDir, "db.sqlite3"))
	require.NoError(t, ds.Configure(context.Background(), fmt.Sprintf(`database_type = "sqlite3"
connection_string = %q`, dbPath)))
	require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "entry"}))
	require.NoError(t, ds.CreateAttestedNodeEventForTesting(context.Background(), &datastore.AttestedNodeEvent{EventID: 1, SpiffeID: "node"}))

	require.Eventually(t, func() bool {
		var entryEvents, nodeEvents int
		require.NoError(t, ds.db.Raw("SELECT COUNT(*) FROM registered_entries_events").Row().Scan(&entryEvents))
		require.NoError(t, ds.db.Raw("SELECT COUNT(*) FROM attested_node_entries_events").Row().Scan(&nodeEvents))
		return entryEvents == 0 && nodeEvents == 0
	}, 5*time.Second, 10*time.Millisecond)

	require.NoError(t, ds.Close())
	require.Nil(t, ds.stopPruner)
}

func TestEventPrunerEnforcesMinInterval(t *testing.T) {
	tempDir := t.TempDir()
	setMinPruneInterval(t, time.Hour)
	log, _ := test.NewNullLogger()
	ds := New(log)
	ds.SetPruneEventsOlderThan(time.Nanosecond)
	t.Cleanup(func() { ds.Close() })

	dbPath := filepath.ToSlash(filepath.Join(tempDir, "db.sqlite3"))
	require.NoError(t, ds.Configure(context.Background(), fmt.Sprintf(`database_type = "sqlite3"
connection_string = %q`, dbPath)))
	require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "entry"}))

	time.Sleep(100 * time.Millisecond)
	var entryEvents int
	require.NoError(t, ds.db.Raw("SELECT COUNT(*) FROM registered_entries_events").Row().Scan(&entryEvents))
	require.Equal(t, 1, entryEvents)
}

func setMinPruneInterval(t *testing.T, d time.Duration) {
	old := minPruneInterval
	minPruneInterval = d
	t.Cleanup(func() { minPruneInterval = old })
}

// startEntryChanges registers a consumer of the registration entry changes and
// returns its first cursor.
func startEntryChanges(t *testing.T, ds *Plugin) string {
	t.Helper()
	var cursor string
	resp, err := fetchEntryChanges(context.Background(), ds, &cursor)
	require.NoError(t, err)
	require.True(t, resp.Reset)
	return cursor
}

// fetchEntryChanges fetches the registration entry changes after *cursor and,
// on success, moves *cursor on, as a consumer does.
func fetchEntryChanges(ctx context.Context, ds *Plugin, cursor *string) (*datastore.FetchRegistrationEntryChangesResponse, error) {
	resp, err := ds.FetchRegistrationEntryChanges(ctx, &datastore.FetchRegistrationEntryChangesRequest{Cursor: *cursor})
	if err == nil {
		*cursor = resp.Cursor
	}
	return resp, err
}
