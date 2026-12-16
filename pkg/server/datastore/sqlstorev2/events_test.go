package sqlstorev2

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/spiffe/spire/pkg/server/datastore/changefeed"
	"github.com/stretchr/testify/require"
)

func TestFetchChangesCancellationDoesNotAdvanceCursor(t *testing.T) {
	ds := newEventsTestPlugin(t)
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
	primary := newEventsTestPlugin(t)
	replica := newEventsTestPlugin(t)
	primary.roDb = replica.db
	t.Cleanup(func() { primary.roDb = nil })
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
	configuration := fmt.Sprintf("database_type = \"sqlite3\"\nconnection_string = %q\n", sqlitePath(t))
	ds := newSQLitePlugin(t)
	configure(t, ds, configuration)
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

	configure(t, ds, configuration)
	resp, err = fetchEntryChanges(context.Background(), ds, &cursor)
	require.NoError(t, err)
	require.True(t, resp.Reset)
	require.Empty(t, resp.EntryIDs)
}

func TestPruneEventsTablesIndependently(t *testing.T) {
	ds := newEventsTestPlugin(t)
	require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "entry"}))
	require.NoError(t, ds.CreateAttestedNodeEventForTesting(context.Background(), &datastore.AttestedNodeEvent{EventID: 1, SpiffeID: "node"}))
	require.NoError(t, ds.RawExec(`CREATE TRIGGER fail_node_event_delete BEFORE DELETE ON attested_node_entries_events BEGIN SELECT RAISE(ABORT, 'fail'); END`))

	err := ds.pruneEvents(context.Background(), -time.Hour)
	require.Error(t, err)

	require.Empty(t, entryEvents(t, ds))
	require.Len(t, nodeEventSpiffeIDs(t, ds, datastore.RequireCurrent), 1)
}

func TestEventPrunerRemovesOldEvents(t *testing.T) {
	setMinPruneInterval(t, 0)
	path := sqlitePath(t)
	log, _ := test.NewNullLogger()
	ds := New(log)
	ds.SetPruneEventsOlderThan(50 * time.Millisecond)
	t.Cleanup(func() { require.NoError(t, ds.Close()) })

	configure(t, ds, fmt.Sprintf("database_type = \"sqlite3\"\nconnection_string = %q\n", path))
	require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "entry"}))
	require.NoError(t, ds.CreateAttestedNodeEventForTesting(context.Background(), &datastore.AttestedNodeEvent{EventID: 1, SpiffeID: "node"}))

	require.Eventually(t, func() bool {
		return len(entryEvents(t, ds)) == 0 && len(nodeEventSpiffeIDs(t, ds, datastore.RequireCurrent)) == 0
	}, 5*time.Second, 10*time.Millisecond)

	require.NoError(t, ds.Close())
	require.Nil(t, ds.stopPruner)
}

func TestEventPrunerEnforcesMinInterval(t *testing.T) {
	setMinPruneInterval(t, time.Hour)
	path := sqlitePath(t)
	log, _ := test.NewNullLogger()
	ds := New(log)
	ds.SetPruneEventsOlderThan(time.Nanosecond)
	t.Cleanup(func() { require.NoError(t, ds.Close()) })

	configure(t, ds, fmt.Sprintf("database_type = \"sqlite3\"\nconnection_string = %q\n", path))
	require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "entry"}))

	time.Sleep(100 * time.Millisecond)
	require.Len(t, entryEvents(t, ds), 1)
}

func setMinPruneInterval(t *testing.T, d time.Duration) {
	old := minPruneInterval
	minPruneInterval = d
	t.Cleanup(func() { minPruneInterval = old })
}

func newEventsTestPlugin(t *testing.T) *Plugin {
	path := sqlitePath(t)
	ds := newSQLitePlugin(t)
	configure(t, ds, fmt.Sprintf("database_type = \"sqlite3\"\nconnection_string = %q\n", path))
	return ds
}

// entryEvents returns the registration entry events in ID order.
func entryEvents(t *testing.T, ds *Plugin) []changefeed.Event {
	t.Helper()
	db, err := ds.readDB(datastore.RequireCurrent)
	require.NoError(t, err)
	events, err := queryEvents(db.DB, RegisteredEntryEvent{}.TableName(), "entry_id", "1 = 1")
	require.NoError(t, err)
	return events
}

// nodeEventSpiffeIDs returns the SPIFFE IDs of the attested node events in ID order.
func nodeEventSpiffeIDs(t *testing.T, ds *Plugin, consistency datastore.DataConsistency) []string {
	t.Helper()
	db, err := ds.readDB(consistency)
	require.NoError(t, err)
	events, err := queryEvents(db.DB, AttestedNodeEvent{}.TableName(), "spiffe_id", "1 = 1")
	require.NoError(t, err)
	return eventKeys(events)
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

func eventKeys(events []changefeed.Event) []string {
	keys := make([]string, len(events))
	for i, event := range events {
		keys[i] = event.Key
	}
	return keys
}
