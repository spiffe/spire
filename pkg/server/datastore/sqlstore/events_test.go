package sqlstore

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/stretchr/testify/require"
)

func TestFetchChangesCancellationDoesNotAdvanceTracker(t *testing.T) {
	ds := newTestPlugin(t)
	require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{
		EventID: 1,
		EntryID: "entry",
	}))

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ds.FetchRegistrationEntryChanges(canceled, &datastore.FetchRegistrationEntryChangesRequest{})
	require.ErrorIs(t, err, context.Canceled)

	resp, err := ds.FetchRegistrationEntryChanges(context.Background(), &datastore.FetchRegistrationEntryChangesRequest{})
	require.NoError(t, err)
	require.Equal(t, []string{"entry"}, resp.EntryIDs)
}

func TestFetchChangesExpiresGap(t *testing.T) {
	ds, now := newGapTestPlugin(t)

	*now = now.Add(time.Minute)
	resp, err := ds.FetchAttestedNodeChanges(context.Background(), &datastore.FetchAttestedNodeChangesRequest{})
	require.NoError(t, err)
	require.Empty(t, resp.SpiffeIDs)
	require.Empty(t, ds.attestedNodeChanges.pending)
}

func TestFetchChangesLooksUpExpiredGapOnce(t *testing.T) {
	ds, now := newGapTestPlugin(t)

	*now = now.Add(time.Minute)
	require.NoError(t, ds.CreateAttestedNodeEventForTesting(context.Background(), &datastore.AttestedNodeEvent{EventID: 2, SpiffeID: "two"}))
	resp, err := ds.FetchAttestedNodeChanges(context.Background(), &datastore.FetchAttestedNodeChangesRequest{})
	require.NoError(t, err)
	require.Equal(t, []string{"two"}, resp.SpiffeIDs)
	require.Empty(t, ds.attestedNodeChanges.pending)
}

// newGapTestPlugin returns a plugin tracking a pending gap at event 2.
func newGapTestPlugin(t *testing.T) (*Plugin, *time.Time) {
	ds := newTestPlugin(t)
	ds.SetEventTimeout(time.Minute)
	now := time.Now()
	ds.now = func() time.Time { return now }

	require.NoError(t, ds.CreateAttestedNodeEventForTesting(context.Background(), &datastore.AttestedNodeEvent{EventID: 1, SpiffeID: "one"}))
	_, err := ds.FetchAttestedNodeChanges(context.Background(), &datastore.FetchAttestedNodeChangesRequest{})
	require.NoError(t, err)
	require.NoError(t, ds.CreateAttestedNodeEventForTesting(context.Background(), &datastore.AttestedNodeEvent{EventID: 3, SpiffeID: "three"}))
	_, err = ds.FetchAttestedNodeChanges(context.Background(), &datastore.FetchAttestedNodeChangesRequest{})
	require.NoError(t, err)
	require.Len(t, ds.attestedNodeChanges.pending, 1)
	return ds, &now
}

func TestFetchChangesConcurrentCallsDeduplicate(t *testing.T) {
	ds := newTestPlugin(t)
	for eventID := uint(1); eventID <= 10; eventID++ {
		require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{
			EventID: eventID,
			EntryID: "entry",
		}))
	}

	var wg sync.WaitGroup
	results := make(chan []string, 20)
	for range 20 {
		wg.Go(func() {
			resp, err := ds.FetchRegistrationEntryChanges(context.Background(), &datastore.FetchRegistrationEntryChangesRequest{})
			require.NoError(t, err)
			results <- resp.EntryIDs
		})
	}
	wg.Wait()
	close(results)

	var keys []string
	for result := range results {
		keys = append(keys, result...)
	}
	require.Equal(t, []string{"entry"}, keys)
}

func TestFetchChangeStreamsAreIndependent(t *testing.T) {
	ds := newTestPlugin(t)
	ds.registrationEntryChanges.mu.Lock()
	locked := true
	defer func() {
		if locked {
			ds.registrationEntryChanges.mu.Unlock()
		}
	}()

	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, err := ds.FetchRegistrationEntryChanges(context.Background(), &datastore.FetchRegistrationEntryChangesRequest{})
		done <- err
	}()
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := ds.FetchAttestedNodeChanges(ctx, &datastore.FetchAttestedNodeChangesRequest{})
	require.NoError(t, err)

	ds.registrationEntryChanges.mu.Unlock()
	locked = false
	require.NoError(t, <-done)
}

func TestFetchChangesUsesReplicaOnlyForForwardScan(t *testing.T) {
	primary := newTestPlugin(t)
	replica := newTestPlugin(t)
	primary.roDb = replica.db

	require.NoError(t, primary.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "primary-startup"}))
	require.NoError(t, replica.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 2, EntryID: "replica"}))

	resp, err := primary.FetchRegistrationEntryChanges(context.Background(), &datastore.FetchRegistrationEntryChangesRequest{})
	require.NoError(t, err)
	require.Equal(t, []string{"replica"}, resp.EntryIDs)

	// Lower-ID startup backfill is resolved against the primary.
	resp, err = primary.FetchRegistrationEntryChanges(context.Background(), &datastore.FetchRegistrationEntryChangesRequest{})
	require.NoError(t, err)
	require.Equal(t, []string{"primary-startup"}, resp.EntryIDs)

	require.NoError(t, primary.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 3, EntryID: "primary-gap"}))
	require.NoError(t, replica.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 4, EntryID: "replica-next"}))
	resp, err = primary.FetchRegistrationEntryChanges(context.Background(), &datastore.FetchRegistrationEntryChangesRequest{})
	require.NoError(t, err)
	require.Equal(t, []string{"replica-next"}, resp.EntryIDs)
	require.Len(t, primary.registrationEntryChanges.pending, 1)

	// Missing IDs are also resolved against the primary.
	resp, err = primary.FetchRegistrationEntryChanges(context.Background(), &datastore.FetchRegistrationEntryChangesRequest{})
	require.NoError(t, err)
	require.Equal(t, []string{"primary-gap"}, resp.EntryIDs)
	require.Empty(t, primary.registrationEntryChanges.pending)
}

func TestFetchChangesSkippedEventErrorDoesNotBlockNewEvents(t *testing.T) {
	primary := newTestPlugin(t)
	replica := newTestPlugin(t)
	primary.SetEventTimeout(time.Minute)
	primary.roDb = replica.db
	now := time.Now()
	primary.now = func() time.Time { return now }
	req := &datastore.FetchRegistrationEntryChangesRequest{}

	require.NoError(t, replica.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "one"}))
	_, err := primary.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)

	// Move past the startup window so only the skipped event lookup uses the primary.
	now = now.Add(2 * time.Minute)
	require.NoError(t, replica.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 3, EntryID: "three"}))
	resp, err := primary.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []string{"three"}, resp.EntryIDs)
	require.Len(t, primary.registrationEntryChanges.pending, 1)

	require.NoError(t, primary.RawExec("DROP TABLE registered_entries_events"))
	require.NoError(t, replica.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 4, EntryID: "four"}))
	resp, err = primary.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []string{"four"}, resp.EntryIDs)
	require.Len(t, primary.registrationEntryChanges.pending, 1)
}

func TestFetchChangesLookupFailureAfterDeadlineKeepsGap(t *testing.T) {
	primary := newTestPlugin(t)
	replica := newTestPlugin(t)
	primary.SetEventTimeout(time.Minute)
	primary.roDb = replica.db
	now := time.Now()
	primary.now = func() time.Time { return now }
	req := &datastore.FetchRegistrationEntryChangesRequest{}

	require.NoError(t, replica.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "one"}))
	_, err := primary.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)

	// Move past the startup window so only the skipped event lookup uses the primary.
	now = now.Add(2 * time.Minute)
	require.NoError(t, replica.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 3, EntryID: "three"}))
	_, err = primary.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Len(t, primary.registrationEntryChanges.pending, 1)

	// The lookup fails after the gap's deadline while the forward scan succeeds.
	now = now.Add(2 * time.Minute)
	require.NoError(t, primary.RawExec("ALTER TABLE registered_entries_events RENAME TO registered_entries_events_hidden"))
	require.NoError(t, replica.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 4, EntryID: "four"}))
	resp, err := primary.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []string{"four"}, resp.EntryIDs)
	require.Len(t, primary.registrationEntryChanges.pending, 1)

	// Once lookups work again the skipped event is still found.
	require.NoError(t, primary.RawExec("ALTER TABLE registered_entries_events_hidden RENAME TO registered_entries_events"))
	require.NoError(t, primary.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 2, EntryID: "two"}))
	resp, err = primary.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []string{"two"}, resp.EntryIDs)
	require.Empty(t, primary.registrationEntryChanges.pending)
}

func TestFetchChangesStartupWindow(t *testing.T) {
	ds := newTestPlugin(t)
	ds.SetEventTimeout(time.Minute)
	now := time.Now()
	ds.now = func() time.Time { return now }
	req := &datastore.FetchRegistrationEntryChangesRequest{}
	create := func(eventID uint, entryID string) {
		require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: eventID, EntryID: entryID}))
	}

	// No event has been seen yet, so there is nothing to backfill.
	resp, err := ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Empty(t, resp.EntryIDs)

	create(4, "four")
	resp, err = ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []string{"four"}, resp.EntryIDs)

	// Events below the first one are backfilled together with new events.
	create(2, "two")
	create(3, "three")
	create(5, "five")
	resp, err = ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"two", "three", "five"}, resp.EntryIDs)

	// Backfilled events are reported only once.
	resp, err = ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Empty(t, resp.EntryIDs)

	// Just before the window closes, a new low event is still found while the
	// previously seen ones stay suppressed.
	now = now.Add(time.Minute - time.Nanosecond)
	create(1, "one")
	resp, err = ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []string{"one"}, resp.EntryIDs)

	// Once the window closes, events below the first one are ignored, but new
	// events are still reported.
	require.NoError(t, ds.DeleteRegistrationEntryEventForTesting(context.Background(), 1))
	now = now.Add(time.Nanosecond)
	create(1, "late")
	create(6, "six")
	resp, err = ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []string{"six"}, resp.EntryIDs)
	require.Nil(t, ds.registrationEntryChanges.startupSeen)
}

func TestFetchChangesTracksMultipleGaps(t *testing.T) {
	ds := newTestPlugin(t)
	ds.SetEventTimeout(time.Minute)
	now := time.Now()
	ds.now = func() time.Time { return now }
	req := &datastore.FetchAttestedNodeChangesRequest{}
	create := func(eventID uint) {
		require.NoError(t, ds.CreateAttestedNodeEventForTesting(context.Background(), &datastore.AttestedNodeEvent{EventID: eventID, SpiffeID: fmt.Sprintf("node-%d", eventID)}))
	}
	pending := func() []uint {
		return slices.Sorted(maps.Keys(ds.attestedNodeChanges.pending))
	}

	create(1)
	_, err := ds.FetchAttestedNodeChanges(context.Background(), req)
	require.NoError(t, err)
	// Close the startup window so only gap tracking is exercised.
	now = now.Add(time.Hour)

	// Two skip regions in a single scan: 2 and 5-7.
	create(3)
	create(4)
	create(8)
	resp, err := ds.FetchAttestedNodeChanges(context.Background(), req)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"node-3", "node-4", "node-8"}, resp.SpiffeIDs)
	require.Equal(t, []uint{2, 5, 6, 7}, pending())

	// Events that are not found stay pending before their deadline.
	now = now.Add(30 * time.Second)
	resp, err = ds.FetchAttestedNodeChanges(context.Background(), req)
	require.NoError(t, err)
	require.Empty(t, resp.SpiffeIDs)
	require.Equal(t, []uint{2, 5, 6, 7}, pending())

	// Only the skipped events that showed up are reported and released. A
	// later gap gets its own deadline.
	create(5)
	create(7)
	create(10)
	resp, err = ds.FetchAttestedNodeChanges(context.Background(), req)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"node-5", "node-7", "node-10"}, resp.SpiffeIDs)
	require.Equal(t, []uint{2, 6, 9}, pending())

	// The first gaps expire; the later one is still within its deadline.
	now = now.Add(30 * time.Second)
	resp, err = ds.FetchAttestedNodeChanges(context.Background(), req)
	require.NoError(t, err)
	require.Empty(t, resp.SpiffeIDs)
	require.Equal(t, []uint{9}, pending())

	create(9)
	resp, err = ds.FetchAttestedNodeChanges(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []string{"node-9"}, resp.SpiffeIDs)
	require.Empty(t, pending())
}

func TestFetchChangesResolvesGapsAcrossLookupChunks(t *testing.T) {
	ds := newTestPlugin(t)
	now := time.Now()
	ds.now = func() time.Time { return now }
	req := &datastore.FetchRegistrationEntryChangesRequest{}
	create := func(eventID uint) {
		require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: eventID, EntryID: fmt.Sprintf("entry-%d", eventID)}))
	}

	create(1)
	_, err := ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	// Close the startup window so only gap tracking is exercised.
	now = now.Add(time.Hour)

	// Skip enough IDs that the lookup needs three queries, the last partial.
	const gap = 2*maxEventIDQuerySize + 200
	last := uint(gap + 2)
	create(last)
	resp, err := ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []string{fmt.Sprintf("entry-%d", last)}, resp.EntryIDs)
	require.Len(t, ds.registrationEntryChanges.pending, gap)

	// Resolve IDs at the edges of every chunk.
	resolved := []uint{2, maxEventIDQuerySize + 1, maxEventIDQuerySize + 2, 2*maxEventIDQuerySize + 1, 2*maxEventIDQuerySize + 2, last - 1}
	expected := make([]string, 0, len(resolved))
	for _, eventID := range resolved {
		create(eventID)
		expected = append(expected, fmt.Sprintf("entry-%d", eventID))
	}
	resp, err = ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.ElementsMatch(t, expected, resp.EntryIDs)
	require.Len(t, ds.registrationEntryChanges.pending, gap-len(resolved))
	for _, eventID := range resolved {
		require.NotContains(t, ds.registrationEntryChanges.pending, eventID)
	}
}

func TestFetchChangesDeadlinesStartAfterScan(t *testing.T) {
	ds := newTestPlugin(t)
	ds.SetEventTimeout(time.Minute)
	start := time.Now()
	// The first read of the clock in each call is taken before the queries
	// and the second one after them; make the queries appear to take 45s.
	var clock []time.Time
	ds.now = func() time.Time {
		now := clock[0]
		if len(clock) > 1 {
			clock = clock[1:]
		}
		return now
	}
	req := &datastore.FetchRegistrationEntryChangesRequest{}
	create := func(eventID uint, entryID string) {
		require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: eventID, EntryID: entryID}))
	}

	create(2, "two")
	clock = []time.Time{start, start.Add(45 * time.Second)}
	resp, err := ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, []string{"two"}, resp.EntryIDs)

	// A minute after the call started, but not after its scan finished, the
	// startup window is still open.
	create(1, "one")
	create(4, "four")
	clock = []time.Time{start.Add(70 * time.Second), start.Add(115 * time.Second)}
	resp, err = ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"one", "four"}, resp.EntryIDs)
	require.Len(t, ds.registrationEntryChanges.pending, 1)

	// The same holds for the deadline of the gap that scan discovered.
	clock = []time.Time{start.Add(140 * time.Second)}
	resp, err = ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Empty(t, resp.EntryIDs)
	require.Len(t, ds.registrationEntryChanges.pending, 1)

	clock = []time.Time{start.Add(175 * time.Second)}
	_, err = ds.FetchRegistrationEntryChanges(context.Background(), req)
	require.NoError(t, err)
	require.Empty(t, ds.registrationEntryChanges.pending)
}

func TestConfigureResetsTrackersOnlyOnSuccess(t *testing.T) {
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
	require.NoError(t, ds.CreateRegistrationEntryEventForTesting(context.Background(), &datastore.RegistrationEntryEvent{EventID: 1, EntryID: "one"}))

	resp, err := ds.FetchRegistrationEntryChanges(context.Background(), &datastore.FetchRegistrationEntryChangesRequest{})
	require.NoError(t, err)
	require.Equal(t, []string{"one"}, resp.EntryIDs)

	require.Error(t, ds.Configure(context.Background(), `database_type = "invalid"`))
	resp, err = ds.FetchRegistrationEntryChanges(context.Background(), &datastore.FetchRegistrationEntryChangesRequest{})
	require.NoError(t, err)
	require.Empty(t, resp.EntryIDs)

	require.NoError(t, ds.Configure(context.Background(), configuration))
	resp, err = ds.FetchRegistrationEntryChanges(context.Background(), &datastore.FetchRegistrationEntryChangesRequest{})
	require.NoError(t, err)
	require.Equal(t, []string{"one"}, resp.EntryIDs)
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
