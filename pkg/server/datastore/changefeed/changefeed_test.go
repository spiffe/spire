package changefeed

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testTable = "events"

func TestFetchReportsNewEventsOnce(t *testing.T) {
	f, table, _ := newTestFeed(t)
	cursor := start(t, f, table)

	require.Empty(t, fetch(t, f, table, &cursor))

	table.add(1, "one")
	table.add(2, "two")
	require.ElementsMatch(t, []string{"one", "two"}, fetch(t, f, table, &cursor))
	require.Empty(t, fetch(t, f, table, &cursor))

	table.add(3, "three")
	require.Equal(t, []string{"three"}, fetch(t, f, table, &cursor))
}

func TestFetchReportsEachKeyOnce(t *testing.T) {
	f, table, _ := newTestFeed(t)
	cursor := start(t, f, table)
	table.add(1, "entry")
	table.add(2, "entry")

	require.Equal(t, []string{"entry"}, fetch(t, f, table, &cursor))
}

func TestFetchFirstCallIsReset(t *testing.T) {
	f, table, _ := newTestFeed(t)
	table.add(1, "one")
	table.add(3, "three")

	cursor := start(t, f, table)
	require.Empty(t, fetch(t, f, table, &cursor))

	// The scan made for the reset also finds the gaps in the stored events.
	require.Equal(t, []uint{2}, pendingIDs(t, f, cursor))
	table.add(2, "two")
	table.add(4, "four")
	require.ElementsMatch(t, []string{"two", "four"}, fetch(t, f, table, &cursor))
}

func TestFetchConsumersAreIndependent(t *testing.T) {
	f, table, _ := newTestFeed(t)
	first := start(t, f, table)
	second := start(t, f, table)

	table.add(1, "one")
	require.Equal(t, []string{"one"}, fetch(t, f, table, &first))
	table.add(2, "two")
	require.Equal(t, []string{"two"}, fetch(t, f, table, &first))

	// A second consumer sees every change, whatever the first one consumed.
	require.ElementsMatch(t, []string{"one", "two"}, fetch(t, f, table, &second))
}

func TestFetchConcurrentCallsWithOneCursor(t *testing.T) {
	f, table, _ := newTestFeed(t)
	cursor := start(t, f, table)
	table.add(1, "one")

	var wg sync.WaitGroup
	results := make(chan *Changes, 20)
	for range 20 {
		wg.Go(func() {
			changes, err := f.Fetch(context.Background(), testTable, cursor, table.open)
			if assert.NoError(t, err) {
				results <- changes
			}
		})
	}
	wg.Wait()
	close(results)

	// One call gets the change, and every other one is told it missed it. No
	// call comes back empty without a reset.
	require.Len(t, results, 20)
	var found int
	for changes := range results {
		if !changes.Reset {
			require.Equal(t, []string{"one"}, changes.Keys)
			found++
		}
	}
	require.Equal(t, 1, found)
}

func TestFetchLostResultIsReset(t *testing.T) {
	f, table, _ := newTestFeed(t)
	cursor := start(t, f, table)
	table.add(1, "one")

	// The result of this fetch is lost: the consumer keeps its cursor.
	lost := cursor
	require.Equal(t, []string{"one"}, fetch(t, f, table, &lost))
	cursor = requireReset(t, f, table, cursor)

	// The new tracker replaces the old one.
	require.Len(t, f.trackers, 1)
	table.add(2, "two")
	require.Equal(t, []string{"two"}, fetch(t, f, table, &cursor))
}

func TestFetchFailureKeepsCursorUsable(t *testing.T) {
	f, table, _ := newTestFeed(t)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	notConfigured := func() (Reader, error) { return nil, errors.New("not configured") }

	// A failed first fetch leaves no tracker behind.
	_, err := f.Fetch(canceled, testTable, "", table.open)
	require.ErrorIs(t, err, context.Canceled)
	_, err = f.Fetch(context.Background(), testTable, "", notConfigured)
	require.EqualError(t, err, "not configured")
	require.Empty(t, f.trackers)

	cursor := start(t, f, table)
	table.add(1, "one")
	_, err = f.Fetch(canceled, testTable, cursor, table.open)
	require.ErrorIs(t, err, context.Canceled)
	_, err = f.Fetch(context.Background(), testTable, cursor, notConfigured)
	require.EqualError(t, err, "not configured")
	require.Equal(t, []string{"one"}, fetch(t, f, table, &cursor))
}

func TestFetchUnusableCursorIsReset(t *testing.T) {
	f, table, _ := newTestFeed(t)
	requireReset(t, f, table, "unknown")
	requireReset(t, f, table, "unknown:1")

	changes, err := f.Fetch(context.Background(), "other", start(t, f, table), table.open)
	require.NoError(t, err)
	require.True(t, changes.Reset)
}

func TestFetchDropsIdleTrackers(t *testing.T) {
	f, table, now := newTestFeed(t)
	idle := start(t, f, table)
	active := start(t, f, table)

	*now = now.Add(trackerIdleTimeout / 2)
	require.Empty(t, fetch(t, f, table, &active))

	// Starting another consumer drops only the tracker that was not used.
	*now = now.Add(trackerIdleTimeout / 2)
	start(t, f, table)
	require.Len(t, f.trackers, 2)
	require.Empty(t, fetch(t, f, table, &active))
	requireReset(t, f, table, idle)
}

func TestResetStartsEveryConsumerOver(t *testing.T) {
	f, table, _ := newTestFeed(t)
	first := start(t, f, table)
	second := start(t, f, table)

	f.Reset()
	require.Empty(t, f.trackers)
	requireReset(t, f, table, first)
	requireReset(t, f, table, second)
}

func TestResetDuringFetchInvalidatesCursor(t *testing.T) {
	f, table, _ := newTestFeed(t)
	// The datastore is reconfigured while the fetch runs: the position read
	// may describe the previous database.
	openAndReset := func() (Reader, error) {
		f.Reset()
		return table, nil
	}

	changes, err := f.Fetch(context.Background(), testTable, "", openAndReset)
	require.NoError(t, err)
	cursor := requireReset(t, f, table, changes.Cursor)

	changes, err = f.Fetch(context.Background(), testTable, cursor, openAndReset)
	require.NoError(t, err)
	requireReset(t, f, table, changes.Cursor)
}

func TestFetchStartupWindow(t *testing.T) {
	f, table, now := newTestFeed(t)
	cursor := start(t, f, table)

	// No event has been seen yet, so there is nothing to backfill.
	require.Empty(t, fetch(t, f, table, &cursor))

	table.add(4, "four")
	require.Equal(t, []string{"four"}, fetch(t, f, table, &cursor))

	// Events below the first one are backfilled together with new events.
	table.add(2, "two")
	table.add(3, "three")
	table.add(5, "five")
	require.ElementsMatch(t, []string{"two", "three", "five"}, fetch(t, f, table, &cursor))

	// Backfilled events are reported only once.
	require.Empty(t, fetch(t, f, table, &cursor))

	// Just before the window closes, a new low event is still found while the
	// previously seen ones stay suppressed.
	*now = now.Add(time.Minute - time.Nanosecond)
	table.add(1, "one")
	require.Equal(t, []string{"one"}, fetch(t, f, table, &cursor))

	// Once the window closes, events below the first one are ignored, but new
	// events are still reported.
	table.remove(1)
	*now = now.Add(time.Nanosecond)
	table.add(1, "late")
	table.add(6, "six")
	require.Equal(t, []string{"six"}, fetch(t, f, table, &cursor))
	require.Nil(t, trackerOf(t, f, cursor).startupSeen)
}

func TestFetchTracksMultipleGaps(t *testing.T) {
	f, table, now := newTestFeed(t)
	add := func(id uint) { table.add(id, fmt.Sprintf("event-%d", id)) }

	add(1)
	cursor := start(t, f, table)
	// Close the startup window so only gap tracking is exercised.
	*now = now.Add(2 * time.Minute)

	// Two skip regions in a single scan: 2 and 5-7.
	add(3)
	add(4)
	add(8)
	require.ElementsMatch(t, []string{"event-3", "event-4", "event-8"}, fetch(t, f, table, &cursor))
	require.Equal(t, []uint{2, 5, 6, 7}, pendingIDs(t, f, cursor))

	// Events that are not found stay pending before their deadline.
	*now = now.Add(30 * time.Second)
	require.Empty(t, fetch(t, f, table, &cursor))
	require.Equal(t, []uint{2, 5, 6, 7}, pendingIDs(t, f, cursor))

	// Only the skipped events that showed up are reported and released. A
	// later gap gets its own deadline.
	add(5)
	add(7)
	add(10)
	require.ElementsMatch(t, []string{"event-5", "event-7", "event-10"}, fetch(t, f, table, &cursor))
	require.Equal(t, []uint{2, 6, 9}, pendingIDs(t, f, cursor))

	// The first gaps expire; the later one is still within its deadline.
	*now = now.Add(30 * time.Second)
	require.Empty(t, fetch(t, f, table, &cursor))
	require.Equal(t, []uint{9}, pendingIDs(t, f, cursor))

	add(9)
	require.Equal(t, []string{"event-9"}, fetch(t, f, table, &cursor))
	require.Empty(t, pendingIDs(t, f, cursor))
}

func TestFetchExpiredGapIsLookedUpOnce(t *testing.T) {
	f, table, now := newTestFeed(t)
	table.add(1, "one")
	cursor := start(t, f, table)
	table.add(3, "three")
	fetch(t, f, table, &cursor)
	require.Equal(t, []uint{2}, pendingIDs(t, f, cursor))

	// At its deadline the gap is looked up one last time.
	*now = now.Add(time.Minute)
	table.add(2, "two")
	require.Equal(t, []string{"two"}, fetch(t, f, table, &cursor))
	require.Empty(t, pendingIDs(t, f, cursor))
}

func TestFetchLookupFailureDoesNotBlockNewEvents(t *testing.T) {
	f, table, now := newTestFeed(t)
	table.add(1, "one")
	cursor := start(t, f, table)
	table.add(3, "three")
	fetch(t, f, table, &cursor)

	// The lookup fails after the gap's deadline while the forward scan
	// succeeds: new events are reported and the gap is kept.
	*now = now.Add(2 * time.Minute)
	table.setByIDErr(errors.New("lookup failed"))
	table.add(4, "four")
	require.Equal(t, []string{"four"}, fetch(t, f, table, &cursor))
	require.Equal(t, []uint{2}, pendingIDs(t, f, cursor))

	// Once lookups work again the skipped event is still found.
	table.setByIDErr(nil)
	table.add(2, "two")
	require.Equal(t, []string{"two"}, fetch(t, f, table, &cursor))
	require.Empty(t, pendingIDs(t, f, cursor))
}

func TestFetchLooksUpGapsInBatches(t *testing.T) {
	f, table, now := newTestFeed(t)
	add := func(id uint) { table.add(id, fmt.Sprintf("event-%d", id)) }

	add(1)
	cursor := start(t, f, table)
	*now = now.Add(2 * time.Minute)

	// Skip enough IDs that the lookup needs three batches, the last partial.
	const gap = 2*maxIDsPerLookup + 200
	last := uint(gap + 2)
	add(last)
	require.Equal(t, []string{fmt.Sprintf("event-%d", last)}, fetch(t, f, table, &cursor))
	require.Len(t, pendingIDs(t, f, cursor), gap)

	// Resolve IDs at the edges of every batch.
	resolved := []uint{2, maxIDsPerLookup + 1, maxIDsPerLookup + 2, 2*maxIDsPerLookup + 1, 2*maxIDsPerLookup + 2, last - 1}
	expected := make([]string, 0, len(resolved))
	for _, id := range resolved {
		add(id)
		expected = append(expected, fmt.Sprintf("event-%d", id))
	}
	table.resetByIDCalls()
	require.ElementsMatch(t, expected, fetch(t, f, table, &cursor))
	require.Equal(t, []int{maxIDsPerLookup, maxIDsPerLookup, 200}, table.byIDCallSizes())
	require.Len(t, pendingIDs(t, f, cursor), gap-len(resolved))
}

func TestFetchDeadlinesStartAfterScan(t *testing.T) {
	log, _ := test.NewNullLogger()
	begin := time.Now()
	// The first read of the clock in each fetch is taken before the reads and
	// the others after them; make the reads appear to take 45s.
	var clock []time.Time
	f := New(log, func() time.Time {
		now := clock[0]
		if len(clock) > 1 {
			clock = clock[1:]
		}
		return now
	})
	f.SetEventTimeout(time.Minute)
	table := newFakeTable()

	table.add(2, "two")
	clock = []time.Time{begin, begin.Add(45 * time.Second)}
	cursor := start(t, f, table)

	// A minute after the fetch started, but not after its scan finished, the
	// startup window is still open.
	table.add(1, "one")
	table.add(4, "four")
	clock = []time.Time{begin.Add(70 * time.Second), begin.Add(115 * time.Second)}
	require.ElementsMatch(t, []string{"one", "four"}, fetch(t, f, table, &cursor))
	require.Equal(t, []uint{3}, pendingIDs(t, f, cursor))

	// The same holds for the deadline of the gap that scan discovered.
	clock = []time.Time{begin.Add(140 * time.Second)}
	require.Empty(t, fetch(t, f, table, &cursor))
	require.Equal(t, []uint{3}, pendingIDs(t, f, cursor))

	clock = []time.Time{begin.Add(175 * time.Second)}
	fetch(t, f, table, &cursor)
	require.Empty(t, pendingIDs(t, f, cursor))
}

// newTestFeed returns a Feed with a one minute event timeout, an empty table
// and the time the Feed reads, which the test can move.
func newTestFeed(t *testing.T) (*Feed, *fakeTable, *time.Time) {
	t.Helper()
	log, _ := test.NewNullLogger()
	now := time.Now()
	f := New(log, func() time.Time { return now })
	f.SetEventTimeout(time.Minute)
	return f, newFakeTable(), &now
}

// start registers a consumer and returns its first cursor.
func start(t *testing.T, f *Feed, table *fakeTable) string {
	t.Helper()
	return requireReset(t, f, table, "")
}

// requireReset checks that fetching with cursor is a reset, and returns the
// new cursor.
func requireReset(t *testing.T, f *Feed, table *fakeTable, cursor string) string {
	t.Helper()
	changes, err := f.Fetch(context.Background(), testTable, cursor, table.open)
	require.NoError(t, err)
	require.True(t, changes.Reset)
	require.Empty(t, changes.Keys)
	require.NotEqual(t, cursor, changes.Cursor)
	return changes.Cursor
}

// fetch fetches the changes after *cursor, which must be known, and moves
// *cursor on, as a consumer does.
func fetch(t *testing.T, f *Feed, table *fakeTable, cursor *string) []string {
	t.Helper()
	changes, err := f.Fetch(context.Background(), testTable, *cursor, table.open)
	require.NoError(t, err)
	require.False(t, changes.Reset)
	require.Len(t, trackerOf(t, f, changes.Cursor).pending, changes.Pending)
	*cursor = changes.Cursor
	return changes.Keys
}

func trackerOf(t *testing.T, f *Feed, cursor string) *tracker {
	t.Helper()
	id, _, _ := strings.Cut(cursor, ":")
	require.Contains(t, f.trackers, id)
	return f.trackers[id]
}

func pendingIDs(t *testing.T, f *Feed, cursor string) []uint {
	t.Helper()
	return slices.Sorted(maps.Keys(trackerOf(t, f, cursor).pending))
}

// fakeTable is an in-memory event table.
type fakeTable struct {
	mu        sync.Mutex
	events    map[uint]string
	byIDErr   error
	byIDCalls [][]uint
}

func newFakeTable() *fakeTable {
	return &fakeTable{events: make(map[uint]string)}
}

func (t *fakeTable) open() (Reader, error) {
	return t, nil
}

func (t *fakeTable) add(id uint, key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events[id] = key
}

func (t *fakeTable) remove(id uint) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.events, id)
}

func (t *fakeTable) setByIDErr(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.byIDErr = err
}

func (t *fakeTable) resetByIDCalls() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.byIDCalls = nil
}

func (t *fakeTable) byIDCallSizes() []int {
	t.mu.Lock()
	defer t.mu.Unlock()
	sizes := make([]int, len(t.byIDCalls))
	for i, ids := range t.byIDCalls {
		sizes[i] = len(ids)
	}
	return sizes
}

func (t *fakeTable) Before(ctx context.Context, id uint) ([]Event, error) {
	return t.selectEvents(ctx, func(eventID uint) bool { return eventID < id })
}

func (t *fakeTable) ByID(ctx context.Context, ids []uint) ([]Event, error) {
	t.mu.Lock()
	err := t.byIDErr
	t.byIDCalls = append(t.byIDCalls, slices.Clone(ids))
	t.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return t.selectEvents(ctx, func(eventID uint) bool { return slices.Contains(ids, eventID) })
}

func (t *fakeTable) After(ctx context.Context, id uint) ([]Event, error) {
	return t.selectEvents(ctx, func(eventID uint) bool { return eventID > id })
}

func (t *fakeTable) selectEvents(ctx context.Context, keep func(uint) bool) ([]Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var events []Event
	for _, id := range slices.Sorted(maps.Keys(t.events)) {
		if keep(id) {
			events = append(events, Event{ID: id, Key: t.events[id]})
		}
	}
	return events, nil
}
