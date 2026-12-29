// Package changefeed reports the changes recorded in a datastore event table
// to consumers, tracking the position of each one.
// Once the v1 sqlstore is removed, this could be folded into the v2 sqlstore.
package changefeed

import (
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	// defaultEventTimeout is how long a skipped event ID is looked for,
	// unless the Feed is given another timeout.
	defaultEventTimeout = 15 * time.Minute

	// maxIDsPerLookup is the most IDs passed to one Reader.ByID call.
	maxIDsPerLookup = 500

	// trackerIdleTimeout is how long an unused tracker is kept. Dropping one
	// that is still in use only costs its consumer a reset.
	trackerIdleTimeout = time.Hour
)

// Event is one row of an event table
type Event struct {
	ID  uint
	Key string
}

// Reader reads one event table through the connections of a single fetch.
type Reader interface {
	// Before returns the events with an ID below id. It must read the
	// primary database.
	Before(ctx context.Context, id uint) ([]Event, error)
	// ByID returns the events among ids, of which there are at most
	// maxIDsPerLookup. It must read the primary database.
	ByID(ctx context.Context, ids []uint) ([]Event, error)
	// After returns the events with an ID above id in ascending ID order. It
	// may read a replica.
	After(ctx context.Context, id uint) ([]Event, error)
}

// Changes is the result of a fetch.
type Changes struct {
	// Keys are the keys of the events found since the previous fetch. It is
	// empty if Reset is set.
	Keys []string
	// Cursor is the cursor to pass to the next fetch.
	Cursor string
	// Reset is set if the changes since the request's cursor are not known.
	// The consumer must load the full state after receiving Cursor.
	Reset bool
	// Pending is the number of skipped event IDs still being looked for.
	Pending int
}

// tracker is one consumer's place in one event table.
type tracker struct {
	id    string
	table string
	// lastUsed is guarded by Feed.mu
	lastUsed time.Time

	// mu serializes the fetches of the consumer and guards the fields below
	mu sync.Mutex

	// seq counts the successful fetches. A cursor with another number means
	// that the consumer missed the result of a fetch.
	seq uint64

	// firstEventID is the first event the consumer saw. Until
	// startupDeadline, events below it are still reported, once each; the
	// ones already reported are in startupSeen.
	firstEventID    uint
	startupDeadline time.Time
	startupSeen     map[uint]struct{}

	// lastEventID is the highest event the consumer has seen. pending maps
	// the IDs skipped below it to the time until which they are looked for.
	lastEventID uint
	pending     map[uint]time.Time
}

func (t *tracker) cursor() string {
	return fmt.Sprintf("%s:%d", t.id, t.seq)
}

// Feed tracks the consumers of a datastore's event tables. It is safe for
// concurrent use.
type Feed struct {
	log          logrus.FieldLogger
	now          func() time.Time
	eventTimeout time.Duration

	mu       sync.Mutex
	trackers map[string]*tracker
}

// New returns a Feed that reads the time from now.
func New(log logrus.FieldLogger, now func() time.Time) *Feed {
	return &Feed{
		log:          log,
		now:          now,
		eventTimeout: defaultEventTimeout,
		trackers:     make(map[string]*tracker),
	}
}

// SetEventTimeout sets how long a skipped event ID is looked for. It must be
// called before the first fetch.
func (f *Feed) SetEventTimeout(eventTimeout time.Duration) {
	f.eventTimeout = eventTimeout
}

// Reset drops every tracker, so the next fetch of each consumer is a reset.
func (f *Feed) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.trackers)
}

// Fetch returns the changes in table since the fetch that returned cursor. If
// cursor is empty, or is not the latest one of a known consumer, it starts
// tracking a new consumer from the current end of the table and returns a
// reset.
//
// A fetch that fails can be retried with the same cursor. If the result of a
// successful one is lost, the next fetch is a reset.
//
// open is called once, after the tracker is looked up or stored, for a Reader
// bound to the connections the datastore currently uses. If Reset is called
// while those connections are replaced, a position read through the previous
// ones is never used with the new ones.
func (f *Feed) Fetch(ctx context.Context, table, cursor string, open func() (Reader, error)) (*Changes, error) {
	now := f.now()

	if t := f.lookupTracker(cursor, now); t != nil {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.table == table && t.cursor() == cursor {
			keys, err := f.advance(ctx, t, now, open)
			if err != nil {
				return nil, err
			}
			return &Changes{Keys: keys, Cursor: t.cursor(), Pending: len(t.pending)}, nil
		}
		f.removeTracker(t)
	}

	t := f.addTracker(table, now)
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := f.advance(ctx, t, now, open); err != nil {
		f.removeTracker(t)
		return nil, err
	}
	return &Changes{Cursor: t.cursor(), Reset: true, Pending: len(t.pending)}, nil
}

func (f *Feed) lookupTracker(cursor string, now time.Time) *tracker {
	id, _, _ := strings.Cut(cursor, ":")
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.trackers[id]
	if t != nil {
		t.lastUsed = now
	}
	return t
}

// addTracker stores a new tracker, dropping the ones abandoned by their
// consumer.
func (f *Feed) addTracker(table string, now time.Time) *tracker {
	t := &tracker{
		id:       rand.Text(),
		table:    table,
		lastUsed: now,
		pending:  make(map[uint]time.Time),
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	maps.DeleteFunc(f.trackers, func(_ string, t *tracker) bool {
		return now.Sub(t.lastUsed) >= trackerIdleTimeout
	})
	f.trackers[t.id] = t
	return t
}

func (f *Feed) removeTracker(t *tracker) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.trackers, t.id)
}

// advance moves t past the events currently in its table and returns their
// keys. All reads are made before t is modified, so a failed call can be
// retried without losing changes. The caller must hold t.mu.
func (f *Feed) advance(ctx context.Context, t *tracker, now time.Time, open func() (Reader, error)) ([]string, error) {
	reader, err := open()
	if err != nil {
		return nil, err
	}

	var startupEvents []Event
	inStartup := t.firstEventID != 0 && now.Before(t.startupDeadline)
	if inStartup {
		startupEvents, err = reader.Before(ctx, t.firstEventID)
		if err != nil {
			return nil, err
		}
	}

	// Failing to resolve skipped events must not block new events; the
	// skipped events stay pending, even past their deadline, and are retried
	// on the next fetch.
	lookupSucceeded := true
	resolvedEvents, err := lookup(ctx, reader, t.pending)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		f.log.WithError(err).WithField("table", t.table).Error("Failed to fetch skipped events")
		resolvedEvents = nil
		lookupSucceeded = false
	}

	forwardEvents, err := reader.After(ctx, t.lastEventID)
	if err != nil {
		return nil, err
	}
	// Deadlines for what this scan discovers are measured from after the scan:
	// an event with a lower ID may still be committed after the scan's
	// snapshot, however long the scan itself took.
	deadline := f.now().Add(f.eventTimeout)

	changed := make(map[string]struct{})
	if !inStartup {
		t.startupSeen = nil
	}
	for _, event := range startupEvents {
		if _, ok := t.startupSeen[event.ID]; ok {
			continue
		}
		t.startupSeen[event.ID] = struct{}{}
		changed[event.Key] = struct{}{}
	}

	for _, event := range resolvedEvents {
		delete(t.pending, event.ID)
		changed[event.Key] = struct{}{}
	}

	// Expire only after a successful lookup so each skipped event is checked
	// at least once; a failed lookup says nothing about whether it exists.
	if lookupSucceeded {
		maps.DeleteFunc(t.pending, func(_ uint, deadline time.Time) bool {
			return !now.Before(deadline)
		})
	}

	for _, event := range forwardEvents {
		if t.firstEventID == 0 {
			t.firstEventID = event.ID
			t.startupDeadline = deadline
			t.startupSeen = make(map[uint]struct{})
		} else {
			for skipped := t.lastEventID + 1; skipped < event.ID; skipped++ {
				t.pending[skipped] = deadline
			}
		}
		t.lastEventID = event.ID
		changed[event.Key] = struct{}{}
	}

	t.seq++
	return slices.Collect(maps.Keys(changed)), nil
}

// lookup returns the events among the pending IDs, in batches of at most
// maxIDsPerLookup.
func lookup(ctx context.Context, reader Reader, pending map[uint]time.Time) ([]Event, error) {
	var events []Event
	for chunk := range slices.Chunk(slices.Sorted(maps.Keys(pending)), maxIDsPerLookup) {
		chunkEvents, err := reader.ByID(ctx, chunk)
		if err != nil {
			return nil, err
		}
		events = append(events, chunkEvents...)
	}
	return events, nil
}
