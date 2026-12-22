package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jinzhu/gorm"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/spiffe/spire/pkg/server/datastore/changefeed"
	"github.com/spiffe/spire/pkg/server/datastore/sqlcommon"
)

var minPruneInterval = time.Minute

func (ds *Plugin) FetchRegistrationEntryChanges(ctx context.Context, req *datastore.FetchRegistrationEntryChangesRequest) (*datastore.FetchRegistrationEntryChangesResponse, error) {
	if req == nil {
		return nil, errors.New("fetch registration entry changes request is required")
	}

	changes, err := ds.changes.Fetch(ctx, RegisteredEntryEvent{}.TableName(), req.Cursor, ds.eventReader(RegisteredEntryEvent{}.TableName(), "entry_id"))
	if err != nil {
		return nil, err
	}

	return &datastore.FetchRegistrationEntryChangesResponse{
		EntryIDs:      changes.Keys,
		Cursor:        changes.Cursor,
		Reset:         changes.Reset,
		PendingEvents: changes.Pending,
	}, nil
}

func (ds *Plugin) FetchAttestedNodeChanges(ctx context.Context, req *datastore.FetchAttestedNodeChangesRequest) (*datastore.FetchAttestedNodeChangesResponse, error) {
	if req == nil {
		return nil, errors.New("fetch attested node changes request is required")
	}

	changes, err := ds.changes.Fetch(ctx, AttestedNodeEvent{}.TableName(), req.Cursor, ds.eventReader(AttestedNodeEvent{}.TableName(), "spiffe_id"))
	if err != nil {
		return nil, err
	}

	return &datastore.FetchAttestedNodeChangesResponse{
		SpiffeIDs:     changes.Keys,
		Cursor:        changes.Cursor,
		Reset:         changes.Reset,
		PendingEvents: changes.Pending,
	}, nil
}

// eventReader returns a function that binds a reader of the event table to
// the connections in use when it is called.
func (ds *Plugin) eventReader(table, keyColumn string) func() (changefeed.Reader, error) {
	return func() (changefeed.Reader, error) {
		ds.mu.Lock()
		defer ds.mu.Unlock()
		if ds.db == nil {
			return nil, errors.New("datastore-sql: datastore is not configured")
		}
		reader := eventReader{primary: ds.db, forward: ds.db, table: table, keyColumn: keyColumn}
		if ds.roDb != nil {
			reader.forward = ds.roDb
		}
		return reader, nil
	}
}

// eventReader reads an event table. Lookups below or by ID read the primary,
// which has every committed event; the forward scan may read the replica.
type eventReader struct {
	primary   *sqlDB
	forward   *sqlDB
	table     string
	keyColumn string
}

func (r eventReader) Before(ctx context.Context, id uint) ([]changefeed.Event, error) {
	return queryEvents(ctx, r.primary, r.table, r.keyColumn, "id < ?", id)
}

func (r eventReader) After(ctx context.Context, id uint) ([]changefeed.Event, error) {
	return queryEvents(ctx, r.forward, r.table, r.keyColumn, "id > ?", id)
}

func (r eventReader) ByID(ctx context.Context, ids []uint) ([]changefeed.Event, error) {
	args := make([]any, len(ids))
	placeholders := make([]string, len(ids))
	for i, id := range ids {
		args[i] = id
		placeholders[i] = "?"
	}
	// The number of placeholders varies from call to call, so the query is
	// run directly instead of through the prepared statement cache.
	query := eventsQuery(r.primary, r.table, r.keyColumn, "id IN ("+strings.Join(placeholders, ",")+")")
	rows, err := r.primary.raw.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, sqlcommon.NewWrappedSQLError(err)
	}
	return scanEvents(rows)
}

func eventsQuery(db *sqlDB, table, keyColumn, predicate string) string {
	query := fmt.Sprintf("SELECT id, %s FROM %s WHERE %s ORDER BY id ASC", keyColumn, table, predicate)
	return maybeRebind(db.databaseType, query)
}

func queryEvents(ctx context.Context, db *sqlDB, table, keyColumn, predicate string, args ...any) ([]changefeed.Event, error) {
	rows, err := db.QueryContext(ctx, eventsQuery(db, table, keyColumn, predicate), args...)
	if err != nil {
		return nil, sqlcommon.NewWrappedSQLError(err)
	}
	return scanEvents(rows)
}

func scanEvents(rows *sql.Rows) ([]changefeed.Event, error) {
	defer rows.Close()

	var events []changefeed.Event
	for rows.Next() {
		var event changefeed.Event
		if err := rows.Scan(&event.ID, &event.Key); err != nil {
			return nil, sqlcommon.NewWrappedSQLError(err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, sqlcommon.NewWrappedSQLError(err)
	}
	return events, nil
}

// PruneEventsForTesting prunes events older than the given age.
func (ds *Plugin) PruneEventsForTesting(ctx context.Context, olderThan time.Duration) error {
	return ds.pruneEvents(ctx, olderThan)
}

func (ds *Plugin) pruneEvents(ctx context.Context, olderThan time.Duration) error {
	cutoff := ds.now().Add(-olderThan)
	return errors.Join(
		ds.withWriteTx(ctx, func(tx *gorm.DB) error {
			return pruneRegistrationEntryEvents(tx, cutoff)
		}),
		ds.withWriteTx(ctx, func(tx *gorm.DB) error {
			return pruneAttestedNodeEvents(tx, cutoff)
		}),
	)
}

// pruneInterval returns how often to prune events older than olderThan.
func pruneInterval(olderThan time.Duration) time.Duration {
	return max(olderThan/2, minPruneInterval)
}

func (ds *Plugin) startEventPruner() {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	if ds.pruneEventsOlderThan <= 0 || ds.stopPruner != nil {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	ds.stopPruner = func() {
		cancel()
		<-done
	}

	go func() {
		defer close(done)
		ticker := time.NewTicker(pruneInterval(ds.pruneEventsOlderThan))
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := ds.pruneEvents(ctx, ds.pruneEventsOlderThan); err != nil && ctx.Err() == nil {
					ds.log.WithError(err).Error("Failed to prune events")
				}
			}
		}
	}()
}

func (ds *Plugin) stopEventPruner() {
	ds.mu.Lock()
	stop := ds.stopPruner
	ds.stopPruner = nil
	ds.mu.Unlock()
	if stop != nil {
		stop()
	}
}
