package endpoints

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/pkg/server/authorizedentries"
	"github.com/spiffe/spire/pkg/server/cache/nodecache"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/spiffe/spire/test/clock"
	"github.com/spiffe/spire/test/fakes/fakedatastore"
	"github.com/spiffe/spire/test/fakes/fakemetrics"
	"github.com/stretchr/testify/require"
)

type hydrationFailingDataStore struct {
	datastore.DataStore
	failEntryHydration bool
	failNodeHydration  bool
}

func (ds *hydrationFailingDataStore) FetchRegistrationEntries(ctx context.Context, entryIDs []string) (map[string]*common.RegistrationEntry, error) {
	if ds.failEntryHydration {
		ds.failEntryHydration = false
		return nil, errors.New("entry hydration failed")
	}
	return ds.DataStore.FetchRegistrationEntries(ctx, entryIDs)
}

func (ds *hydrationFailingDataStore) ListAttestedNodes(ctx context.Context, req *datastore.ListAttestedNodesRequest) (*datastore.ListAttestedNodesResponse, error) {
	if ds.failNodeHydration && len(req.BySpiffeIDs) > 0 {
		ds.failNodeHydration = false
		return nil, errors.New("node hydration failed")
	}
	return ds.DataStore.ListAttestedNodes(ctx, req)
}

func TestRegistrationEntryHydrationQueueRetriesAndClearsOnCacheSwap(t *testing.T) {
	ctx := context.Background()
	log, _ := test.NewNullLogger()
	clk := clock.NewMock(t)
	baseDS := fakedatastore.New(t)
	ds := &hydrationFailingDataStore{DataStore: baseDS}
	cache := authorizedentries.NewCache(clk, "example.org")
	entries, err := buildRegistrationEntriesCache(ctx, log, fakemetrics.New(), ds, clk, cache, 100, 100)
	require.NoError(t, err)

	entry, err := baseDS.CreateRegistrationEntry(ctx, &common.RegistrationEntry{
		SpiffeId:  "spiffe://example.org/workload",
		ParentId:  "spiffe://example.org/agent",
		Selectors: []*common.Selector{{Type: "unix", Value: "uid:1000"}},
	})
	require.NoError(t, err)
	ds.failEntryHydration = true
	require.Error(t, entries.updateCache(ctx))
	require.Contains(t, entries.fetchEntries, entry.EntryId)

	require.NoError(t, entries.updateCache(ctx))
	require.Empty(t, entries.fetchEntries)
	require.Equal(t, 1, cache.Stats().EntriesByEntryID)

	_, err = baseDS.DeleteRegistrationEntry(ctx, entry.EntryId)
	require.NoError(t, err)
	require.NoError(t, entries.updateCache(ctx))
	require.Zero(t, cache.Stats().EntriesByEntryID)

	// A full reload covers pending changes, so the queue is dropped.
	other, err := baseDS.CreateRegistrationEntry(ctx, &common.RegistrationEntry{
		SpiffeId:  "spiffe://example.org/other",
		ParentId:  "spiffe://example.org/agent",
		Selectors: []*common.Selector{{Type: "unix", Value: "uid:1001"}},
	})
	require.NoError(t, err)
	ds.failEntryHydration = true
	require.Error(t, entries.updateCache(ctx))
	require.Contains(t, entries.fetchEntries, other.EntryId)

	entries.swapCache(authorizedentries.NewCache(clk, "example.org"))
	require.Empty(t, entries.fetchEntries)
}

func TestAttestedNodeHydrationQueueRetriesAndClearsOnCacheSwap(t *testing.T) {
	ctx := context.Background()
	log, _ := test.NewNullLogger()
	clk := clock.NewMock(t)
	baseDS := fakedatastore.New(t)
	ds := &hydrationFailingDataStore{DataStore: baseDS}
	cache := authorizedentries.NewCache(clk, "example.org")
	nodesCache, err := nodecache.New(ctx, log, baseDS, clk, false, true)
	require.NoError(t, err)
	nodes, err := buildAttestedNodesCache(ctx, log, fakemetrics.New(), ds, clk, cache, nodesCache, 100)
	require.NoError(t, err)

	spiffeID := "spiffe://example.org/agent"
	_, err = baseDS.CreateAttestedNode(ctx, &common.AttestedNode{
		SpiffeId:         spiffeID,
		CertSerialNumber: "serial",
		CertNotAfter:     time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(t, err)
	ds.failNodeHydration = true
	require.Error(t, nodes.updateCache(ctx))
	require.Contains(t, nodes.fetchNodes, spiffeID)
	require.NoError(t, nodes.updateCache(ctx))
	require.Empty(t, nodes.fetchNodes)
	require.Equal(t, 1, cache.Stats().AgentsByID)

	_, err = baseDS.DeleteAttestedNode(ctx, spiffeID)
	require.NoError(t, err)
	require.NoError(t, nodes.updateCache(ctx))
	require.Zero(t, cache.Stats().AgentsByID)

	// A full reload covers pending changes, so the queue is dropped.
	otherID := "spiffe://example.org/other"
	_, err = baseDS.CreateAttestedNode(ctx, &common.AttestedNode{
		SpiffeId:         otherID,
		CertSerialNumber: "other",
		CertNotAfter:     time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(t, err)
	ds.failNodeHydration = true
	require.Error(t, nodes.updateCache(ctx))
	require.Contains(t, nodes.fetchNodes, otherID)

	nodes.swapCache(authorizedentries.NewCache(clk, "example.org"))
	require.Empty(t, nodes.fetchNodes)
}

// resettingDataStore can drop the cursor of the next fetch, making it a reset,
// and fail the next listing of registration entries.
type resettingDataStore struct {
	datastore.DataStore
	resetEntries bool
	resetNodes   bool
	failList     bool
}

func (ds *resettingDataStore) FetchRegistrationEntryChanges(ctx context.Context, req *datastore.FetchRegistrationEntryChangesRequest) (*datastore.FetchRegistrationEntryChangesResponse, error) {
	if ds.resetEntries {
		ds.resetEntries = false
		req = &datastore.FetchRegistrationEntryChangesRequest{}
	}
	return ds.DataStore.FetchRegistrationEntryChanges(ctx, req)
}

func (ds *resettingDataStore) FetchAttestedNodeChanges(ctx context.Context, req *datastore.FetchAttestedNodeChangesRequest) (*datastore.FetchAttestedNodeChangesResponse, error) {
	if ds.resetNodes {
		ds.resetNodes = false
		req = &datastore.FetchAttestedNodeChangesRequest{}
	}
	return ds.DataStore.FetchAttestedNodeChanges(ctx, req)
}

func (ds *resettingDataStore) ListRegistrationEntries(ctx context.Context, req *datastore.ListRegistrationEntriesRequest) (*datastore.ListRegistrationEntriesResponse, error) {
	if ds.failList {
		ds.failList = false
		return nil, errors.New("list failed")
	}
	return ds.DataStore.ListRegistrationEntries(ctx, req)
}

func TestRunUpdateCacheTaskReloadsOnChangesReset(t *testing.T) {
	for _, tt := range []struct {
		name         string
		resetEntries bool
		resetNodes   bool
		failList     bool
		ticks        int
	}{
		{name: "entries", resetEntries: true, ticks: 1},
		{name: "nodes", resetNodes: true, ticks: 1},
		{name: "failed reload is retried", resetEntries: true, failList: true, ticks: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			log, _ := test.NewNullLogger()
			clk := clock.NewMock(t)
			ds := &resettingDataStore{DataStore: fakedatastore.New(t)}
			nodeCache, err := nodecache.New(ctx, log, ds, clk, false, true)
			require.NoError(t, err)

			ef, err := NewAuthorizedEntryFetcherEvents(ctx, "example.org", AuthorizedEntryFetcherEventsConfig{
				log:                     log,
				metrics:                 fakemetrics.New(),
				clk:                     clk,
				ds:                      ds,
				nodeCache:               nodeCache,
				cacheReloadInterval:     time.Second,
				fullCacheReloadInterval: time.Hour,
			})
			require.NoError(t, err)
			initialCache := ef.cache

			// The reset hides these changes, so only a full load finds them.
			_, err = ds.CreateAttestedNode(ctx, &common.AttestedNode{
				SpiffeId:     "spiffe://example.org/agent",
				CertNotAfter: clk.Now().Add(time.Hour).Unix(),
			})
			require.NoError(t, err)
			_, err = ds.CreateRegistrationEntry(ctx, &common.RegistrationEntry{
				SpiffeId:  "spiffe://example.org/workload",
				ParentId:  "spiffe://example.org/agent",
				Selectors: []*common.Selector{{Type: "unix", Value: "uid:1000"}},
			})
			require.NoError(t, err)
			ds.resetEntries = tt.resetEntries
			ds.resetNodes = tt.resetNodes
			ds.failList = tt.failList

			done := make(chan error, 1)
			go func() { done <- ef.RunUpdateCacheTask(ctx) }()
			clk.WaitForTickerMulti(time.Minute, 2, "waiting to create tickers")
			for range tt.ticks {
				clk.Add(time.Second)
			}

			require.Eventually(t, func() bool {
				ef.mu.RLock()
				defer ef.mu.RUnlock()
				return ef.cache != initialCache
			}, 10*time.Second, 10*time.Millisecond)

			// Stats does not lock the cache, so stop the task first.
			cancel()
			require.ErrorIs(t, <-done, context.Canceled)
			require.Equal(t, 1, ef.cache.Stats().EntriesByEntryID)
			require.Equal(t, 1, ef.cache.Stats().AgentsByID)
		})
	}
}
