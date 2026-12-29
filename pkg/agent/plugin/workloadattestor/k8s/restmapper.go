package k8s

import (
	"context"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// restMapperRefreshCooldown bounds how often a failed object lookup can trigger
// a fresh discovery round. Repeated lookups of objects that truly do not exist
// would otherwise cause a discovery request each time.
const restMapperRefreshCooldown = 30 * time.Second

// refreshableRESTMapper wraps a RESTMapper whose cached discovery information
// can become stale, for example when a CRD stops serving an old version.
// Callers can request a fresh mapper after an object read returns NotFound.
//
// Refresh is rate limited so repeated lookups of objects that truly do not
// exist do not hammer the Kubernetes API server. The generation changes only
// when the mapper is actually replaced, allowing callers to retry only when
// the mapping could have changed.
type refreshableRESTMapper struct {
	mu sync.RWMutex

	// refreshCh is a semaphore with capacity one that serializes discovery and
	// installation. Lookups that miss the mapper acquire it so a burst of
	// requests observing the same stale mapping triggers a single discovery
	// round instead of one per request. Periodic refreshes acquire it as well
	// so a delayed miss-triggered refresh cannot overwrite a newer periodic
	// mapper. Using a channel instead of a mutex lets callers give up while
	// waiting, for example when the client request that triggered the refresh
	// is canceled.
	refreshCh chan struct{}

	mapper    meta.RESTMapper
	newMapper func() (meta.RESTMapper, error)
	gen       uint64

	refreshCooldown time.Duration
	lastMissRefresh time.Time
	now             func() time.Time
}

func newRefreshableRESTMapper(mapper meta.RESTMapper, newMapper func() (meta.RESTMapper, error)) *refreshableRESTMapper {
	m := &refreshableRESTMapper{
		mapper:          mapper,
		newMapper:       newMapper,
		refreshCh:       make(chan struct{}, 1),
		refreshCooldown: restMapperRefreshCooldown,
		now:             time.Now,
	}
	return m
}

func (m *refreshableRESTMapper) current() meta.RESTMapper {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mapper
}

func (m *refreshableRESTMapper) generation() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.gen
}

// refreshAfterMiss replaces the mapper with a fresh one unless a refresh was
// already attempted within the cooldown window. Discovery happens without
// holding the mapper lock so ordinary lookups are not blocked by an in-flight
// refresh, but refresh operations themselves are serialized.
func (m *refreshableRESTMapper) refreshAfterMiss(ctx context.Context) error {
	m.mu.RLock()
	generation := m.gen
	rateLimited := m.withinMissCooldown(m.now())
	m.mu.RUnlock()
	if rateLimited {
		return nil
	}

	// Serialize discovery so concurrent lookups that all miss the mapper only
	// trigger a single refresh.
	if err := m.lockRefresh(ctx); err != nil {
		return err
	}
	defer m.unlockRefresh()

	// Another refresh may have completed while this lookup waited for the
	// lock. The caller retries when the generation changes, so skip the
	// redundant discovery.
	m.mu.RLock()
	rateLimited = m.withinMissCooldown(m.now())
	generationChanged := m.gen != generation
	m.mu.RUnlock()
	if rateLimited || generationChanged {
		return nil
	}

	mapper, err := m.newMapper()
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastMissRefresh = m.now()
	m.mapper = mapper
	m.gen++
	return nil
}

// refresh replaces the mapper with one built from fresh discovery. Discovery
// happens without holding the mapper lock, so slow or failing discovery does
// not block lookups. If discovery fails, the current mapper is kept so objects
// that were previously attested remain resolvable.
func (m *refreshableRESTMapper) refresh(ctx context.Context) error {
	if err := m.lockRefresh(ctx); err != nil {
		return err
	}
	defer m.unlockRefresh()

	mapper, err := m.newMapper()
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.mapper = mapper
	m.gen++
	return nil
}

// lockRefresh acquires the refresh semaphore or gives up when the context is
// done. The caller must call unlockRefresh after a successful acquisition.
func (m *refreshableRESTMapper) lockRefresh(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case m.refreshCh <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *refreshableRESTMapper) unlockRefresh() {
	<-m.refreshCh
}

// withinMissCooldown reports whether a miss-triggered refresh was already
// attempted recently. The caller must hold m.mu.
func (m *refreshableRESTMapper) withinMissCooldown(now time.Time) bool {
	return !m.lastMissRefresh.IsZero() && now.Sub(m.lastMissRefresh) < m.refreshCooldown
}

func (m *refreshableRESTMapper) KindFor(resource schema.GroupVersionResource) (schema.GroupVersionKind, error) {
	return m.current().KindFor(resource)
}

func (m *refreshableRESTMapper) KindsFor(resource schema.GroupVersionResource) ([]schema.GroupVersionKind, error) {
	return m.current().KindsFor(resource)
}

func (m *refreshableRESTMapper) ResourceFor(input schema.GroupVersionResource) (schema.GroupVersionResource, error) {
	return m.current().ResourceFor(input)
}

func (m *refreshableRESTMapper) ResourcesFor(input schema.GroupVersionResource) ([]schema.GroupVersionResource, error) {
	return m.current().ResourcesFor(input)
}

func (m *refreshableRESTMapper) RESTMapping(gk schema.GroupKind, versions ...string) (*meta.RESTMapping, error) {
	return m.current().RESTMapping(gk, versions...)
}

func (m *refreshableRESTMapper) RESTMappings(gk schema.GroupKind, versions ...string) ([]*meta.RESTMapping, error) {
	return m.current().RESTMappings(gk, versions...)
}

func (m *refreshableRESTMapper) ResourceSingularizer(resource string) (string, error) {
	return m.current().ResourceSingularizer(resource)
}
