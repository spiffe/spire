package k8s

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestRefreshableRESTMapperRefresh(t *testing.T) {
	gvk := schema.GroupVersionKind{Group: "example.org", Version: "v1", Kind: "Widget"}
	gvr := schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: "widgets"}

	refreshes := 0
	mapper := newRefreshableRESTMapper(meta.NewDefaultRESTMapper(nil), func() (meta.RESTMapper, error) {
		refreshes++
		return testRESTMapperFor(gvk), nil
	})

	_, err := mapper.KindFor(gvr)
	require.Error(t, err)
	require.True(t, meta.IsNoMatchError(err))
	require.Equal(t, uint64(0), mapper.generation())
	require.Equal(t, 0, refreshes)

	generation := mapper.generation()
	require.NoError(t, mapper.refreshAfterMiss(t.Context()))
	require.NotEqual(t, generation, mapper.generation())
	require.Equal(t, 1, refreshes)

	got, err := mapper.KindFor(gvr)
	require.NoError(t, err)
	require.Equal(t, gvk, got)
}

func TestRefreshableRESTMapperRateLimitsRefresh(t *testing.T) {
	gvk := schema.GroupVersionKind{Group: "example.org", Version: "v1", Kind: "Widget"}
	now := time.Unix(0, 0)

	refreshes := 0
	mapper := newRefreshableRESTMapper(meta.NewDefaultRESTMapper(nil), func() (meta.RESTMapper, error) {
		refreshes++
		return testRESTMapperFor(gvk), nil
	})
	mapper.now = func() time.Time { return now }
	mapper.refreshCooldown = time.Minute

	require.NoError(t, mapper.refreshAfterMiss(t.Context()))
	require.Equal(t, 1, refreshes)
	generation := mapper.generation()

	require.NoError(t, mapper.refreshAfterMiss(t.Context()))
	require.Equal(t, 1, refreshes, "refresh should be rate limited")
	require.Equal(t, generation, mapper.generation())

	now = now.Add(time.Minute)
	require.NoError(t, mapper.refreshAfterMiss(t.Context()))
	require.Equal(t, 2, refreshes, "refresh should be allowed after the cooldown")
	require.NotEqual(t, generation, mapper.generation())
}

func TestRefreshableRESTMapperSerializesMissRefreshes(t *testing.T) {
	gvk := schema.GroupVersionKind{Group: "example.org", Version: "v1", Kind: "Widget"}

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var refreshes atomic.Int32
	mapper := newRefreshableRESTMapper(meta.NewDefaultRESTMapper(nil), func() (meta.RESTMapper, error) {
		refreshes.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return testRESTMapperFor(gvk), nil
	})

	const concurrentLookups = 8
	errs := make(chan error, concurrentLookups)
	var wg sync.WaitGroup
	for i := 0; i < concurrentLookups; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- mapper.refreshAfterMiss(t.Context())
		}()
	}

	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("miss-triggered refresh did not start")
	}
	close(release)
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, int32(1), refreshes.Load(), "concurrent misses should trigger a single discovery")
	require.Equal(t, uint64(1), mapper.generation())
}

func TestRefreshableRESTMapperAbandonsRefreshOnCanceledContext(t *testing.T) {
	mapper := newRefreshableRESTMapper(meta.NewDefaultRESTMapper(nil), func() (meta.RESTMapper, error) {
		t.Fatal("refresh should not run with a canceled context")
		return nil, nil
	})
	mapper.refreshCh <- struct{}{}
	defer func() { <-mapper.refreshCh }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	require.ErrorIs(t, mapper.refreshAfterMiss(ctx), context.Canceled)
	require.ErrorIs(t, mapper.refresh(ctx), context.Canceled)
	require.Equal(t, uint64(0), mapper.generation())
}

func TestRefreshableRESTMapperRefreshWaitHonorsContext(t *testing.T) {
	mapper := newRefreshableRESTMapper(meta.NewDefaultRESTMapper(nil), func() (meta.RESTMapper, error) {
		t.Fatal("refresh should not run with a canceled context")
		return nil, nil
	})
	mapper.refreshCh <- struct{}{}
	defer func() { <-mapper.refreshCh }()

	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 2)
	go func() { errs <- mapper.refreshAfterMiss(ctx) }()
	go func() { errs <- mapper.refresh(ctx) }()
	cancel()

	for range 2 {
		select {
		case err := <-errs:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(10 * time.Second):
			t.Fatal("refresh did not stop waiting after the context was canceled")
		}
	}
	require.Equal(t, uint64(0), mapper.generation())
}

func TestRefreshableRESTMapperRefreshKeepsOldMapperOnFailure(t *testing.T) {
	gvk := schema.GroupVersionKind{Group: "example.org", Version: "v1", Kind: "Widget"}
	gvr := schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: "widgets"}

	fail := true
	mapper := newRefreshableRESTMapper(testRESTMapperFor(gvk), func() (meta.RESTMapper, error) {
		if fail {
			return nil, errors.New("discovery unavailable")
		}
		return testRESTMapperFor(gvk), nil
	})

	require.Error(t, mapper.refresh(t.Context()))
	require.Equal(t, uint64(0), mapper.generation())

	// The previous mapper is still usable while the API server is unavailable.
	_, err := mapper.KindFor(gvr)
	require.NoError(t, err)

	fail = false
	require.NoError(t, mapper.refresh(t.Context()))
	require.Equal(t, uint64(1), mapper.generation())
}

func TestRefreshableRESTMapperRefreshDoesNotBlockLookups(t *testing.T) {
	gvk := schema.GroupVersionKind{Group: "example.org", Version: "v1", Kind: "Widget"}
	gvr := schema.GroupVersionResource{Group: gvk.Group, Version: gvk.Version, Resource: "widgets"}

	started := make(chan struct{})
	release := make(chan struct{})
	mapper := newRefreshableRESTMapper(testRESTMapperFor(gvk), func() (meta.RESTMapper, error) {
		close(started)
		<-release
		return testRESTMapperFor(gvk), nil
	})

	refreshDone := make(chan error, 1)
	go func() {
		refreshDone <- mapper.refresh(context.Background())
	}()
	<-started

	lookupDone := make(chan error, 1)
	go func() {
		_, err := mapper.KindFor(gvr)
		lookupDone <- err
	}()

	select {
	case err := <-lookupDone:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("lookup blocked while the mapper was refreshing")
	}

	close(release)
	require.NoError(t, <-refreshDone)
	require.Equal(t, uint64(1), mapper.generation())
}

func testRESTMapperFor(gvk schema.GroupVersionKind) meta.RESTMapper {
	resource := schema.GroupVersionResource{
		Group:    gvk.Group,
		Version:  gvk.Version,
		Resource: "widgets",
	}
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{gvk.GroupVersion()})
	mapper.AddSpecific(gvk, resource, schema.GroupVersionResource{
		Group:    gvk.Group,
		Version:  gvk.Version,
		Resource: "widget",
	}, meta.RESTScopeNamespace)
	return mapper
}
