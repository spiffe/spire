package manager

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/sirupsen/logrus"
	testlog "github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	bundlev1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/bundle/v1"
	entryv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/entry/v1"
	svidv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/svid/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire/pkg/agent/manager/cache"
	"github.com/spiffe/spire/pkg/agent/manager/storecache"
	"github.com/spiffe/spire/pkg/agent/plugin/keymanager"
	"github.com/spiffe/spire/pkg/agent/storage"
	agentsvid "github.com/spiffe/spire/pkg/agent/svid"
	"github.com/spiffe/spire/pkg/agent/trustbundlesources"
	"github.com/spiffe/spire/pkg/agent/workloadkey"
	commonapi "github.com/spiffe/spire/pkg/common/api"
	"github.com/spiffe/spire/pkg/common/bundleutil"
	"github.com/spiffe/spire/pkg/common/cryptoutil"
	"github.com/spiffe/spire/pkg/common/idutil"
	"github.com/spiffe/spire/pkg/common/rotationutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/version"
	"github.com/spiffe/spire/pkg/common/x509util"
	"github.com/spiffe/spire/pkg/server/api"
	serverentryv1 "github.com/spiffe/spire/pkg/server/api/entry/v1"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/spiffe/spire/test/clock"
	"github.com/spiffe/spire/test/fakes/fakeagentcatalog"
	"github.com/spiffe/spire/test/fakes/fakeagentkeymanager"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/spiffe/spire/test/testca"
	"github.com/spiffe/spire/test/testkey"
	"github.com/spiffe/spire/test/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

var (
	trustDomain = spiffeid.RequireTrustDomainFromString("example.org")
	agentID     = spiffeid.RequireFromPath(trustDomain, "/agent")
	joinTokenID = spiffeid.RequireFromPath(trustDomain, "/spire/agent/join_token/abcd")

	serverKey = testkey.MustEC256()
)

var (
	testLogger, _ = testlog.NewNullLogger()
	regEntriesMap = util.GetRegistrationEntriesMap("manager_test_entries.json")
)

func TestInitializationFailure(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	ca, caKey := createCA(t, clk)
	baseSVID, baseSVIDKey := createSVID(t, km, clk, ca, caKey, agentID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	sto := openStorage(t, dir)
	ts := &trustbundlesources.Config{
		InsecureBootstrap:     false,
		TrustBundleFormat:     "pem",
		TrustBundlePath:       "",
		TrustBundleURL:        "",
		TrustBundleUnixSocket: "",
		TrustDomain:           "example.org",
		ServerAddress:         "localhost",
		ServerPort:            1234,
	}

	tbs := trustbundlesources.New(ts, nil)
	tbs.SetMetrics(&telemetry.Blackhole{})
	err := tbs.SetStorage(sto)
	require.NoError(t, err)

	c := &Config{
		SVID:               baseSVID,
		SVIDKey:            baseSVIDKey,
		Log:                testLogger,
		Metrics:            &telemetry.Blackhole{},
		TrustDomain:        trustDomain,
		TrustBundleSources: tbs,
		Storage:            sto,
		Clk:                clk,
		Catalog:            cat,
		SVIDStoreCache:     storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
	}
	m := newManager(c)
	require.Error(t, m.Initialize(context.Background()))
}

func TestStoreBundleOnStartup(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	ca, caKey := createCA(t, clk)
	baseSVID, baseSVIDKey := createSVID(t, km, clk, ca, caKey, agentID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	sto := openStorage(t, dir)

	c := &Config{
		SVID:        baseSVID,
		SVIDKey:     baseSVIDKey,
		Log:         testLogger,
		Metrics:     &telemetry.Blackhole{},
		TrustDomain: trustDomain,
		Storage:     sto,
		Bundle:      spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{ca}),
		Clk:         clk,
		Catalog:     cat,
	}

	m := newManager(c)

	util.RunWithTimeout(t, time.Second, func() {
		sub := m.SubscribeToBundleChanges()
		bundles := sub.Value()
		require.NotNil(t, bundles)
		bundle := bundles[trustDomain]
		require.Equal(t, []*x509.Certificate{ca}, bundle.X509Authorities())
	})

	require.Error(t, m.Initialize(context.Background()))

	// Although init failed, the bundle should have been saved, because it should be
	// one of the first thing the manager does at initialization.
	bundle, err := sto.LoadBundle()
	if err != nil {
		t.Fatalf("bundle should have been saved in a file: %v", err)
	}

	if !bundle[0].Equal(ca) {
		t.Fatal("bundle should have included CA certificate")
	}
}

func TestStoreSVIDOnStartup(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	ca, caKey := createCA(t, clk)
	baseSVID, baseSVIDKey := createSVID(t, km, clk, ca, caKey, agentID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	sto := openStorage(t, dir)

	c := &Config{
		SVID:         baseSVID,
		SVIDKey:      baseSVIDKey,
		Reattestable: true,
		Log:          testLogger,
		Metrics:      &telemetry.Blackhole{},
		TrustDomain:  trustDomain,
		Storage:      sto,
		Clk:          clk,
		Catalog:      cat,
	}

	if _, _, err := sto.LoadSVID(); !errors.Is(err, storage.ErrNotCached) {
		t.Fatalf("wanted: %v, got: %v", storage.ErrNotCached, err)
	}

	m := newManager(c)

	if err := m.Initialize(context.Background()); err == nil {
		t.Fatal("manager was expected to fail during initialization")
	}

	// Although start failed, the SVID should have been saved, because it should be
	// one of the first thing the manager does at initialization.
	svid, reattestable, err := sto.LoadSVID()
	if err != nil {
		t.Fatal(err)
	}
	if !svidsEqual(svid, baseSVID) {
		t.Fatal("SVID was not correctly stored.")
	}
	require.True(t, reattestable)
}

func TestHappyPathWithoutSyncNorRotation(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: 200,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)

	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		WorkloadKeyType:  workloadkey.ECP256,
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		Clk:              clk,
		Catalog:          cat,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m, closer := initializeAndRunNewManager(t, c)
	defer closer()

	svid := m.svid.State().SVID
	if !svidsEqual(svid, baseSVID) {
		t.Fatal("SVID is not equals to configured one")
	}

	key := m.svid.State().Key
	if key != baseSVIDKey {
		t.Fatal("PrivateKey is not equals to configured one")
	}

	matches := m.MatchingRegistrationEntries(cache.Selectors{{Type: "unix", Value: "uid:1111"}})
	if len(matches) != 2 {
		t.Fatal("expected 2 registration entries")
	}

	// Verify bundle
	require.Equal(t, api.bundle, m.GetBundle())

	// Expect three SVIDs on cache
	require.Equal(t, 3, m.CountX509SVIDs())

	// Expect last sync
	require.Equal(t, clk.Now(), m.GetLastSync())

	compareRegistrationEntries(t,
		regEntriesMap["resp2"],
		[]*common.RegistrationEntry{matches[0], matches[1]})

	util.RunWithTimeout(t, 5*time.Second, func() {
		sub, err := m.SubscribeToX509CacheChanges(context.Background(), cache.Selectors{{Type: "unix", Value: "uid:1111"}})
		require.NoError(t, err)
		u := <-sub.Updates()

		if len(u.Identities) != 2 {
			t.Fatal("expected 2 entries")
		}

		if len(u.Bundle.X509Authorities()) != 1 {
			t.Fatal("expected 1 bundle root CA")
		}

		if !u.Bundle.Equal(api.bundle) {
			t.Fatal("received bundle should be equals to the server bundle")
		}

		compareRegistrationEntries(t,
			regEntriesMap["resp2"],
			[]*common.RegistrationEntry{u.Identities[0].Entry, u.Identities[1].Entry})
	})
}

func TestX509PrefetchDisabled(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp6"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp6")
		},
		svidTTL: 200,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)

	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		WorkloadKeyType:  workloadkey.ECP256,
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		Clk:              clk,
		Catalog:          cat,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m, closer := initializeAndRunNewManager(t, c)
	defer closer()

	// Expect SVID not to be cached
	require.Equal(t, 0, m.CountX509SVIDs())
}

func TestRotationWithRSAKey(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: 200,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)

	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.RSA2048,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m, closer := initializeAndRunNewManager(t, c)
	defer closer()

	svid := m.svid.State().SVID
	if !svidsEqual(svid, baseSVID) {
		t.Fatal("SVID is not equals to configured one")
	}

	key := m.svid.State().Key
	if key != baseSVIDKey {
		t.Fatal("PrivateKey is not equals to configured one")
	}

	matches := m.MatchingRegistrationEntries(cache.Selectors{{Type: "unix", Value: "uid:1111"}})
	if len(matches) != 2 {
		t.Fatal("expected 2 registration entries")
	}

	// Verify bundle
	require.Equal(t, api.bundle, m.GetBundle())

	// Expect three SVIDs on cache
	require.Equal(t, 3, m.CountX509SVIDs())

	// Expect last sync
	require.Equal(t, clk.Now(), m.GetLastSync())

	compareRegistrationEntries(t,
		regEntriesMap["resp2"],
		[]*common.RegistrationEntry{matches[0], matches[1]})

	util.RunWithTimeout(t, 5*time.Second, func() {
		sub, err := m.SubscribeToX509CacheChanges(context.Background(), cache.Selectors{{Type: "unix", Value: "uid:1111"}})
		require.NoError(t, err)
		u := <-sub.Updates()

		if len(u.Identities) != 2 {
			t.Fatal("expected 2 entries")
		}

		if len(u.Bundle.X509Authorities()) != 1 {
			t.Fatal("expected 1 bundle root CA")
		}

		if !u.Bundle.Equal(api.bundle) {
			t.Fatal("received bundle should be equals to the server bundle")
		}

		compareRegistrationEntries(t,
			regEntriesMap["resp2"],
			[]*common.RegistrationEntry{u.Identities[0].Entry, u.Identities[1].Entry})
	})
}

func TestSVIDRotation(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)

	baseTTLSeconds := 3
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: baseTTLSeconds,
		clk:     clk,
	})

	baseTTL := time.Duration(baseTTLSeconds) * time.Second
	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, baseTTL)

	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		Catalog:          cat,
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		RotationInterval: baseTTL / 2,
		SyncInterval:     1 * time.Hour,
		Clk:              clk,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := initializeNewManager(t, c)

	svid := m.svid.State().SVID
	if !svidsEqual(svid, baseSVID) {
		t.Fatal("SVID is not equals to configured one")
	}

	key := m.svid.State().Key
	if key != baseSVIDKey {
		t.Fatal("PrivateKey is not equals to configured one")
	}
	require.Equal(t, clk.Now(), m.lastSync)

	// Define and set a rotation hook
	rotHookStatus := struct {
		called bool
		mtx    sync.RWMutex
	}{}

	wasRotHookCalled := func() bool {
		rotHookStatus.mtx.RLock()
		defer rotHookStatus.mtx.RUnlock()
		return rotHookStatus.called
	}

	m.SetRotationFinishedHook(func() {
		rotHookStatus.mtx.Lock()
		defer rotHookStatus.mtx.Unlock()
		rotHookStatus.called = true
	})

	// Get RLock to simulate an ongoing request (Rotator should wait until mtx is unlocked)
	m.GetRotationMtx().RLock()

	// Now advance time enough that the cert is expiring soon enough that the
	// manager will attempt to rotate, but be unable to since the read lock is
	// held.
	clk.Add(baseTTL)

	closer := runManager(t, m)
	defer closer()

	// Loop, we should not detect SVID rotations
	for range 10 {
		s := m.GetCurrentCredentials()
		svid = s.SVID
		require.True(t, svidsEqual(svid, baseSVID))
		require.False(t, wasRotHookCalled())
		clk.Add(100 * time.Millisecond)
	}

	// RUnlock simulates the end of the request (Rotator should rotate SVIDs now)
	m.GetRotationMtx().RUnlock()

	// Loop until we detect an SVID rotation was called in separate process
	require.Eventually(t, wasRotHookCalled, time.Minute, 100*time.Millisecond)

	s := m.GetCurrentCredentials()
	svid = s.SVID
	key = s.Key
	require.False(t, svidsEqual(svid, baseSVID))

	if key == baseSVIDKey {
		t.Fatal("PrivateKey did not rotate")
	}
}

func TestSynchronization(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	ttl := 3
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: ttl,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		RotationInterval: time.Hour,
		SyncInterval:     time.Hour,
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)

	sub, err := m.SubscribeToX509CacheChanges(context.Background(), cache.Selectors{
		{Type: "unix", Value: "uid:1111"},
		{Type: "spiffe_id", Value: joinTokenID.String()},
	})
	require.NoError(t, err)
	defer sub.Finish()

	if err := m.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	require.Equal(t, clk.Now(), m.GetLastSync())

	// Verify that the agent version was sent to the server during initialization
	require.Equal(t, version.Version(), api.lastAgentVersion)

	// Before synchronization
	identitiesBefore := identitiesByEntryID(m.x509Cache.Identities())
	if len(identitiesBefore) != 3 {
		t.Fatalf("3 cached identities were expected; got %d", len(identitiesBefore))
	}

	// This is the initial update based on the selector set
	u := <-sub.Updates()
	if len(u.Identities) != 3 {
		t.Fatalf("expected 3 identities, got: %d", len(u.Identities))
	}

	if len(u.Bundle.X509Authorities()) != 1 {
		t.Fatal("expected 1 bundle root CA")
	}

	if !u.Bundle.Equal(api.bundle) {
		t.Fatal("received bundle should be equals to the server bundle")
	}

	for key, eu := range identitiesByEntryID(u.Identities) {
		eb, ok := identitiesBefore[key]
		if !ok {
			t.Fatalf("an update was received for an inexistent entry on the cache with EntryId=%v", key)
		}
		require.Equal(t, eb, eu, "identity received does not match identity on cache")
	}

	require.Equal(t, clk.Now(), m.GetLastSync())

	// SVIDs expire after 3 seconds, so we shouldn't expect any updates after
	// 1 second has elapsed.
	clk.Add(time.Second)
	require.NoError(t, m.synchronize(context.Background()))
	select {
	case <-sub.Updates():
		t.Fatal("update unexpected after 1 second")
	default:
	}

	// After advancing another second, the SVIDs should have been refreshed,
	// since the half-time has been exceeded.
	clk.Add(time.Second)
	require.NoError(t, m.synchronize(context.Background()))
	select {
	case u = <-sub.Updates():
	default:
		t.Fatal("update expected after 2 seconds")
	}

	// Make sure the update contains the updated entries and that the cache
	// has a consistent view.
	identitiesAfter := identitiesByEntryID(m.x509Cache.Identities())
	if len(identitiesAfter) != 3 {
		t.Fatalf("expected 3 identities, got: %d", len(identitiesAfter))
	}

	for key, eb := range identitiesBefore {
		ea, ok := identitiesAfter[key]
		if !ok {
			t.Fatalf("expected identity with EntryId=%v after synchronization", key)
		}
		require.NotEqual(t, eb, ea, "there is at least one identity that was not refreshed: %v", ea)
	}

	if len(u.Identities) != 3 {
		t.Fatalf("expected 3 identities, got: %d", len(u.Identities))
	}

	if len(u.Bundle.X509Authorities()) != 1 {
		t.Fatal("expected 1 bundle root CA")
	}

	if !u.Bundle.Equal(api.bundle) {
		t.Fatal("received bundle should be equals to the server bundle")
	}

	for key, eu := range identitiesByEntryID(u.Identities) {
		ea, ok := identitiesAfter[key]
		if !ok {
			t.Fatalf("an update was received for an inexistent entry on the cache with EntryId=%v", key)
		}
		require.Equal(t, eu, ea, "entry received does not match entry on cache")
	}

	require.Equal(t, clk.Now(), m.GetLastSync())
}

func TestSynchronizationClearsStaleCacheEntries(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(h *mockAPI, count int32, _ *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			switch count {
			case 1:
				return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
			case 2:
				return makeGetAuthorizedEntriesResponse(t, "resp1"), nil
			default:
				return nil, fmt.Errorf("unexpected getAuthorizedEntries call count: %d", count)
			}
		},
		batchNewX509SVIDEntries: func(h *mockAPI, count int32) []*common.RegistrationEntry {
			switch count {
			case 1:
				return makeBatchNewX509SVIDEntries("resp1", "resp2")
			case 2:
				return makeBatchNewX509SVIDEntries("resp1")
			default:
				return nil
			}
		},
		svidTTL: 3,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)

	if err := m.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}

	// after initialization, the cache should contain both resp1 and resp2
	// entries.
	compareRegistrationEntries(t,
		append(regEntriesMap["resp1"], regEntriesMap["resp2"]...),
		m.x509Cache.Entries())

	// manually synchronize again
	if err := m.synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}

	// now the cache should have entries from resp2 removed
	compareRegistrationEntries(t,
		regEntriesMap["resp1"],
		m.x509Cache.Entries())
}

func TestSynchronizationUpdatesRegistrationEntries(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(h *mockAPI, count int32, req *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			switch count {
			case 1:
				return makeGetAuthorizedEntriesResponse(t, "resp2"), nil
			case 2:
				return makeGetAuthorizedEntriesResponse(t, "resp3"), nil
			default:
				return nil, fmt.Errorf("unexpected getAuthorizedEntries call count: %d", count)
			}
		},
		batchNewX509SVIDEntries: func(h *mockAPI, count int32) []*common.RegistrationEntry {
			switch count {
			case 1:
				return makeBatchNewX509SVIDEntries("resp2")
			case 2:
				return makeBatchNewX509SVIDEntries("resp3")
			default:
				return nil
			}
		},
		svidTTL: 3,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)

	if err := m.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}

	// after initialization, the cache should contain resp2 entries
	compareRegistrationEntries(t,
		regEntriesMap["resp2"],
		m.x509Cache.Entries())

	// manually synchronize again
	if err := m.synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}

	// now the cache should have the updated entries from resp3
	compareRegistrationEntries(t,
		regEntriesMap["resp3"],
		m.x509Cache.Entries())
}

func TestForceRotation(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	// Big number to never get into regular rotation
	ttl := 10000
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: ttl,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	log, logHook := testlog.NewNullLogger()
	log.Level = logrus.DebugLevel

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              log,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		RotationInterval: time.Hour,
		SyncInterval:     time.Hour,
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger, Metrics: &telemetry.Blackhole{}}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)

	sub, err := m.SubscribeToX509CacheChanges(context.Background(), cache.Selectors{
		{Type: "unix", Value: "uid:1111"},
		{Type: "spiffe_id", Value: joinTokenID.String()},
	})
	require.NoError(t, err)
	defer sub.Finish()

	if err := m.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	require.Equal(t, clk.Now(), m.GetLastSync())

	// Before synchronization
	identitiesBefore := identitiesByEntryID(m.x509Cache.Identities())
	if len(identitiesBefore) != 3 {
		t.Fatalf("3 cached identities were expected; got %d", len(identitiesBefore))
	}

	// This is the initial update based on the selector set
	u := <-sub.Updates()
	if len(u.Identities) != 3 {
		t.Fatalf("expected 3 identities, got: %d", len(u.Identities))
	}

	if len(u.Bundle.X509Authorities()) != 1 {
		t.Fatal("expected 1 bundle root CA")
	}

	if !u.Bundle.Equal(api.bundle) {
		t.Fatal("received bundle should be equals to the server bundle")
	}

	for key, eu := range identitiesByEntryID(u.Identities) {
		eb, ok := identitiesBefore[key]
		if !ok {
			t.Fatalf("an update was received for an inexistent entry on the cache with EntryId=%v", key)
		}
		require.Equal(t, eb, eu, "identity received does not match identity on cache")
	}

	require.Equal(t, clk.Now(), m.GetLastSync())

	// No ttl and bundle updates
	clk.Add(time.Second)
	require.NoError(t, m.synchronize(context.Background()))
	select {
	case <-sub.Updates():
		t.Fatal("update unexpected after 1 second")
	default:
	}
	assert.False(t, m.svid.IsTainted())

	// Taint authority
	api.taintCurrentX509Authority()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// Initial synchronization
	require.NoError(t, m.synchronize(ctx))

	// Wait until tainted authorities are fully processed, then retry synchronization
	assert.Eventually(t, func() bool {
		for _, logEntry := range logHook.AllEntries() {
			if logEntry.Message == "Finished processing all tainted entries" {
				return true
			}
		}
		return false
	}, time.Minute, 50*time.Millisecond, "No tainted authority processed")

	// Retry synchronization to handle potential edge case
	require.NoError(t, m.synchronize(ctx))

	select {
	case u = <-sub.Updates():
	case <-ctx.Done():
		t.Fatal("Expected update after tainting authority, but none received")
	}

	// SVID is signed by a tainted authority, it must be tainted
	assert.True(t, m.svid.IsTainted())
	taintedSubjectKeyID := x509util.SubjectKeyIDToString(api.taintedX509Authority.SubjectKeyId)
	expectProcessedTaintedX509Authorities := map[string]struct{}{
		taintedSubjectKeyID: {},
	}
	assert.Equal(t, expectProcessedTaintedX509Authorities, m.processedTaintedX509Authorities)

	// Make sure the update contains the updated entries and that the cache
	// has a consistent view.
	identitiesAfter := identitiesByEntryID(m.x509Cache.Identities())
	if len(identitiesAfter) != 3 {
		t.Fatalf("expected 3 identities, got: %d", len(identitiesAfter))
	}

	for key, eb := range identitiesBefore {
		ea, ok := identitiesAfter[key]
		if !ok {
			t.Fatalf("expected identity with EntryId=%v after synchronization", key)
		}
		require.NotEqual(t, eb, ea, "there is at least one identity that was not refreshed: %v", ea)
	}

	if len(u.Identities) != 3 {
		t.Fatalf("expected 3 identities, got: %d", len(u.Identities))
	}

	if len(u.Bundle.X509Authorities()) != 2 {
		t.Fatal("expected 1 bundle root CA")
	}

	if !u.Bundle.Equal(api.bundle) {
		t.Fatal("received bundle should be equals to the server bundle")
	}

	for key, eu := range identitiesByEntryID(u.Identities) {
		ea, ok := identitiesAfter[key]
		if !ok {
			t.Fatalf("an update was received for an inexistent entry on the cache with EntryId=%v", key)
		}
		require.Equal(t, eu, ea, "entry received does not match entry on cache")
	}

	require.Equal(t, clk.Now(), m.GetLastSync())
}

func TestInitializeIdentityLossAlerts(t *testing.T) {
	for _, tt := range []struct {
		name          string
		reason        types.PermissionDeniedDetails_Reason
		expectMessage string
		condition     string
	}{
		{
			name:          "banned",
			reason:        types.PermissionDeniedDetails_AGENT_BANNED,
			expectMessage: "Agent is banned: removing SVID and shutting down",
			condition:     telemetry.AgentBannedAlertCondition,
		},
		{
			name:          "reattestation required",
			reason:        types.PermissionDeniedDetails_AGENT_MUST_REATTEST,
			expectMessage: "Agent needs to re-attest: removing SVID and shutting down",
			condition:     telemetry.ReattestationRequiredAlertCondition,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			deniedErr := permissionDeniedError(t, tt.reason)
			m, logHook := newAlertTestManager(t, func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
				return nil, deniedErr
			})

			err := m.Initialize(context.Background())
			require.Error(t, err)

			spiretest.AssertLogsContainEntries(t, logHook.AllEntries(), []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: tt.expectMessage,
					Data: logrus.Fields{
						logrus.ErrorKey:          err.Error(),
						telemetry.Alert:          "true",
						telemetry.AlertType:      telemetry.AgentIdentityAlertType,
						telemetry.AlertCondition: tt.condition,
					},
				},
			})
		})
	}
}

func TestRunIdentityLossAlerts(t *testing.T) {
	for _, tt := range []struct {
		name          string
		runErr        error
		reattestErr   error
		expectLevel   logrus.Level
		expectMessage string
		expectError   string
		condition     string
	}{
		{
			name:          "banned",
			runErr:        fmt.Errorf("client fails: %w", permissionDeniedError(t, types.PermissionDeniedDetails_AGENT_BANNED)),
			expectLevel:   logrus.WarnLevel,
			expectMessage: "Agent is banned: removing SVID and shutting down",
			condition:     telemetry.AgentBannedAlertCondition,
		},
		{
			name:          "reattestation failed",
			runErr:        fmt.Errorf("client fails: %w", permissionDeniedError(t, types.PermissionDeniedDetails_AGENT_MUST_REATTEST)),
			reattestErr:   errors.New("reattestation failed by test"),
			expectLevel:   logrus.ErrorLevel,
			expectMessage: "Agent failed re-attestation; removing SVID and shutting down",
			expectError:   "reattestation failed by test",
			condition:     telemetry.ReattestationFailedAlertCondition,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, logHook := newAlertTestManager(t, func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
				return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
			})
			require.NoError(t, m.Initialize(context.Background()))

			m.svid = &failingRotator{
				Rotator:     m.svid,
				runErr:      tt.runErr,
				reattestErr: tt.reattestErr,
			}

			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			err := m.Run(ctx)
			require.ErrorIs(t, err, tt.runErr)

			expectError := tt.expectError
			if expectError == "" {
				expectError = tt.runErr.Error()
			}
			spiretest.AssertLogsContainEntries(t, logHook.AllEntries(), []spiretest.LogEntry{
				{
					Level:   tt.expectLevel,
					Message: tt.expectMessage,
					Data: logrus.Fields{
						logrus.ErrorKey:          expectError,
						telemetry.Alert:          "true",
						telemetry.AlertType:      telemetry.AgentIdentityAlertType,
						telemetry.AlertCondition: tt.condition,
					},
				},
			})
		})
	}
}

func TestRunExpiredSVIDReattestFailsAlertsOnce(t *testing.T) {
	m, logHook := newAlertTestManager(t, func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
		return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
	})
	require.NoError(t, m.Initialize(context.Background()))

	// This is what the rotator returns when the server rejects the renewal of
	// an expired SVID and asks the agent to re-attest.
	runErr := fmt.Errorf("current SVID has already expired and rotate agent SVID failed: %w",
		fmt.Errorf("client fails: %w", permissionDeniedError(t, types.PermissionDeniedDetails_AGENT_NOT_ACTIVE)))
	m.svid = &failingRotator{
		Rotator:     m.svid,
		runErr:      runErr,
		reattestErr: errors.New("reattestation failed by test"),
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.ErrorIs(t, m.Run(ctx), runErr)

	var alerts []*logrus.Entry
	for _, entry := range logHook.AllEntries() {
		if _, ok := entry.Data[telemetry.Alert]; ok {
			alerts = append(alerts, entry)
		}
	}
	require.Len(t, alerts, 1)
	require.Equal(t, telemetry.ReattestationFailedAlertCondition, alerts[0].Data[telemetry.AlertCondition])
}

func TestRunSynchronizerRebootstrapAlert(t *testing.T) {
	ca := testca.New(t, spiffeid.RequireTrustDomainFromString("test.td"))
	ca2 := testca.New(t, spiffeid.RequireTrustDomainFromString("test.td"))
	svid := ca2.CreateX509SVID(spiffeid.RequireFromString("spiffe://test.td/w1"))
	_, _, unknownAuthorityErr := x509svid.Verify(svid.Certificates, ca.X509Bundle())
	require.Error(t, unknownAuthorityErr)

	var getAuthorizedEntriesAttempts atomic.Int32
	m, logHook := newAlertTestManager(t, func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
		if getAuthorizedEntriesAttempts.Add(1) > 1 {
			return nil, unknownAuthorityErr
		}
		return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
	})

	tbs := trustbundlesources.New(&trustbundlesources.Config{TrustDomain: "example.org"}, testLogger)
	tbs.SetMetrics(&telemetry.Blackhole{})
	require.NoError(t, tbs.SetStorage(m.c.Storage))
	m.c.TrustBundleSources = tbs
	m.c.RebootstrapMode = "auto"

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, m.Initialize(ctx))

	// Fire every sync timer right away.
	clk := m.c.Clk.(*clock.Mock)
	clk.SetAfterHook(func(time.Duration) <-chan time.Time {
		c := make(chan time.Time, 1)
		c <- clk.Now()
		return c
	})

	err := m.runSynchronizer(ctx)
	require.EqualError(t, err, "shutting down for rebootstrapping")

	spiretest.AssertLogsContainEntries(t, logHook.AllEntries(), []spiretest.LogEntry{
		{
			Level:   logrus.WarnLevel,
			Message: "Trust Bundle and Server don't agree, rebootstrapping",
			Data: logrus.Fields{
				telemetry.Alert:          "true",
				telemetry.AlertType:      telemetry.AgentIdentityAlertType,
				telemetry.AlertCondition: telemetry.RebootstrapAlertCondition,
			},
		},
	})
}

func TestRunSynchronizerAlertsWhenSyncKeepsFailing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The initial synchronization succeeds, every later one fails.
	failures, syncTimes, maxInterval, lastSync := runFailingSynchronizer(ctx, t, cancel, 30, func(sync int32) bool {
		return sync == 0
	})
	require.Len(t, failures, len(syncTimes))

	var alerts, plain int
	for i, entry := range failures {
		// The streak starts at the first failure, not at the last success.
		if syncTimes[i].Sub(syncTimes[0]) < maxInterval {
			plain++
			require.NotContains(t, entry.Data, telemetry.Alert, "failure %d", i)
			require.NotContains(t, entry.Data, telemetry.AlertType, "failure %d", i)
			require.NotContains(t, entry.Data, telemetry.LastSync, "failure %d", i)
			continue
		}
		alerts++
		require.Equal(t, true, entry.Data[telemetry.Alert], "failure %d", i)
		require.Equal(t, telemetry.SynchronizeAlertType, entry.Data[telemetry.AlertType], "failure %d", i)
		require.Equal(t, lastSync.UTC().Format(time.RFC3339), entry.Data[telemetry.LastSync], "failure %d", i)
	}
	require.NotZero(t, plain)
	require.NotZero(t, alerts)
}

func TestRunSynchronizerSingleFailuresDoNotAlert(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Every failed synchronization sits between two successful ones, so no
	// streak ever reaches the maximum retry interval.
	failures, _, _, _ := runFailingSynchronizer(ctx, t, cancel, 30, func(sync int32) bool {
		return sync%2 == 0
	})
	require.NotEmpty(t, failures)
	for i, entry := range failures {
		require.NotContains(t, entry.Data, telemetry.Alert, "failure %d", i)
		require.NotContains(t, entry.Data, telemetry.AlertType, "failure %d", i)
		require.NotContains(t, entry.Data, telemetry.LastSync, "failure %d", i)
	}
}

// runFailingSynchronizer runs the synchronizer on a mock clock that fires
// every timer right away. Synchronization 0 is the one Initialize runs and
// synchronization n the one after the n-th timer; it succeeds when
// succeeds(n) is true and fails otherwise. The synchronizer stops after
// maxSyncs timers. It returns the "Synchronize failed" records with the mock
// clock time at which each failed synchronization ran, the maximum sync retry
// interval, and the time of the initial successful synchronization.
func runFailingSynchronizer(ctx context.Context, t *testing.T, cancel context.CancelFunc, maxSyncs int32, succeeds func(sync int32) bool) ([]*logrus.Entry, []time.Time, time.Duration, time.Time) {
	var sync atomic.Int32
	m, logHook := newAlertTestManager(t, func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
		if succeeds(sync.Load()) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		}
		return nil, status.Error(codes.Unavailable, "server unavailable by test")
	})
	require.NoError(t, m.Initialize(ctx))
	lastSync := m.GetLastSync()

	// Fire every sync timer right away, moving the clock forward by the
	// interval the synchronizer waited for, and remember when each
	// synchronization ran.
	clk := m.c.Clk.(*clock.Mock)
	var syncTimes []time.Time
	clk.SetAfterHook(func(d time.Duration) <-chan time.Time {
		clk.Add(d)
		syncTimes = append(syncTimes, clk.Now())
		if sync.Add(1) >= maxSyncs {
			cancel()
		}
		c := make(chan time.Time, 1)
		c <- clk.Now()
		return c
	})

	require.NoError(t, m.runSynchronizer(ctx))

	// Keep the failures the test injected. Once ctx is canceled the
	// synchronizer may still pick a fired timer over ctx.Done and log a few
	// more failures for the canceled call.
	var failures []*logrus.Entry
	for _, entry := range logHook.AllEntries() {
		if entry.Message != "Synchronize failed" {
			continue
		}
		if err, ok := entry.Data[logrus.ErrorKey].(error); ok && status.Code(err) == codes.Unavailable {
			failures = append(failures, entry)
		}
	}
	var failureTimes []time.Time
	for i, at := range syncTimes {
		if !succeeds(int32(i) + 1) {
			failureTimes = append(failureTimes, at)
		}
	}
	// The last timer may fire without a synchronization following it.
	failureTimes = failureTimes[:min(len(failureTimes), len(failures))]
	return failures, failureTimes, EffectiveSyncRetryMaxInterval(m.c.SyncInterval, m.c.SyncRetryBackoff), lastSync
}

// failingRotator wraps a rotator so Run and Reattest return canned errors.
type failingRotator struct {
	agentsvid.Rotator
	runErr      error
	reattestErr error
}

func (r *failingRotator) Run(context.Context) error {
	return r.runErr
}

func (r *failingRotator) Reattest(context.Context) error {
	return r.reattestErr
}

func permissionDeniedError(t *testing.T, reason types.PermissionDeniedDetails_Reason) error {
	st, err := status.New(codes.PermissionDenied, "permission denied by test").WithDetails(&types.PermissionDeniedDetails{
		Reason: reason,
	})
	require.NoError(t, err)
	return st.Err()
}

func newAlertTestManager(t *testing.T, getAuthorizedEntries func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error)) (*manager, *testlog.Hook) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)
	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km:                   km,
		getAuthorizedEntries: getAuthorizedEntries,
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: 200,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	log, logHook := testlog.NewNullLogger()

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              log,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		RotationInterval: time.Hour,
		SyncInterval:     time.Hour,
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger, Metrics: &telemetry.Blackhole{}}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	return newManager(c), logHook
}

func TestSubscribersGetUpToDateBundle(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(h *mockAPI, count int32, req *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(h *mockAPI, count int32) []*common.RegistrationEntry {
			h.rotateCA()
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: 200,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		RotationInterval: 1 * time.Hour,
		SyncInterval:     1 * time.Hour,
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)

	defer initializeAndRunManager(t, m)()
	sub, err := m.SubscribeToX509CacheChanges(context.Background(), cache.Selectors{{Type: "unix", Value: "uid:1111"}})
	require.NoError(t, err)

	util.RunWithTimeout(t, 1*time.Second, func() {
		// Update should contain a new bundle.
		u := <-sub.Updates()
		if len(u.Bundle.X509Authorities()) != 2 {
			t.Fatalf("expected 2 bundles, got: %d", len(u.Bundle.X509Authorities()))
		}
		if !u.Bundle.Equal(c.Bundle) {
			t.Fatal("bundles were expected to be equal")
		}
	})
}

func TestWITSVIDsAreDisabledByDefault(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km:      km,
		svidTTL: 200,
		clk:     clk,
	})

	m := newManager(newWITTestConfig(t, dir, api, km, clk, false))
	require.Nil(t, m.witCache)

	_, err := m.SubscribeToWITCacheChanges(context.Background(), cache.Selectors{{Type: "unix", Value: "uid:1111"}})
	require.ErrorIs(t, err, ErrWITSVIDsDisabled)
}

func TestWITSVIDSynchronization(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: 200,
		clk:     clk,
	})

	m := newManager(newWITTestConfig(t, dir, api, km, clk, true))
	require.NoError(t, m.Initialize(context.Background()))

	// The initial WIT-SVID sync succeeds during initialization.
	require.Equal(t, m.x509Cache.CountSVIDs(), m.witCache.CountSVIDs())
	require.Positive(t, m.witCache.CountSVIDs())

	sub, err := m.SubscribeToWITCacheChanges(context.Background(), cache.Selectors{
		{Type: "unix", Value: "uid:1111"},
		{Type: "spiffe_id", Value: joinTokenID.String()},
	})
	require.NoError(t, err)
	defer sub.Finish()

	util.RunWithTimeout(t, time.Second, func() {
		u := <-sub.Updates()
		require.Len(t, u.Identities, 3)
		require.True(t, u.Bundle.Equal(api.bundle))
		for _, identity := range u.Identities {
			require.Equal(t, fmt.Sprintf("WIT-SVID for %s", identity.Entry.EntryId), identity.Token)
			require.NotNil(t, identity.PrivateKey)
		}
	})
}

func TestWITSVIDSyncFailureIsIsolated(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		batchNewWITSVID: func(*mockAPI, int32, *svidv1.BatchNewWITSVIDRequest) (*svidv1.BatchNewWITSVIDResponse, error) {
			return nil, status.Error(codes.Unimplemented, "WIT functionality is disabled")
		},
		svidTTL: 200,
		clk:     clk,
	})

	m := newManager(newWITTestConfig(t, dir, api, km, clk, true))
	require.NoError(t, m.Initialize(context.Background()))
	require.Positive(t, m.x509Cache.CountSVIDs())
	require.Zero(t, m.witCache.CountSVIDs())
	require.Equal(t, int32(1), api.batchNewWITSVIDCount.Load())

	// WIT-SVID failures do not fail entry synchronization or X509-SVID sync,
	// and neither path retries WIT-SVID minting.
	require.NoError(t, m.synchronize(context.Background()))
	require.NoError(t, m.syncX509SVIDs(context.Background()))
	require.Equal(t, int32(1), api.batchNewWITSVIDCount.Load())

	// WIT-SVID sync reports the error to its independent retry loop.
	require.Error(t, m.syncWITSVIDs(context.Background()))
	require.Equal(t, int32(2), api.batchNewWITSVIDCount.Load())
}

func TestWorkloadSVIDsWithMLDSAKey(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	var witRequests atomic.Int32
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		batchNewWITSVID: func(h *mockAPI, _ int32, req *svidv1.BatchNewWITSVIDRequest) (*svidv1.BatchNewWITSVIDResponse, error) {
			witRequests.Add(1)
			resp := new(svidv1.BatchNewWITSVIDResponse)
			for _, param := range req.Params {
				assert.Equal(t, "ML-DSA-65", param.SigningAlgorithm)
				publicKey, err := x509.ParsePKIXPublicKey(param.PublicKey)
				if assert.NoError(t, err) {
					assertMLDSA65PublicKey(t, publicKey)
				}
				resp.Results = append(resp.Results, &svidv1.BatchNewWITSVIDResponse_Result{
					Status: commonapi.OK(),
					Svid: &types.WITSVID{
						Token:     fmt.Sprintf("WIT-SVID for %s", param.EntryId),
						IssuedAt:  h.clk.Now().Unix(),
						ExpiresAt: h.clk.Now().Add(time.Hour).Unix(),
					},
				})
			}
			return resp, nil
		},
		svidTTL: 200,
		clk:     clk,
	})

	c := newWITTestConfig(t, dir, api, km, clk, true)
	c.WorkloadKeyType = workloadkey.MLDSA65
	m := newManager(c)
	require.NoError(t, m.Initialize(context.Background()))
	require.Equal(t, 3, m.CountX509SVIDs())
	require.Equal(t, int32(1), witRequests.Load())

	selectors := cache.Selectors{
		{Type: "unix", Value: "uid:1111"},
		{Type: "spiffe_id", Value: joinTokenID.String()},
	}

	x509Sub, err := m.SubscribeToX509CacheChanges(context.Background(), selectors)
	require.NoError(t, err)
	defer x509Sub.Finish()

	util.RunWithTimeout(t, time.Second, func() {
		u := <-x509Sub.Updates()
		require.Len(t, u.Identities, 3)
		for _, identity := range u.Identities {
			assertMLDSA65PublicKey(t, identity.PrivateKey.Public())
			require.Len(t, identity.SVID, 1)
			matches, err := cryptoutil.KeyMatches(identity.PrivateKey, identity.SVID[0].PublicKey)
			require.NoError(t, err)
			require.True(t, matches)
			_, _, err = x509svid.Verify(identity.SVID, u.Bundle, x509svid.WithTime(clk.Now()))
			require.NoError(t, err)
		}
	})

	witSub, err := m.SubscribeToWITCacheChanges(context.Background(), selectors)
	require.NoError(t, err)
	defer witSub.Finish()

	util.RunWithTimeout(t, time.Second, func() {
		u := <-witSub.Updates()
		require.Len(t, u.Identities, 3)
		for _, identity := range u.Identities {
			require.Equal(t, fmt.Sprintf("WIT-SVID for %s", identity.Entry.EntryId), identity.Token)
			assertMLDSA65PublicKey(t, identity.PrivateKey.Public())
		}
	})
}

func assertMLDSA65PublicKey(t *testing.T, publicKey crypto.PublicKey) {
	mldsaKey, ok := publicKey.(*mldsa.PublicKey)
	if assert.True(t, ok, "expected ML-DSA public key, got %T", publicKey) {
		assert.Equal(t, mldsa.MLDSA65(), mldsaKey.Parameters())
	}
}

func newWITTestConfig(t *testing.T, dir string, api *mockAPI, km keymanager.KeyManager, clk clock.Clock, enableWITSVIDs bool) *Config {
	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	return &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		RotationInterval: time.Hour,
		SyncInterval:     time.Hour,
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
		EnableWITSVIDs:   enableWITSVIDs,
	}
}

func TestSynchronizationWithLRUCache(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	ttl := 3
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: ttl,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		ServerAddr:           api.addr,
		SVID:                 baseSVID,
		SVIDKey:              baseSVIDKey,
		Log:                  testLogger,
		TrustDomain:          trustDomain,
		Storage:              openStorage(t, dir),
		Bundle:               api.bundle,
		Metrics:              &telemetry.Blackhole{},
		RotationInterval:     time.Hour,
		SyncInterval:         time.Hour,
		Clk:                  clk,
		Catalog:              cat,
		WorkloadKeyType:      workloadkey.ECP256,
		X509SVIDCacheMaxSize: 10,
		JWTSVIDCacheMaxSize:  10,
		SVIDStoreCache:       storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy:     rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)

	if err := m.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	require.Equal(t, clk.Now(), m.GetLastSync())

	sub, err := m.SubscribeToX509CacheChanges(context.Background(), cache.Selectors{
		{Type: "unix", Value: "uid:1111"},
		{Type: "spiffe_id", Value: joinTokenID.String()},
	})
	require.NoError(t, err)
	defer sub.Finish()

	// Before synchronization
	identitiesBefore := identitiesByEntryID(m.x509Cache.Identities())
	if len(identitiesBefore) != 3 {
		t.Fatalf("3 cached identities were expected; got %d", len(identitiesBefore))
	}

	// This is the initial update based on the selector set
	u := <-sub.Updates()
	if len(u.Identities) != 3 {
		t.Fatalf("expected 3 identities, got: %d", len(u.Identities))
	}

	if len(u.Bundle.X509Authorities()) != 1 {
		t.Fatal("expected 1 bundle root CA")
	}

	if !u.Bundle.Equal(api.bundle) {
		t.Fatal("received bundle should be equals to the server bundle")
	}

	for key, eu := range identitiesByEntryID(u.Identities) {
		eb, ok := identitiesBefore[key]
		if !ok {
			t.Fatalf("an update was received for an inexistent entry on the cache with EntryId=%v", key)
		}
		require.Equal(t, eb, eu, "identity received does not match identity on cache")
	}

	require.Equal(t, clk.Now(), m.GetLastSync())

	// SVIDs expire after 3 seconds, so we shouldn't expect any updates after
	// 1 second has elapsed.
	clk.Add(time.Second)
	require.NoError(t, m.synchronize(context.Background()))
	select {
	case <-sub.Updates():
		t.Fatal("update unexpected after 1 second")
	default:
	}

	// After advancing another second, the SVIDs should have been refreshed,
	// since the half-time has been exceeded.
	clk.Add(time.Second)
	require.NoError(t, m.synchronize(context.Background()))
	select {
	case u = <-sub.Updates():
	default:
		t.Fatal("update expected after 2 seconds")
	}

	// Make sure the update contains the updated entries and that the cache
	// has a consistent view.
	identitiesAfter := identitiesByEntryID(m.x509Cache.Identities())
	if len(identitiesAfter) != 3 {
		t.Fatalf("expected 3 identities, got: %d", len(identitiesAfter))
	}

	for key, eb := range identitiesBefore {
		ea, ok := identitiesAfter[key]
		if !ok {
			t.Fatalf("expected identity with EntryId=%v after synchronization", key)
		}
		require.NotEqual(t, eb, ea, "there is at least one identity that was not refreshed: %v", ea)
	}

	if len(u.Identities) != 3 {
		t.Fatalf("expected 3 identities, got: %d", len(u.Identities))
	}

	if len(u.Bundle.X509Authorities()) != 1 {
		t.Fatal("expected 1 bundle root CA")
	}

	if !u.Bundle.Equal(api.bundle) {
		t.Fatal("received bundle should be equals to the server bundle")
	}

	for key, eu := range identitiesByEntryID(u.Identities) {
		ea, ok := identitiesAfter[key]
		if !ok {
			t.Fatalf("an update was received for an inexistent entry on the cache with EntryId=%v", key)
		}
		require.Equal(t, eu, ea, "entry received does not match entry on cache")
	}

	require.Equal(t, clk.Now(), m.GetLastSync())
}

func TestSyncRetriesWithDefaultIntervalOnZeroSVIDSReturned(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	startAt := time.Now()
	clk := clock.NewMockAt(t, startAt)
	actualSyncIntervals := []time.Duration{}
	clk.SetAfterHook(func(d time.Duration) <-chan time.Time {
		actualSyncIntervals = append(actualSyncIntervals, d)
		c := make(chan time.Time, 1)
		c <- startAt.Add(time.Second)
		return c
	})
	timeout := time.Second * 10
	getAuthorizedEntriesAttempts := 0

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			// simulate 2 consecutive cache misses in server
			getAuthorizedEntriesAttempts++
			if getAuthorizedEntriesAttempts < 3 {
				return &entryv1.GetAuthorizedEntriesResponse{
					Entries: []*types.Entry{},
				}, nil
			}
			// stop the sync loop with returning the entries because we will now wait for the long 'SyncInterval'
			cancel()
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: 100,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	sto := openStorage(t, dir)
	ts := &trustbundlesources.Config{
		InsecureBootstrap:     false,
		TrustBundleFormat:     "pem",
		TrustBundlePath:       "",
		TrustBundleURL:        "",
		TrustBundleUnixSocket: "",
		TrustDomain:           "example.org",
		ServerAddress:         "localhost",
		ServerPort:            1234,
	}

	tbs := trustbundlesources.New(ts, nil)
	tbs.SetMetrics(&telemetry.Blackhole{})
	err := tbs.SetStorage(sto)
	require.NoError(t, err)

	c := &Config{
		ServerAddr:         api.addr,
		SVID:               baseSVID,
		SVIDKey:            baseSVIDKey,
		Log:                testLogger,
		TrustDomain:        trustDomain,
		TrustBundleSources: tbs,
		Storage:            sto,
		Bundle:             api.bundle,
		Metrics:            &telemetry.Blackhole{},
		RotationInterval:   time.Hour,
		// set sync interval to a high value to proof that synchronizer retries sync
		// with the lower default interval in case 0 entries are returned
		SyncInterval:     time.Hour,
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)

	// initialize generates the first attempt at fetching entries
	if err := m.Initialize(ctx); err != nil {
		t.Fatal(err)
	}

	if err := m.runSynchronizer(ctx); err != nil {
		t.Fatal(err)
	}

	// m.runSynchronizer should fetch the entries 2 more times, totalling 3 attempts
	if getAuthorizedEntriesAttempts != 3 {
		t.Fatalf("did not attempt to fetch entries 3 times; attempts: %d", getAuthorizedEntriesAttempts)
	}

	// m.runSynchronizer should sync 2 times with the faster "DefaultSyncInterval" after no entries are returned
	if (actualSyncIntervals[0] != DefaultSyncInterval) || (actualSyncIntervals[1] != DefaultSyncInterval) {
		t.Fatalf("did not do a fast sync retry after 0 SVIDs were returned; sync intervals: %v", actualSyncIntervals)
	}
}

func TestSyncFailsWithUnknownAuthority(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	// Create a verification error
	ca := testca.New(t, spiffeid.RequireTrustDomainFromString("test.td"))
	ca2 := testca.New(t, spiffeid.RequireTrustDomainFromString("test.td"))
	svid := ca2.CreateX509SVID(spiffeid.RequireFromString("spiffe://test.td/w1"))
	_, _, unknownAuthorityErr := x509svid.Verify(svid.Certificates, ca.X509Bundle())
	require.Error(t, unknownAuthorityErr)

	startAt := time.Now()
	clk := clock.NewMockAt(t, startAt)
	actualSyncIntervals := []time.Duration{}
	clk.SetAfterHook(func(d time.Duration) <-chan time.Time {
		actualSyncIntervals = append(actualSyncIntervals, d)
		c := make(chan time.Time, 1)
		c <- startAt.Add(time.Second)
		return c
	})
	timeout := time.Second * 10
	getAuthorizedEntriesAttempts := 0

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			getAuthorizedEntriesAttempts++
			if getAuthorizedEntriesAttempts > 1 {
				return nil, unknownAuthorityErr
			}
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		svidTTL: 100,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	sto := openStorage(t, dir)
	ts := &trustbundlesources.Config{
		InsecureBootstrap:     false,
		TrustBundleFormat:     "pem",
		TrustBundlePath:       "",
		TrustBundleURL:        "",
		TrustBundleUnixSocket: "",
		TrustDomain:           "example.org",
		ServerAddress:         "localhost",
		ServerPort:            1234,
	}

	tbs := trustbundlesources.New(ts, nil)
	tbs.SetMetrics(&telemetry.Blackhole{})
	err := tbs.SetStorage(sto)
	require.NoError(t, err)

	rebootstrapDelay, _ := time.ParseDuration("10m")
	c := &Config{
		ServerAddr:         api.addr,
		SVID:               baseSVID,
		SVIDKey:            baseSVIDKey,
		Log:                testLogger,
		TrustDomain:        trustDomain,
		TrustBundleSources: tbs,
		RebootstrapMode:    "never",
		RebootstrapDelay:   rebootstrapDelay,
		Storage:            sto,
		Bundle:             api.bundle,
		Metrics:            &telemetry.Blackhole{},
		RotationInterval:   time.Hour,
		// set sync interval to a high value to proof that synchronizer retries sync
		// with the lower default interval in case 0 entries are returned
		SyncInterval:     time.Hour,
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)

	// initialize generates the first attempt at fetching entries
	if err := m.Initialize(ctx); err != nil {
		t.Fatal(err)
	}

	/// Sync to get expected error
	err = m.runSynchronizer(ctx)
	spiretest.RequireErrorPrefix(t, err, "failed to sync with SPIRE Server:")
}

func TestSyncSVIDsWithLRUCache(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(h *mockAPI, count int32, _ *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			switch count {
			case 1:
				return makeGetAuthorizedEntriesResponse(t, "resp2"), nil
			case 2:
				return makeGetAuthorizedEntriesResponse(t, "resp2"), nil
			default:
				return nil, fmt.Errorf("unexpected getAuthorizedEntries call count: %d", count)
			}
		},
		batchNewX509SVIDEntries: func(h *mockAPI, count int32) []*common.RegistrationEntry {
			switch count {
			case 1:
				return makeBatchNewX509SVIDEntries("resp2")
			case 2:
				return makeBatchNewX509SVIDEntries("resp2")
			default:
				return nil
			}
		},
		svidTTL: 3,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		ServerAddr:           api.addr,
		SVID:                 baseSVID,
		SVIDKey:              baseSVIDKey,
		Log:                  testLogger,
		TrustDomain:          trustDomain,
		Storage:              openStorage(t, dir),
		Bundle:               api.bundle,
		Metrics:              &telemetry.Blackhole{},
		Clk:                  clk,
		Catalog:              cat,
		WorkloadKeyType:      workloadkey.ECP256,
		X509SVIDCacheMaxSize: 1,
		JWTSVIDCacheMaxSize:  1,
		SVIDStoreCache:       storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy:     rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)

	if err := m.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	subErrCh := make(chan error, 1)
	go func(ctx context.Context) {
		sub, err := m.SubscribeToX509CacheChanges(ctx, cache.Selectors{
			{Type: "unix", Value: "uid:1111"},
		})
		if err != nil {
			subErrCh <- err
			return
		}
		defer sub.Finish()
		subErrCh <- nil
	}(ctx)

	syncErrCh := make(chan error, 1)
	// run svid sync
	go func(ctx context.Context) {
		syncErrCh <- m.runSyncX509SVIDs(ctx)
	}(ctx)

	// keep clk moving so that subscriber keeps looking for svid
	go func(ctx context.Context) {
		for {
			clk.Add(cache.SVIDSyncInterval)
			if ctx.Err() != nil {
				return
			}
		}
	}(ctx)

	subErr := <-subErrCh
	require.NoError(t, subErr, "subscriber error")

	// ensure 2 SVIDs corresponding to selectors are cached.
	assert.Equal(t, 2, m.x509Cache.CountSVIDs())

	// cancel the ctx to stop Go routines
	cancel()

	syncErr := <-syncErrCh
	assert.NoError(t, syncErr, "svid sync error")
}

func TestSurvivesCARotation(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	ttlSeconds := 3
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(h *mockAPI, count int32, req *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(h *mockAPI, count int32) []*common.RegistrationEntry {
			// Rotate the CA only once, after the agent fetched the initial
			// bundle, so the server ends up with a stable set of two roots
			// no matter how many times the agent renews its SVIDs.
			if count == 1 {
				h.rotateCA()
			}
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		clk: clk,
		// Give a low ttl to get expired entries on each synchronization, forcing
		// the manager to fetch entries from the server.
		svidTTL: ttlSeconds,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	// Give the agent its own copy of the bundle. Sharing the mock server
	// bundle would let the agent observe the rotated CA without syncing.
	agentBundle := api.bundle.Clone()

	ttl := time.Duration(ttlSeconds) * time.Second
	syncInterval := ttl / 2
	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           agentBundle,
		Metrics:          &telemetry.Blackhole{},
		RotationInterval: 1 * time.Hour,
		SyncInterval:     syncInterval,
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)

	sub, err := m.SubscribeToX509CacheChanges(context.Background(), cache.Selectors{{Type: "unix", Value: "uid:1111"}})
	require.NoError(t, err)
	// This should be the update received when Subscribe function was called.
	updates := sub.Updates()
	initialUpdate := <-updates
	initialRoot := initialUpdate.Bundle.X509Authorities()[0]

	defer initializeAndRunManager(t, m)()

	// The first SVID request made the server rotate its CA. The agent learns
	// about the new root on a later sync. The sync timer is armed by another
	// goroutine and has jitter, so keep advancing the clock until an update
	// with a changed bundle shows up.
	var newRoots []*x509.Certificate
	require.Eventually(t, func() bool {
		clk.Add(syncInterval)
		select {
		case update := <-updates:
			newRoots = update.Bundle.X509Authorities()
			return len(newRoots) > 1
		default:
			return false
		}
	}, time.Minute, 10*time.Millisecond)
	require.Contains(t, newRoots, initialRoot)
	require.Len(t, newRoots, 2)
}

func TestFetchJWTSVID(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	fetchResp := &svidv1.NewJWTSVIDResponse{}

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		newJWTSVID: func(*mockAPI, *svidv1.NewJWTSVIDRequest) (*svidv1.NewJWTSVIDResponse, error) {
			return fetchResp, nil
		},
		clk:     clk,
		svidTTL: 200,
	})

	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		Catalog:          cat,
		Clk:              clk,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)
	require.NoError(t, m.Initialize(context.Background()))

	audience := []string{"foo"}

	// nothing in cache, fetch fails
	svid, err := m.FetchJWTSVID(context.Background(), regEntriesMap["resp2"][0], audience)
	require.Error(t, err)
	require.Empty(t, svid)

	testEntry := regEntriesMap["resp2"][0]
	testEntrySPIFFEId, err := idutil.IDProtoFromString(testEntry.SpiffeId)
	require.NoError(t, err)

	now := clk.Now()
	// fetch succeeds
	tokenA := makeTestJWTSVIDToken(t, testEntry.SpiffeId, audience, now, now.Add(time.Minute))
	issuedAtA := now.Unix()
	expiresAtA := now.Add(time.Minute).Unix()
	fetchResp.Svid = &types.JWTSVID{
		Token:     tokenA,
		Id:        testEntrySPIFFEId,
		IssuedAt:  issuedAtA,
		ExpiresAt: expiresAtA,
	}
	svid, err = m.FetchJWTSVID(context.Background(), testEntry, audience)
	require.NoError(t, err)
	require.Equal(t, tokenA, svid.Token)
	require.Equal(t, issuedAtA, svid.IssuedAt.Unix())
	require.Equal(t, expiresAtA, svid.ExpiresAt.Unix())

	// assert cached JWT is returned w/o trying to fetch (since cached version does not expire soon)
	fetchResp.Svid = &types.JWTSVID{
		Token:     makeTestJWTSVIDToken(t, testEntry.SpiffeId, audience, now, now.Add(time.Minute)),
		Id:        testEntrySPIFFEId,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(time.Minute).Unix(),
	}
	svid, err = m.FetchJWTSVID(context.Background(), testEntry, audience)
	require.NoError(t, err)
	require.Equal(t, tokenA, svid.Token)
	require.Equal(t, issuedAtA, svid.IssuedAt.Unix())
	require.Equal(t, expiresAtA, svid.ExpiresAt.Unix())

	// expire the cached JWT soon and make sure new JWT is fetched
	clk.Add(time.Second * 45)
	now = clk.Now()
	tokenC := makeTestJWTSVIDToken(t, testEntry.SpiffeId, audience, now, now.Add(time.Minute))
	issuedAtC := now.Unix()
	expiresAtC := now.Add(time.Minute).Unix()
	fetchResp.Svid = &types.JWTSVID{
		Token:     tokenC,
		Id:        testEntrySPIFFEId,
		IssuedAt:  issuedAtC,
		ExpiresAt: expiresAtC,
	}
	svid, err = m.FetchJWTSVID(context.Background(), testEntry, audience)
	require.NoError(t, err)
	require.Equal(t, tokenC, svid.Token)
	require.Equal(t, issuedAtC, svid.IssuedAt.Unix())
	require.Equal(t, expiresAtC, svid.ExpiresAt.Unix())

	// expire the JWT soon, fail the fetch, and make sure cached JWT is returned
	clk.Add(time.Second * 30)
	fetchResp.Svid = nil
	svid, err = m.FetchJWTSVID(context.Background(), testEntry, audience)
	require.NoError(t, err)
	require.Equal(t, tokenC, svid.Token)
	require.Equal(t, issuedAtC, svid.IssuedAt.Unix())
	require.Equal(t, expiresAtC, svid.ExpiresAt.Unix())

	// now completely expire the JWT and make sure an error is returned, since
	// the fetch fails and the cached version is expired.
	clk.Add(time.Second * 30)
	svid, err = m.FetchJWTSVID(context.Background(), testEntry, audience)
	require.Error(t, err)
	require.Nil(t, svid)
}

func TestFetchJWTSVIDRejectsSVIDForUnexpectedSPIFFEID(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	fetchResp := &svidv1.NewJWTSVIDResponse{}

	clk := clock.NewMock(t)
	mockAPI := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		newJWTSVID: func(*mockAPI, *svidv1.NewJWTSVIDRequest) (*svidv1.NewJWTSVIDResponse, error) {
			return fetchResp, nil
		},
		clk:     clk,
		svidTTL: 200,
	})

	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	baseSVID, baseSVIDKey := mockAPI.newSVID(joinTokenID, 1*time.Hour)

	c := &Config{
		ServerAddr:       mockAPI.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           mockAPI.bundle,
		Metrics:          &telemetry.Blackhole{},
		Catalog:          cat,
		Clk:              clk,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)
	require.NoError(t, m.Initialize(context.Background()))

	entry := regEntriesMap["resp2"][0]
	entrySPIFFEID, err := idutil.IDProtoFromString(entry.SpiffeId)
	require.NoError(t, err)

	otherID := spiffeid.RequireFromPath(trustDomain, "/other-workload")
	otherSPIFFEID, err := idutil.IDProtoFromString(otherID.String())
	require.NoError(t, err)

	audience := []string{"foo"}
	now := clk.Now()

	for _, tt := range []struct {
		name     string
		reported *types.SPIFFEID
		subject  string
	}{
		{
			name:     "server reports unexpected SPIFFE ID",
			reported: otherSPIFFEID,
			subject:  entry.SpiffeId,
		},
		{
			name:     "token subject does not match entry",
			reported: entrySPIFFEID,
			subject:  otherID.String(),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fetchResp.Svid = &types.JWTSVID{
				Token:     makeTestJWTSVIDToken(t, tt.subject, audience, now, now.Add(time.Minute)),
				Id:        tt.reported,
				IssuedAt:  now.Unix(),
				ExpiresAt: now.Add(time.Minute).Unix(),
			}

			svid, err := m.FetchJWTSVID(context.Background(), entry, audience)
			require.Error(t, err)
			require.Nil(t, svid)
			require.Zero(t, m.CountJWTSVIDs(), "mismatched SVID must not be cached")
		})
	}
}

func TestFetchJWTSVIDWithJTIBypassesCache(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	fetchResp := &svidv1.NewJWTSVIDResponse{}

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(*mockAPI, int32, *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			return makeGetAuthorizedEntriesResponse(t, "resp1", "resp2"), nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			return makeBatchNewX509SVIDEntries("resp1", "resp2")
		},
		newJWTSVID: func(*mockAPI, *svidv1.NewJWTSVIDRequest) (*svidv1.NewJWTSVIDResponse, error) {
			return fetchResp, nil
		},
		clk:     clk,
		svidTTL: 200,
	})

	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		Catalog:          cat,
		Clk:              clk,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)
	require.NoError(t, m.Initialize(context.Background()))

	baseEntry := regEntriesMap["resp2"][0]
	jtiEntry := &common.RegistrationEntry{
		EntryId:  baseEntry.EntryId,
		SpiffeId: baseEntry.SpiffeId,
		AdditionalAttributes: &common.RegistrationEntry_AdditionalAttributes{
			JwtSvidIncludeJti: true,
		},
	}
	jtiEntrySPIFFEId, err := idutil.IDProtoFromString(jtiEntry.SpiffeId)
	require.NoError(t, err)

	audience := []string{"foo"}
	now := clk.Now()

	// First call: server returns token A and the cache is empty.
	tokenA := makeTestJWTSVIDToken(t, jtiEntry.SpiffeId, audience, now, now.Add(time.Minute))
	fetchResp.Svid = &types.JWTSVID{
		Token:     tokenA,
		Id:        jtiEntrySPIFFEId,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(time.Minute).Unix(),
	}
	svid, err := m.FetchJWTSVID(context.Background(), jtiEntry, audience)
	require.NoError(t, err)
	require.Equal(t, tokenA, svid.Token)

	// A non-JTI entry would have populated the JWT cache by now. Assert the
	// cache stays empty, proving the fresh token was NOT written back.
	require.Equal(t, 0, m.CountJWTSVIDs(), "JWT-SVID cache must remain empty when JwtSvidIncludeJti is true")

	// Second call: server returns token B with a not-expiring-soon expiration.
	// A cache-respecting fetch would return cached token A; a bypassing fetch
	// must hit the server and return the fresh token B.
	tokenB := makeTestJWTSVIDToken(t, jtiEntry.SpiffeId, audience, now, now.Add(time.Minute))
	fetchResp.Svid = &types.JWTSVID{
		Token:     tokenB,
		Id:        jtiEntrySPIFFEId,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(time.Minute).Unix(),
	}
	svid, err = m.FetchJWTSVID(context.Background(), jtiEntry, audience)
	require.NoError(t, err)
	require.Equal(t, tokenB, svid.Token, "JTI entry must bypass cache reads and return the freshly minted token")
	require.Equal(t, 0, m.CountJWTSVIDs(), "JWT-SVID cache must remain empty after second JTI fetch")
}

func TestStorableSVIDsSync(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(h *mockAPI, count int32, req *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			switch count {
			case 1:
				return makeGetAuthorizedEntriesResponse(t, "resp2", "resp4"), nil
			case 2:
				return makeGetAuthorizedEntriesResponse(t, "resp2", "resp5"), nil
			default:
				return nil, fmt.Errorf("unexpected getAuthorizedEntries call count: %d", count)
			}
		},
		batchNewX509SVIDEntries: func(h *mockAPI, count int32) []*common.RegistrationEntry {
			switch count {
			case 1:
				return makeBatchNewX509SVIDEntries("resp2", "resp4")
			case 2:
				return makeBatchNewX509SVIDEntries("resp2", "resp5")
			default:
				return nil
			}
		},
		svidTTL: 200,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(fakeagentkeymanager.New(t, dir))

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m, closer := initializeAndRunNewManager(t, c)
	defer closer()

	validateResponse := func(records []*storecache.Record, entries []*common.RegistrationEntry) {
		require.NotEmpty(t, entries)
		require.Len(t, records, len(entries))

		// Expected entries, and verify that SVIDs is up to date
		for i, record := range records {
			require.Len(t, records, len(entries))
			spiretest.RequireProtoEqual(t, entries[i], record.Entry)

			// Verify record has latest's SVIDs
			chain := api.lastestSVIDs[record.Entry.EntryId]
			require.Equal(t, chain, record.Svid.Chain)
		}
	}

	// Fist call will take resp4 and create SVIDs since it is the first call
	entries := regEntriesMap["resp4"]
	records := m.svidStoreCache.Records()
	validateResponse(records, entries)

	// manually synchronize again
	if err := m.synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Second call will take resp5 and update SVID, this tests is not testing the process to update cache
	// but that is updating based on sync
	entries = regEntriesMap["resp5"]
	records = m.svidStoreCache.Records()
	validateResponse(records, entries)
}

func makeGetAuthorizedEntriesResponse(t *testing.T, respKeys ...string) *entryv1.GetAuthorizedEntriesResponse {
	var entries []*types.Entry
	for _, respKey := range respKeys {
		for _, regEntry := range regEntriesMap[respKey] {
			// Only some of the fields are populated by the client
			spiffeID, err := spiffeid.FromString(regEntry.SpiffeId)
			require.NoError(t, err)
			entries = append(entries, &types.Entry{
				Id:                   regEntry.EntryId,
				SpiffeId:             api.ProtoFromID(spiffeID),
				FederatesWith:        regEntry.FederatesWith,
				RevisionNumber:       regEntry.RevisionNumber,
				Selectors:            api.ProtoFromSelectors(regEntry.Selectors),
				StoreSvid:            regEntry.StoreSvid,
				AdditionalAttributes: api.ProtoFromAdditionalAttributes(regEntry.AdditionalAttributes),
			})
		}
	}

	return &entryv1.GetAuthorizedEntriesResponse{
		Entries: entries,
	}
}

func makeBatchNewX509SVIDEntries(regEntryKeys ...string) []*common.RegistrationEntry {
	var regEntries []*common.RegistrationEntry
	for _, regEntryKey := range regEntryKeys {
		regEntries = append(regEntries, regEntriesMap[regEntryKey]...)
	}

	return regEntries
}

// makeTestJWTSVIDToken creates a signed JWT-SVID with the given subject and
// audience. The signature is not meant to be verified by tests.
func makeTestJWTSVIDToken(t *testing.T, subject string, audience []string, issuedAt, expiresAt time.Time) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, &jose.SignerOptions{})
	require.NoError(t, err)

	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Subject:  subject,
		Audience: audience,
		IssuedAt: jwt.NewNumericDate(issuedAt),
		Expiry:   jwt.NewNumericDate(expiresAt),
	}).Serialize()
	require.NoError(t, err)

	return token
}

func regEntriesAsMap(res []*common.RegistrationEntry) (result map[string]*common.RegistrationEntry) {
	result = map[string]*common.RegistrationEntry{}
	for _, re := range res {
		result[re.EntryId] = re
	}
	return result
}

func identitiesByEntryID(ces []cache.X509Identity) (result map[string]cache.X509Identity) {
	result = map[string]cache.X509Identity{}
	for _, ce := range ces {
		result[ce.Entry.EntryId] = ce
	}
	return result
}

func compareRegistrationEntries(t *testing.T, expected, actual []*common.RegistrationEntry) {
	if len(expected) != len(actual) {
		t.Fatalf("entries count doesn't match, expected: %d, got: %d", len(expected), len(actual))
	}

	expectedMap := regEntriesAsMap(expected)
	actualMap := regEntriesAsMap(actual)

	for id, ee := range expectedMap {
		ae, ok := actualMap[id]
		if !ok {
			t.Fatalf("entries should be equals, expected: %s, got: <none>", ee.String())
		}

		if ee.String() != ae.String() {
			t.Fatalf("entries should be equals, expected: %s, got: %s", ee.String(), ae.String())
		}
	}
}

type mockAPIConfig struct {
	km                      keymanager.KeyManager
	getAuthorizedEntries    func(api *mockAPI, count int32, req *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error)
	batchNewX509SVIDEntries func(api *mockAPI, count int32) []*common.RegistrationEntry
	batchNewWITSVID         func(api *mockAPI, count int32, req *svidv1.BatchNewWITSVIDRequest) (*svidv1.BatchNewWITSVIDResponse, error)
	newJWTSVID              func(api *mockAPI, req *svidv1.NewJWTSVIDRequest) (*svidv1.NewJWTSVIDResponse, error)

	svidTTL int
	clk     clock.Clock
}

type mockAPI struct {
	t *testing.T
	c *mockAPIConfig

	addr string

	bundle *spiffebundle.Bundle
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey

	svid []*x509.Certificate

	// Counts the number of requests received from clients
	getAuthorizedEntriesCount atomic.Int32
	batchNewX509SVIDCount     atomic.Int32
	batchNewWITSVIDCount      atomic.Int32

	// Last agent version received via PostStatus
	lastAgentVersion string

	taintedX509Authority *x509.Certificate

	clk clock.Clock

	// Add latest's SVIDs per entry, to verify returned SVIDs are valid
	lastestSVIDs map[string][]*x509.Certificate

	agentv1.UnimplementedAgentServer
	bundlev1.UnimplementedBundleServer
	entryv1.UnimplementedEntryServer
	svidv1.UnimplementedSVIDServer
}

func newMockAPI(t *testing.T, config *mockAPIConfig) *mockAPI {
	bundle := spiffebundle.New(trustDomain)
	bundle.SetRefreshHint(0)
	bundle.SetSequenceNumber(0)
	h := &mockAPI{
		t:            t,
		c:            config,
		bundle:       bundle,
		clk:          config.clk,
		lastestSVIDs: make(map[string][]*x509.Certificate),
	}

	h.rotateCA()

	serverID := idutil.RequireServerID(trustDomain)
	h.svid = createSVIDWithKey(t, config.clk, h.ca, h.caKey, serverID, time.Hour, serverKey)

	tlsConfig := &tls.Config{
		GetConfigForClient: h.getGRPCServerConfig,
		MinVersion:         tls.VersionTLS12,
	}

	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsConfig)))
	agentv1.RegisterAgentServer(server, h)
	bundlev1.RegisterBundleServer(server, h)
	entryv1.RegisterEntryServer(server, h)
	svidv1.RegisterSVIDServer(server, h)

	listener, err := net.Listen("tcp", "localhost:")
	require.NoError(t, err)
	h.addr = listener.Addr().String()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Serve(listener)
		if err != nil {
			panic(fmt.Errorf("error starting mock server: %w", err))
		}
	}()

	t.Cleanup(func() {
		server.Stop()
		assert.NoError(t, <-errCh)
	})

	return h
}

func (h *mockAPI) RenewAgent(ctx context.Context, req *agentv1.RenewAgentRequest) (*agentv1.RenewAgentResponse, error) {
	agentSVID, _ := h.getCertFromCtx(ctx)
	agentID, _ := x509svid.IDFromCert(agentSVID)
	svid := h.newSVIDFromCSR(agentID, req.Params.Csr)
	return &agentv1.RenewAgentResponse{
		Svid: &types.X509SVID{
			CertChain: x509util.RawCertsFromCertificates(svid),
			ExpiresAt: svid[0].NotAfter.Unix(),
		},
	}, nil
}

func (h *mockAPI) PostStatus(_ context.Context, req *agentv1.PostStatusRequest) (*agentv1.PostStatusResponse, error) {
	h.lastAgentVersion = req.AgentVersion
	return &agentv1.PostStatusResponse{}, nil
}

func (h *mockAPI) GetAuthorizedEntries(_ context.Context, req *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
	count := h.getAuthorizedEntriesCount.Add(1)
	if h.c.getAuthorizedEntries != nil {
		return h.c.getAuthorizedEntries(h, count, req)
	}
	return nil, errors.New("no GetAuthorizedEntries implementation for test")
}

func (h *mockAPI) SyncAuthorizedEntries(stream entryv1.Entry_SyncAuthorizedEntriesServer) error {
	count := h.getAuthorizedEntriesCount.Add(1)
	if h.c.getAuthorizedEntries == nil {
		return errors.New("no GetAuthorizedEntries implementation for test")
	}
	resp, err := h.c.getAuthorizedEntries(h, count, &entryv1.GetAuthorizedEntriesRequest{})
	if err != nil {
		return err
	}

	entries := make([]api.ReadOnlyEntry, 0, len(resp.Entries))
	for _, e := range resp.Entries {
		entries = append(entries, api.NewReadOnlyEntry(e))
	}

	const entryPageSize = 50
	return serverentryv1.SyncAuthorizedEntries(stream, entries, entryPageSize)
}

func (h *mockAPI) BatchNewX509SVID(_ context.Context, req *svidv1.BatchNewX509SVIDRequest) (*svidv1.BatchNewX509SVIDResponse, error) {
	count := h.batchNewX509SVIDCount.Add(1)

	var entries map[string]*common.RegistrationEntry
	if h.c.batchNewX509SVIDEntries != nil {
		entries = regEntriesAsMap(h.c.batchNewX509SVIDEntries(h, count))
	}
	resp := new(svidv1.BatchNewX509SVIDResponse)
	for _, param := range req.Params {
		entry, ok := entries[param.EntryId]
		if !ok {
			resp.Results = append(resp.Results, &svidv1.BatchNewX509SVIDResponse_Result{
				Status: commonapi.CreateStatusf(codes.NotFound, "entry %q not found", param.EntryId),
			})
			continue
		}
		svid := h.newSVIDFromCSR(spiffeid.RequireFromString(entry.SpiffeId), param.Csr)

		// Keep latest's SVIDs per entry
		h.lastestSVIDs[entry.EntryId] = svid

		resp.Results = append(resp.Results, &svidv1.BatchNewX509SVIDResponse_Result{
			Status: commonapi.OK(),
			Svid: &types.X509SVID{
				CertChain: x509util.RawCertsFromCertificates(svid),
				ExpiresAt: svid[0].NotAfter.Unix(),
			},
		})
	}
	return resp, nil
}

func (h *mockAPI) BatchNewWITSVID(_ context.Context, req *svidv1.BatchNewWITSVIDRequest) (*svidv1.BatchNewWITSVIDResponse, error) {
	count := h.batchNewWITSVIDCount.Add(1)
	if h.c.batchNewWITSVID != nil {
		return h.c.batchNewWITSVID(h, count, req)
	}

	now := h.clk.Now()
	resp := new(svidv1.BatchNewWITSVIDResponse)
	for _, param := range req.Params {
		if _, err := x509.ParsePKIXPublicKey(param.PublicKey); err != nil {
			resp.Results = append(resp.Results, &svidv1.BatchNewWITSVIDResponse_Result{
				Status: commonapi.CreateStatusf(codes.InvalidArgument, "malformed public key for entry %q", param.EntryId),
			})
			continue
		}

		resp.Results = append(resp.Results, &svidv1.BatchNewWITSVIDResponse_Result{
			Status: commonapi.OK(),
			Svid: &types.WITSVID{
				Token:     fmt.Sprintf("WIT-SVID for %s", param.EntryId),
				IssuedAt:  now.Unix(),
				ExpiresAt: now.Add(time.Hour).Unix(),
			},
		})
	}
	return resp, nil
}

func (h *mockAPI) NewJWTSVID(_ context.Context, req *svidv1.NewJWTSVIDRequest) (*svidv1.NewJWTSVIDResponse, error) {
	if h.c.newJWTSVID != nil {
		return h.c.newJWTSVID(h, req)
	}
	return nil, errors.New("no FetchJWTSVID implementation for test")
}

func (h *mockAPI) GetBundle(context.Context, *bundlev1.GetBundleRequest) (*types.Bundle, error) {
	bundle := bundleutil.BundleProtoFromRootCAs(h.bundle.TrustDomain().IDString(), h.bundle.X509Authorities())
	if h.taintedX509Authority != nil {
		for _, eachRootCA := range bundle.RootCas {
			if reflect.DeepEqual(eachRootCA.DerBytes, h.taintedX509Authority.Raw) {
				eachRootCA.TaintedKey = true
			}
		}
	}

	return api.BundleToProto(bundle)
}

func (h *mockAPI) GetFederatedBundle(_ context.Context, req *bundlev1.GetFederatedBundleRequest) (*types.Bundle, error) {
	return &types.Bundle{
		TrustDomain: req.TrustDomain,
		X509Authorities: []*types.X509Certificate{
			{Asn1: h.ca.Raw},
		},
	}, nil
}

// taintCurrentX509Authority create a new X.509 authority and taint old
func (h *mockAPI) taintCurrentX509Authority() {
	h.taintedX509Authority = h.ca
	ca, caKey := createCA(h.t, h.clk)
	h.ca = ca
	h.caKey = caKey
	h.bundle.AddX509Authority(ca)
}

func (h *mockAPI) rotateCA() {
	ca, caKey := createCA(h.t, h.clk)
	h.ca = ca
	h.caKey = caKey
	h.bundle.AddX509Authority(ca)
}

func (h *mockAPI) newSVID(spiffeID spiffeid.ID, ttl time.Duration) ([]*x509.Certificate, keymanager.Key) {
	return createSVID(h.t, h.c.km, h.clk, h.ca, h.caKey, spiffeID, ttl)
}

func (h *mockAPI) newSVIDFromCSR(spiffeID spiffeid.ID, csr []byte) []*x509.Certificate {
	return createSVIDFromCSR(h.t, h.clk, h.ca, h.caKey, spiffeID, csr, h.c.svidTTL)
}

func (h *mockAPI) getGRPCServerConfig(*tls.ClientHelloInfo) (*tls.Config, error) {
	certChain := [][]byte{}
	for _, c := range h.svid {
		certChain = append(certChain, c.Raw)
	}
	certChain = append(certChain, h.ca.Raw)
	certs := []tls.Certificate{{
		Certificate: certChain,
		PrivateKey:  serverKey,
	}}

	roots := x509.NewCertPool()
	roots.AddCert(h.ca)

	return &tls.Config{
		ClientAuth:   tls.VerifyClientCertIfGiven,
		Certificates: certs,
		ClientCAs:    roots,
		MinVersion:   tls.VersionTLS12,
		NextProtos: []string{
			"h2",
		},
	}, nil
}

func (h *mockAPI) getCertFromCtx(ctx context.Context) (certificate *x509.Certificate, err error) {
	ctxPeer, ok := peer.FromContext(ctx)
	if !ok {
		return nil, errors.New("no peer information")
	}
	tlsInfo, ok := ctxPeer.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, errors.New("no TLS auth info for peer")
	}

	if len(tlsInfo.State.VerifiedChains) == 0 {
		return nil, errors.New("no verified client certificate presented by peer")
	}
	chain := tlsInfo.State.VerifiedChains[0]
	if len(chain) == 0 {
		// this shouldn't be possible with the tls package, but we should be
		// defensive.
		return nil, errors.New("verified client chain is missing certificates")
	}

	return chain[0], nil
}

func createCA(t *testing.T, clk clock.Clock) (*x509.Certificate, *ecdsa.PrivateKey) {
	tmpl, err := util.NewCATemplate(clk, trustDomain)
	if err != nil {
		t.Fatalf("cannot create ca template: %v", err)
	}

	ca, caKey, err := util.SelfSign(tmpl)
	if err != nil {
		t.Fatalf("cannot self sign ca template: %v", err)
	}
	return ca, caKey
}

func createSVID(t *testing.T, km keymanager.KeyManager, clk clock.Clock, ca *x509.Certificate, caKey *ecdsa.PrivateKey, spiffeID spiffeid.ID, ttl time.Duration) ([]*x509.Certificate, keymanager.Key) {
	svidKey, err := keymanager.ForSVID(km).GenerateKey(context.Background(), nil)
	require.NoError(t, err)

	return createSVIDWithKey(t, clk, ca, caKey, spiffeID, ttl, svidKey), svidKey
}

func createSVIDWithKey(t *testing.T, clk clock.Clock, ca *x509.Certificate, caKey *ecdsa.PrivateKey, spiffeID spiffeid.ID, ttl time.Duration, svidKey crypto.Signer) []*x509.Certificate {
	tmpl, err := util.NewSVIDTemplate(clk, spiffeID.String())
	require.NoError(t, err)

	tmpl.NotAfter = tmpl.NotBefore.Add(ttl)
	tmpl.PublicKey = svidKey.Public()

	svid, _, err := util.Sign(tmpl, ca, caKey)
	require.NoError(t, err)

	return []*x509.Certificate{svid}
}

func createSVIDFromCSR(t *testing.T, clk clock.Clock, ca *x509.Certificate, caKey *ecdsa.PrivateKey, spiffeID spiffeid.ID, csr []byte, ttl int) []*x509.Certificate {
	req, err := x509.ParseCertificateRequest(csr)
	require.NoError(t, err)

	tmpl, err := util.NewSVIDTemplate(clk, spiffeID.String())
	require.NoError(t, err)
	tmpl.PublicKey = req.PublicKey
	tmpl.NotAfter = tmpl.NotBefore.Add(time.Duration(ttl) * time.Second)

	svid, _, err := util.Sign(tmpl, ca, caKey)
	require.NoError(t, err)

	return []*x509.Certificate{svid}
}

func initializeNewManager(t *testing.T, c *Config) *manager {
	m := newManager(c)
	require.NoError(t, m.Initialize(context.Background()))
	return m
}

func initializeAndRunNewManager(t *testing.T, c *Config) (*manager, func()) {
	m := initializeNewManager(t, c)
	return m, runManager(t, m)
}

func initializeAndRunManager(t *testing.T, m *manager) (closer func()) {
	require.NoError(t, m.Initialize(context.Background()))
	return runManager(t, m)
}

func runManager(t *testing.T, m *manager) (closer func()) {
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	wg.Go(func() {
		if err := m.Run(ctx); err != nil {
			t.Error(err)
		}
	})
	return func() {
		cancel()
		wg.Wait()
	}
}

func svidsEqual(as, bs []*x509.Certificate) bool {
	if len(as) != len(bs) {
		return false
	}
	for i := range as {
		if !as[i].Equal(bs[i]) {
			return false
		}
	}
	return true
}

func openStorage(t *testing.T, dir string) storage.Storage {
	sto, err := storage.Open(dir)
	require.NoError(t, err)
	return sto
}

func TestNewSynchronizeBackoff(t *testing.T) {
	for _, tt := range []struct {
		name         string
		syncInterval time.Duration
		config       *SyncRetryBackoffConfig
		expect       []time.Duration
	}{
		{
			name:         "defaults to the sync interval capped at 48 times the sync interval",
			syncInterval: 5 * time.Second,
			expect: []time.Duration{
				5000 * time.Millisecond,
				7500 * time.Millisecond,
				11250 * time.Millisecond,
				16875 * time.Millisecond,
				25312500 * time.Microsecond,
				37968750 * time.Microsecond,
			},
		},
		{
			name:         "defaults are capped at eight minutes for large sync intervals",
			syncInterval: 5 * time.Minute,
			expect: []time.Duration{
				5 * time.Minute,
				450 * time.Second,
				8 * time.Minute,
				8 * time.Minute,
			},
		},
		{
			name:         "configured max interval and multiplier are used",
			syncInterval: time.Second,
			config: &SyncRetryBackoffConfig{
				MaxInterval: 4 * time.Second,
				Multiplier:  new(3.0),
			},
			expect: []time.Duration{
				time.Second,
				3 * time.Second,
				4 * time.Second,
				4 * time.Second,
			},
		},
		{
			name:         "unset fields fall back to the defaults",
			syncInterval: 5 * time.Second,
			config: &SyncRetryBackoffConfig{
				MaxInterval: 15 * time.Second,
			},
			expect: []time.Duration{
				5000 * time.Millisecond,
				7500 * time.Millisecond,
				11250 * time.Millisecond,
				15 * time.Second,
				15 * time.Second,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clk := clock.NewMock(t)
			jitter := 0.10
			if tt.config != nil {
				tt.config.Jitter = &jitter
			}

			b := newSynchronizeBackoff(clk, tt.syncInterval, tt.config)
			for _, expect := range tt.expect {
				actual := b.NextBackOff()
				require.GreaterOrEqual(t, actual, expect-time.Duration(jitter*float64(expect)))
				require.LessOrEqual(t, actual, expect+time.Duration(jitter*float64(expect)))
				clk.Add(expect)
			}
		})
	}
}

func TestNewSynchronizeBackoffJitter(t *testing.T) {
	clk := clock.NewMock(t)
	b := newSynchronizeBackoff(clk, 5*time.Second, &SyncRetryBackoffConfig{Jitter: new(0.0)})

	require.Equal(t, 5*time.Second, b.NextBackOff())
	clk.Add(5 * time.Second)
	require.Equal(t, 7500*time.Millisecond, b.NextBackOff())
}

func TestSynchronizationSkipsMismatchedX509SVID(t *testing.T) {
	dir := spiretest.TempDir(t)
	km := fakeagentkeymanager.New(t, dir)

	clk := clock.NewMock(t)
	oldEntry := &common.RegistrationEntry{
		EntryId:        "entry-1",
		SpiffeId:       "spiffe://example.org/old",
		Selectors:      []*common.Selector{{Type: "unix", Value: "uid:1000"}},
		RevisionNumber: 1,
	}
	newEntry := &common.RegistrationEntry{
		EntryId:        "entry-1",
		SpiffeId:       "spiffe://example.org/new",
		Selectors:      []*common.Selector{{Type: "unix", Value: "uid:1000"}},
		RevisionNumber: 2,
	}

	var batchCalls int
	api := newMockAPI(t, &mockAPIConfig{
		km: km,
		getAuthorizedEntries: func(h *mockAPI, _ int32, _ *entryv1.GetAuthorizedEntriesRequest) (*entryv1.GetAuthorizedEntriesResponse, error) {
			id := spiffeid.RequireFromString(newEntry.SpiffeId)
			return &entryv1.GetAuthorizedEntriesResponse{
				Entries: []*types.Entry{{
					Id:             newEntry.EntryId,
					SpiffeId:       api.ProtoFromID(id),
					Selectors:      api.ProtoFromSelectors(newEntry.Selectors),
					RevisionNumber: newEntry.RevisionNumber,
				}},
			}, nil
		},
		batchNewX509SVIDEntries: func(*mockAPI, int32) []*common.RegistrationEntry {
			batchCalls++
			if batchCalls == 1 {
				// Simulate another SPIRE server instance that has not synced the update yet.
				return []*common.RegistrationEntry{oldEntry}
			}
			return []*common.RegistrationEntry{newEntry}
		},
		svidTTL: 3,
		clk:     clk,
	})

	baseSVID, baseSVIDKey := api.newSVID(joinTokenID, 1*time.Hour)
	cat := fakeagentcatalog.New()
	cat.SetKeyManager(km)

	c := &Config{
		ServerAddr:       api.addr,
		SVID:             baseSVID,
		SVIDKey:          baseSVIDKey,
		Log:              testLogger,
		TrustDomain:      trustDomain,
		Storage:          openStorage(t, dir),
		Bundle:           api.bundle,
		Metrics:          &telemetry.Blackhole{},
		Clk:              clk,
		Catalog:          cat,
		WorkloadKeyType:  workloadkey.ECP256,
		SVIDStoreCache:   storecache.New(&storecache.Config{TrustDomain: trustDomain, Log: testLogger}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	}

	m := newManager(c)
	require.NoError(t, m.Initialize(context.Background()))

	// Because the returned SVID had the old SPIFFE ID, it must not be cached and the entry remains stale.
	stale := m.x509Cache.GetStaleEntries()
	require.Len(t, stale, 1)
	require.Equal(t, newEntry.EntryId, stale[0].Entry.EntryId)

	// Next synchronization hits a server that has converged and signs the matching SVID.
	require.NoError(t, m.synchronize(context.Background()))
	require.Empty(t, m.x509Cache.GetStaleEntries())
}
