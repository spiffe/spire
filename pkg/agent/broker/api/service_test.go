package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/exp/proto/spiffe/broker"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/agent/api/rpccontext"
	workloadattestor "github.com/spiffe/spire/pkg/agent/attestor/workload"
	"github.com/spiffe/spire/pkg/agent/client"
	"github.com/spiffe/spire/pkg/agent/manager"
	"github.com/spiffe/spire/pkg/agent/manager/cache"
	"github.com/spiffe/spire/pkg/common/bundleutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/proto/spire/common"
	testclock "github.com/spiffe/spire/test/clock"
	"github.com/spiffe/spire/test/fakes/fakemetrics"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/spiffe/spire/test/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

const (
	k8sType = "type.googleapis.com/spiffe.broker.KubernetesObjectReference"
	pidType = "type.googleapis.com/spiffe.broker.PIDReference"
)

func udsContext() context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		Addr: &net.UnixAddr{Name: "/tmp/broker.sock", Net: "unix"},
	})
}

func tcpContext() context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		Addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 12345},
	})
}

func ref(typeURL string) *anypb.Any {
	if typeURL == "" {
		return nil
	}
	return &anypb.Any{TypeUrl: typeURL}
}

func TestIsTCPCaller(t *testing.T) {
	assert.True(t, isTCPCaller(tcpContext()))
	assert.False(t, isTCPCaller(udsContext()))
	assert.False(t, isTCPCaller(context.Background()))
}

func TestAuthorizeReferenceType(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")
	other := spiffeid.RequireFromString("spiffe://example.org/other")

	for _, tt := range []struct {
		name       string
		byCaller   map[spiffeid.ID]ReferenceTypePolicy
		ctx        context.Context
		caller     spiffeid.ID
		ref        *anypb.Any
		expectCode codes.Code
	}{
		{
			name:       "nil reference is rejected before any gate",
			ctx:        udsContext(),
			caller:     caller,
			ref:        ref(""),
			expectCode: codes.InvalidArgument,
		},
		{
			name:       "empty type url is rejected",
			ctx:        udsContext(),
			caller:     caller,
			ref:        &anypb.Any{},
			expectCode: codes.InvalidArgument,
		},
		{
			name: "caller present and type allowed over UDS",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				Types: map[string]ReferenceTypeAccess{k8sType: {}},
			}},
			ctx:        udsContext(),
			caller:     caller,
			ref:        ref(k8sType),
			expectCode: codes.OK,
		},
		{
			name: "caller present and type not allowed",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				Types: map[string]ReferenceTypeAccess{k8sType: {}},
			}},
			ctx:        udsContext(),
			caller:     caller,
			ref:        ref(pidType),
			expectCode: codes.PermissionDenied,
		},
		{
			name: "caller absent from map behaves as wildcard over UDS",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{other: {
				Types: map[string]ReferenceTypeAccess{k8sType: {}},
			}},
			ctx:        udsContext(),
			caller:     caller,
			ref:        ref(pidType),
			expectCode: codes.OK,
		},
		{
			name: "TCP caller allowed when reference type opts in",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				Types: map[string]ReferenceTypeAccess{k8sType: {AllowOverTCP: true}},
			}},
			ctx:        tcpContext(),
			caller:     caller,
			ref:        ref(k8sType),
			expectCode: codes.OK,
		},
		{
			name: "TCP caller denied when reference type does not opt in",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				Types: map[string]ReferenceTypeAccess{k8sType: {}},
			}},
			ctx:        tcpContext(),
			caller:     caller,
			ref:        ref(k8sType),
			expectCode: codes.PermissionDenied,
		},
		{
			name:       "TCP caller denied when caller has no policy",
			ctx:        tcpContext(),
			caller:     caller,
			ref:        ref(k8sType),
			expectCode: codes.PermissionDenied,
		},
		{
			name: "wildcard allows any type over UDS",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				AllowAny: true,
			}},
			ctx:        udsContext(),
			caller:     caller,
			ref:        ref(pidType),
			expectCode: codes.OK,
		},
		{
			name: "wildcard allows any type over TCP when it opts in",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				AllowAny:        true,
				AllowAnyOverTCP: true,
			}},
			ctx:        tcpContext(),
			caller:     caller,
			ref:        ref(pidType),
			expectCode: codes.OK,
		},
		{
			name: "wildcard denies TCP by default",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				AllowAny: true,
			}},
			ctx:        tcpContext(),
			caller:     caller,
			ref:        ref(pidType),
			expectCode: codes.PermissionDenied,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := New(Config{
				AllowedReferenceTypesByCaller: tt.byCaller,
			})
			err := s.authorizeReferenceType(tt.ctx, tt.caller, tt.ref)
			if tt.expectCode == codes.OK {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.expectCode, status.Code(err))
		})
	}
}

func brokerCallerContext(caller spiffeid.ID) context.Context {
	spiffeURL, _ := url.Parse(caller.String())
	log, _ := test.NewNullLogger()
	ctx := rpccontext.WithLogger(context.Background(), log)
	return peer.NewContext(ctx, &peer.Peer{
		Addr:     &net.UnixAddr{Name: "/tmp/broker.sock", Net: "unix"},
		AuthInfo: credentials.TLSInfo{SPIFFEID: spiffeURL},
	})
}

var _ workloadattestor.Attestor = fakeAttestor{}

type fakeAttestor struct {
	selectors []*common.Selector
	err       error
}

func (a fakeAttestor) Attest(context.Context, int) ([]*common.Selector, error) {
	return a.selectors, a.err
}

func (a fakeAttestor) AttestReference(context.Context, *anypb.Any) ([]*common.Selector, error) {
	return a.selectors, a.err
}

type fakeManager struct {
	manager.Manager

	entries         []*common.RegistrationEntry
	jwtSVIDs        map[string]*client.JWTSVID
	err             error
	subscribeErr    error
	cacheSubscriber *fakeCacheSubscriber
	bundleCache     *cache.BundleCache

	mu                  sync.Mutex
	subscribedSelectors []cache.Selectors
	subscribeResults    []cache.Subscriber[cache.X509WorkloadUpdate]
}

func (m *fakeManager) MatchingRegistrationEntries([]*common.Selector) []*common.RegistrationEntry {
	return m.entries
}

func (m *fakeManager) FetchJWTSVID(_ context.Context, entry *common.RegistrationEntry, _ []string) (*client.JWTSVID, error) {
	if m.err != nil {
		return nil, m.err
	}
	svid, ok := m.jwtSVIDs[entry.SpiffeId]
	if !ok {
		return nil, errors.New("no SVID for entry")
	}
	return svid, nil
}

func (m *fakeManager) SubscribeToX509CacheChanges(_ context.Context, selectors cache.Selectors) (cache.Subscriber[cache.X509WorkloadUpdate], error) {
	m.mu.Lock()
	m.subscribedSelectors = append(m.subscribedSelectors, selectors)
	if m.subscribeErr != nil {
		err := m.subscribeErr
		m.mu.Unlock()
		return nil, err
	}
	if len(m.subscribeResults) > 0 {
		sub := m.subscribeResults[0]
		m.subscribeResults = m.subscribeResults[1:]
		m.mu.Unlock()
		return sub, nil
	}
	m.mu.Unlock()
	return m.cacheSubscriber, nil
}

func (m *fakeManager) subscribedSelectorsSnapshot() []cache.Selectors {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]cache.Selectors(nil), m.subscribedSelectors...)
}

func (m *fakeManager) SubscribeToBundleChanges() *cache.BundleStream {
	return m.bundleCache.SubscribeToBundleChanges()
}

type fakeCacheSubscriber struct {
	ch chan *cache.X509WorkloadUpdate

	finishOnce sync.Once
	finished   chan struct{}
}

func (s *fakeCacheSubscriber) Updates() <-chan *cache.X509WorkloadUpdate {
	return s.ch
}

func (s *fakeCacheSubscriber) Finish() {
	if s.finished == nil {
		return
	}
	s.finishOnce.Do(func() { close(s.finished) })
}

type fakeAttestation struct {
	selectors []*common.Selector
	err       error
}

// scriptedAttestor returns a scripted sequence of attestation results. The
// last result is repeated once the sequence is exhausted.
type scriptedAttestor struct {
	mu      sync.Mutex
	results []fakeAttestation
	calls   int
	called  chan<- struct{}
}

func (a *scriptedAttestor) Attest(ctx context.Context, _ int) ([]*common.Selector, error) {
	return a.AttestReference(ctx, nil)
}

func (a *scriptedAttestor) AttestReference(context.Context, *anypb.Any) ([]*common.Selector, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.results) == 0 {
		return nil, errors.New("no scripted attestation results")
	}
	idx := min(a.calls, len(a.results)-1)
	a.calls++
	if a.called != nil {
		select {
		case a.called <- struct{}{}:
		default:
		}
	}
	return a.results[idx].selectors, a.results[idx].err
}

func TestGetCallerContext(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")

	for _, tt := range []struct {
		name       string
		ctx        context.Context
		expectCode codes.Code
		expectID   spiffeid.ID
	}{
		{
			name:       "no peer in context",
			ctx:        context.Background(),
			expectCode: codes.Unauthenticated,
		},
		{
			name: "peer with no auth info",
			ctx: peer.NewContext(context.Background(), &peer.Peer{
				Addr: &net.UnixAddr{Name: "/tmp/broker.sock", Net: "unix"},
			}),
			expectCode: codes.Unauthenticated,
		},
		{
			name: "auth info is not TLSInfo",
			ctx: peer.NewContext(context.Background(), &peer.Peer{
				Addr:     &net.UnixAddr{Name: "/tmp/broker.sock", Net: "unix"},
				AuthInfo: insecureAuthInfo{},
			}),
			expectCode: codes.Unauthenticated,
		},
		{
			name: "TLSInfo has no SPIFFE ID",
			ctx: peer.NewContext(context.Background(), &peer.Peer{
				Addr:     &net.UnixAddr{Name: "/tmp/broker.sock", Net: "unix"},
				AuthInfo: credentials.TLSInfo{},
			}),
			expectCode: codes.Unauthenticated,
		},
		{
			name:       "valid caller identity",
			ctx:        brokerCallerContext(caller),
			expectCode: codes.OK,
			expectID:   caller,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := New(Config{})
			id, err := s.getCallerContext(tt.ctx)
			if tt.expectCode != codes.OK {
				require.Error(t, err)
				assert.Equal(t, tt.expectCode, status.Code(err))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectID, id)
		})
	}
}

type insecureAuthInfo struct{}

func (insecureAuthInfo) AuthType() string { return "insecure" }

func TestConstructValidSelectorsFromReference(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")
	wantSelectors := []*common.Selector{{Type: "k8s", Value: "ns:default"}}

	for _, tt := range []struct {
		name       string
		ref        *broker.WorkloadReference
		attestErr  error
		expectCode codes.Code
	}{
		{
			name:       "nil reference",
			ref:        nil,
			expectCode: codes.InvalidArgument,
		},
		{
			name:       "attestor returns a status error",
			ref:        &broker.WorkloadReference{Reference: ref(k8sType)},
			attestErr:  status.Error(codes.NotFound, "no such workload"),
			expectCode: codes.NotFound,
		},
		{
			name:       "attestor returns an opaque error",
			ref:        &broker.WorkloadReference{Reference: ref(k8sType)},
			attestErr:  errors.New("boom"),
			expectCode: codes.Unauthenticated,
		},
		{
			name:       "success",
			ref:        &broker.WorkloadReference{Reference: ref(k8sType)},
			expectCode: codes.OK,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log, _ := test.NewNullLogger()
			s := New(Config{Attestor: fakeAttestor{selectors: wantSelectors, err: tt.attestErr}})

			selectors, err := s.constructValidSelectorsFromReference(brokerCallerContext(caller), log, tt.ref)
			if tt.expectCode != codes.OK {
				require.Error(t, err)
				assert.Equal(t, tt.expectCode, status.Code(err))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, wantSelectors, selectors)
		})
	}
}

func TestComposeX509SVIDBySelectors(t *testing.T) {
	trustDomain := spiffeid.RequireTrustDomainFromString("example.org")
	ca := testca.New(t, trustDomain)
	bundle := ca.Bundle()

	workloadID := spiffeid.RequireFromPath(trustDomain, "/workload")
	adminID := spiffeid.RequireFromPath(trustDomain, "/admin")
	downstreamID := spiffeid.RequireFromPath(trustDomain, "/downstream")

	workloadSVID := ca.CreateX509SVID(workloadID)
	adminSVID := ca.CreateX509SVID(adminID)
	downstreamSVID := ca.CreateX509SVID(downstreamID)

	log, _ := test.NewNullLogger()

	t.Run("admin and downstream identities are excluded", func(t *testing.T) {
		update := &cache.X509WorkloadUpdate{
			Bundle: bundle,
			Identities: []cache.X509Identity{
				{Entry: &common.RegistrationEntry{SpiffeId: adminID.String(), Admin: true}, SVID: adminSVID.Certificates, PrivateKey: adminSVID.PrivateKey},
				{Entry: &common.RegistrationEntry{SpiffeId: downstreamID.String(), Downstream: true}, SVID: downstreamSVID.Certificates, PrivateKey: downstreamSVID.PrivateKey},
				{Entry: &common.RegistrationEntry{SpiffeId: workloadID.String()}, SVID: workloadSVID.Certificates, PrivateKey: workloadSVID.PrivateKey},
			},
		}

		resp, notAfters, err := composeX509SVIDBySelectors(update, log)
		require.NoError(t, err)
		require.Len(t, resp.Svids, 1)
		require.Len(t, notAfters, 1)
		assert.Equal(t, workloadID.String(), resp.Svids[0].SpiffeId)
	})

	t.Run("duplicate hints are excluded", func(t *testing.T) {
		update := &cache.X509WorkloadUpdate{
			Bundle: bundle,
			Identities: []cache.X509Identity{
				{Entry: &common.RegistrationEntry{EntryId: "1", SpiffeId: downstreamID.String(), Hint: "internal", CreatedAt: 2}, SVID: downstreamSVID.Certificates, PrivateKey: downstreamSVID.PrivateKey},
				{Entry: &common.RegistrationEntry{EntryId: "2", SpiffeId: workloadID.String(), Hint: "internal", CreatedAt: 1}, SVID: workloadSVID.Certificates, PrivateKey: workloadSVID.PrivateKey},
			},
		}

		resp, _, err := composeX509SVIDBySelectors(update, log)
		require.NoError(t, err)
		require.Len(t, resp.Svids, 1)
		assert.Equal(t, workloadID.String(), resp.Svids[0].SpiffeId)
	})

	t.Run("admin and downstream identities do not suppress an identity sharing their hint", func(t *testing.T) {
		// Both excluded entries are older, so they would win the hint
		// tie-breaking against the workload entry.
		update := &cache.X509WorkloadUpdate{
			Bundle: bundle,
			Identities: []cache.X509Identity{
				{Entry: &common.RegistrationEntry{EntryId: "1", SpiffeId: adminID.String(), Admin: true, Hint: "internal", CreatedAt: 1}, SVID: adminSVID.Certificates, PrivateKey: adminSVID.PrivateKey},
				{Entry: &common.RegistrationEntry{EntryId: "2", SpiffeId: downstreamID.String(), Downstream: true, Hint: "internal", CreatedAt: 2}, SVID: downstreamSVID.Certificates, PrivateKey: downstreamSVID.PrivateKey},
				{Entry: &common.RegistrationEntry{EntryId: "3", SpiffeId: workloadID.String(), Hint: "internal", CreatedAt: 3}, SVID: workloadSVID.Certificates, PrivateKey: workloadSVID.PrivateKey},
			},
		}

		resp, _, err := composeX509SVIDBySelectors(update, log)
		require.NoError(t, err)
		require.Len(t, resp.Svids, 1)
		assert.Equal(t, workloadID.String(), resp.Svids[0].SpiffeId)
	})

	t.Run("missing SVID is an error", func(t *testing.T) {
		update := &cache.X509WorkloadUpdate{
			Bundle: bundle,
			Identities: []cache.X509Identity{
				{Entry: &common.RegistrationEntry{SpiffeId: workloadID.String()}, SVID: nil, PrivateKey: workloadSVID.PrivateKey},
			},
		}

		_, _, err := composeX509SVIDBySelectors(update, log)
		assert.Error(t, err)
	})

	t.Run("federated bundles are marshaled", func(t *testing.T) {
		federatedTD := spiffeid.RequireTrustDomainFromString("federated.test")
		federatedBundle := testca.New(t, federatedTD).Bundle()

		update := &cache.X509WorkloadUpdate{
			Bundle: bundle,
			Identities: []cache.X509Identity{
				{Entry: &common.RegistrationEntry{SpiffeId: workloadID.String()}, SVID: workloadSVID.Certificates, PrivateKey: workloadSVID.PrivateKey},
			},
			FederatedBundles: map[spiffeid.TrustDomain]*cache.Bundle{
				federatedTD: federatedBundle,
			},
		}

		resp, _, err := composeX509SVIDBySelectors(update, log)
		require.NoError(t, err)
		require.Contains(t, resp.FederatedBundles, federatedTD.IDString())
	})
}

type fakeX509SVIDStream struct {
	grpc.ServerStream

	ctx     context.Context
	sentCh  chan *broker.SubscribeToX509SVIDResponse
	sendErr error
}

func (s *fakeX509SVIDStream) Context() context.Context { return s.ctx }

func (s *fakeX509SVIDStream) Send(resp *broker.SubscribeToX509SVIDResponse) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	s.sentCh <- resp
	return nil
}

func TestSubscribeToX509SVID(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")
	trustDomain := spiffeid.RequireTrustDomainFromString("example.org")
	ca := testca.New(t, trustDomain)
	workloadID := spiffeid.RequireFromPath(trustDomain, "/workload")
	workloadSVID := ca.CreateX509SVID(workloadID)

	t.Run("attestation error", func(t *testing.T) {
		s := New(Config{Attestor: fakeAttestor{err: errors.New("boom")}, Metrics: fakemetrics.New()})
		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		defer cancel()

		err := s.SubscribeToX509SVID(&broker.SubscribeToX509SVIDRequest{
			Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
		}, &fakeX509SVIDStream{ctx: ctx})
		require.Error(t, err)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	})

	t.Run("reference type not allowed for caller", func(t *testing.T) {
		s := New(Config{
			Attestor: fakeAttestor{},
			Metrics:  fakemetrics.New(),
			AllowedReferenceTypesByCaller: map[spiffeid.ID]ReferenceTypePolicy{
				caller: {Types: map[string]ReferenceTypeAccess{pidType: {}}},
			},
		})
		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		defer cancel()

		err := s.SubscribeToX509SVID(&broker.SubscribeToX509SVIDRequest{
			Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
		}, &fakeX509SVIDStream{ctx: ctx})
		require.Error(t, err)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})

	t.Run("identity missing SVID returns internal error", func(t *testing.T) {
		update := &cache.X509WorkloadUpdate{
			Bundle: ca.Bundle(),
			Identities: []cache.X509Identity{
				{Entry: &common.RegistrationEntry{SpiffeId: workloadID.String()}, SVID: nil, PrivateKey: workloadSVID.PrivateKey},
			},
		}
		sub := &fakeCacheSubscriber{ch: make(chan *cache.X509WorkloadUpdate, 1)}
		sub.ch <- update

		s := New(Config{
			Attestor: fakeAttestor{},
			Manager:  &fakeManager{cacheSubscriber: sub},
			Metrics:  fakemetrics.New(),
		})

		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		defer cancel()
		stream := &fakeX509SVIDStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToX509SVIDResponse, 1)}

		err := s.SubscribeToX509SVID(&broker.SubscribeToX509SVIDRequest{
			Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
		}, stream)
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err))
	})

	t.Run("subscribe error", func(t *testing.T) {
		wantErr := errors.New("subscribe failed")
		s := New(Config{
			Attestor: fakeAttestor{},
			Manager:  &fakeManager{subscribeErr: wantErr},
			Metrics:  fakemetrics.New(),
		})
		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		defer cancel()

		err := s.SubscribeToX509SVID(&broker.SubscribeToX509SVIDRequest{
			Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
		}, &fakeX509SVIDStream{ctx: ctx})
		assert.Equal(t, wantErr, err)
	})

	t.Run("sends updates until context is cancelled", func(t *testing.T) {
		update := &cache.X509WorkloadUpdate{
			Bundle: ca.Bundle(),
			Identities: []cache.X509Identity{
				{Entry: &common.RegistrationEntry{SpiffeId: workloadID.String()}, SVID: workloadSVID.Certificates, PrivateKey: workloadSVID.PrivateKey},
			},
		}
		sub := &fakeCacheSubscriber{ch: make(chan *cache.X509WorkloadUpdate, 1)}
		sub.ch <- update

		metrics := fakemetrics.New()
		s := New(Config{
			Attestor: fakeAttestor{},
			Manager:  &fakeManager{cacheSubscriber: sub},
			Metrics:  metrics,
		})

		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		stream := &fakeX509SVIDStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToX509SVIDResponse, 1)}

		errCh := make(chan error, 1)
		go func() {
			errCh <- s.SubscribeToX509SVID(&broker.SubscribeToX509SVIDRequest{
				Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
			}, stream)
		}()

		resp := <-stream.sentCh
		require.Len(t, resp.Svids, 1)
		assert.Equal(t, workloadID.String(), resp.Svids[0].SpiffeId)

		cancel()
		require.NoError(t, <-errCh)

		assert.Equal(t, []fakemetrics.MetricItem{
			{
				Type:   fakemetrics.MeasureSinceWithLabelsType,
				Key:    []string{telemetry.BrokerAPI, telemetry.SubscribeX509SVIDs, telemetry.FirstUpdate, telemetry.ElapsedTime},
				Val:    0,
				Labels: []telemetry.Label{},
			},
		}, metrics.AllMetrics())
	})

	t.Run("multiple identities in one update", func(t *testing.T) {
		workload2ID := spiffeid.RequireFromPath(trustDomain, "/workload2")
		workload2SVID := ca.CreateX509SVID(workload2ID)

		update := &cache.X509WorkloadUpdate{
			Bundle: ca.Bundle(),
			Identities: []cache.X509Identity{
				{Entry: &common.RegistrationEntry{SpiffeId: workloadID.String()}, SVID: workloadSVID.Certificates, PrivateKey: workloadSVID.PrivateKey},
				{Entry: &common.RegistrationEntry{SpiffeId: workload2ID.String(), Admin: true}, SVID: workload2SVID.Certificates, PrivateKey: workload2SVID.PrivateKey},
			},
		}
		sub := &fakeCacheSubscriber{ch: make(chan *cache.X509WorkloadUpdate, 1)}
		sub.ch <- update

		s := New(Config{
			Attestor: fakeAttestor{},
			Manager:  &fakeManager{cacheSubscriber: sub},
			Metrics:  fakemetrics.New(),
		})

		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		stream := &fakeX509SVIDStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToX509SVIDResponse, 1)}

		errCh := make(chan error, 1)
		go func() {
			errCh <- s.SubscribeToX509SVID(&broker.SubscribeToX509SVIDRequest{
				Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
			}, stream)
		}()

		resp := <-stream.sentCh
		require.Len(t, resp.Svids, 1)
		assert.Equal(t, workloadID.String(), resp.Svids[0].SpiffeId)

		cancel()
		require.NoError(t, <-errCh)
	})
}

func TestSubscribeToX509SVIDReattestation(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")
	trustDomain := spiffeid.RequireTrustDomainFromString("example.org")
	ca := testca.New(t, trustDomain)
	workloadID := spiffeid.RequireFromPath(trustDomain, "/workload")
	workloadSVID := ca.CreateX509SVID(workloadID)

	selectorBefore := &common.Selector{Type: "k8s", Value: "sa:before"}
	selectorAfter := &common.Selector{Type: "k8s", Value: "sa:after"}

	update := &cache.X509WorkloadUpdate{
		Bundle: ca.Bundle(),
		Identities: []cache.X509Identity{
			{Entry: &common.RegistrationEntry{SpiffeId: workloadID.String()}, SVID: workloadSVID.Certificates, PrivateKey: workloadSVID.PrivateKey},
		},
	}

	t.Run("terminates the stream when the reference no longer resolves", func(t *testing.T) {
		sub := &fakeCacheSubscriber{ch: make(chan *cache.X509WorkloadUpdate)}
		attestor := &scriptedAttestor{results: []fakeAttestation{
			{selectors: []*common.Selector{selectorBefore}},
			{err: status.Error(codes.NotFound, "pod not found")},
		}}
		clk := testclock.NewMock(t)
		s := New(Config{
			Attestor:         attestor,
			Manager:          &fakeManager{cacheSubscriber: sub},
			Metrics:          fakemetrics.New(),
			Clock:            clk,
			ReattestInterval: time.Minute,
		})

		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		defer cancel()
		stream := &fakeX509SVIDStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToX509SVIDResponse, 1)}

		errCh := make(chan error, 1)
		go func() {
			errCh <- s.SubscribeToX509SVID(&broker.SubscribeToX509SVIDRequest{
				Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
			}, stream)
		}()

		clk.WaitForTimer(time.Second, "waiting for re-attestation timer")
		clk.Add(time.Minute + time.Minute/10)

		err := <-errCh
		require.Error(t, err)
		assert.Equal(t, codes.NotFound, status.Code(err))
	})

	t.Run("resubscribes when selectors change", func(t *testing.T) {
		subBefore := &fakeCacheSubscriber{
			ch:       make(chan *cache.X509WorkloadUpdate),
			finished: make(chan struct{}),
		}
		subAfter := &fakeCacheSubscriber{ch: make(chan *cache.X509WorkloadUpdate, 1)}
		subAfter.ch <- update

		attestor := &scriptedAttestor{results: []fakeAttestation{
			{selectors: []*common.Selector{selectorBefore}},
			{selectors: []*common.Selector{selectorAfter}},
		}}
		mgr := &fakeManager{
			subscribeResults: []cache.Subscriber[cache.X509WorkloadUpdate]{subBefore, subAfter},
		}
		clk := testclock.NewMock(t)
		s := New(Config{
			Attestor:         attestor,
			Manager:          mgr,
			Metrics:          fakemetrics.New(),
			Clock:            clk,
			ReattestInterval: time.Minute,
		})

		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		stream := &fakeX509SVIDStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToX509SVIDResponse, 1)}

		errCh := make(chan error, 1)
		go func() {
			errCh <- s.SubscribeToX509SVID(&broker.SubscribeToX509SVIDRequest{
				Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
			}, stream)
		}()

		clk.WaitForTimer(time.Second, "waiting for re-attestation timer")
		clk.Add(time.Minute + time.Minute/10)

		resp := <-stream.sentCh
		require.Len(t, resp.Svids, 1)
		assert.Equal(t, workloadID.String(), resp.Svids[0].SpiffeId)

		cancel()
		require.NoError(t, <-errCh)

		select {
		case <-subBefore.finished:
		default:
			t.Fatal("original subscriber was not finished")
		}

		subscribed := mgr.subscribedSelectorsSnapshot()
		require.Len(t, subscribed, 2)
		assert.Equal(t, cache.Selectors{selectorBefore}, subscribed[0])
		assert.Equal(t, cache.Selectors{selectorAfter}, subscribed[1])
	})

	t.Run("does not resubscribe when selectors do not change", func(t *testing.T) {
		sub := &fakeCacheSubscriber{ch: make(chan *cache.X509WorkloadUpdate, 1)}
		attested := make(chan struct{}, 2)
		attestor := &scriptedAttestor{
			results: []fakeAttestation{
				{selectors: []*common.Selector{selectorBefore}},
				{selectors: []*common.Selector{selectorBefore}},
			},
			called: attested,
		}
		mgr := &fakeManager{cacheSubscriber: sub}
		clk := testclock.NewMock(t)
		s := New(Config{
			Attestor:         attestor,
			Manager:          mgr,
			Metrics:          fakemetrics.New(),
			Clock:            clk,
			ReattestInterval: time.Minute,
		})

		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		stream := &fakeX509SVIDStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToX509SVIDResponse, 1)}

		errCh := make(chan error, 1)
		go func() {
			errCh <- s.SubscribeToX509SVID(&broker.SubscribeToX509SVIDRequest{
				Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
			}, stream)
		}()

		<-attested // Initial attestation
		clk.WaitForTimer(time.Second, "waiting for re-attestation timer")
		clk.Add(time.Minute + time.Minute/10)
		<-attested // Re-attestation

		assert.Len(t, mgr.subscribedSelectorsSnapshot(), 1)

		// The stream keeps delivering updates through the original subscriber.
		sub.ch <- update
		resp := <-stream.sentCh
		require.Len(t, resp.Svids, 1)

		cancel()
		require.NoError(t, <-errCh)
	})
}

func TestJitteredReattestInterval(t *testing.T) {
	const interval = 10 * time.Minute

	assertWithinJitter := func(t *testing.T, s *Service, jitter float64) {
		maxJitter := time.Duration(float64(interval) * jitter)
		for range 1000 {
			got := s.jitteredReattestInterval()
			assert.GreaterOrEqual(t, got, interval-maxJitter)
			assert.LessOrEqual(t, got, interval+maxJitter)
		}
	}

	defaultService := New(Config{ReattestInterval: interval})
	assert.Equal(t, defaultReattestInterval, defaultService.reattestInterval)
	//nolint:testifylint // float-compare flags exact float equality. The constructor copies the default unchanged.
	assert.Equal(t, defaultReattestJitter, defaultService.reattestJitter)
	assertWithinJitter(t, defaultService, defaultReattestJitter)

	noJitter := 0.0
	noJitterService := New(Config{ReattestInterval: interval, ReattestJitter: &noJitter})
	assert.Equal(t, interval, noJitterService.jitteredReattestInterval())

	customJitter := 0.5
	assertWithinJitter(t, New(Config{ReattestInterval: interval, ReattestJitter: &customJitter}), customJitter)
}

func TestSubscribeToX509Bundles(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")
	trustDomain := spiffeid.RequireTrustDomainFromString("example.org")
	ca := testca.New(t, trustDomain)

	t.Run("attestation error", func(t *testing.T) {
		s := New(Config{Attestor: fakeAttestor{err: errors.New("boom")}})
		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		defer cancel()

		err := s.SubscribeToX509Bundles(&broker.SubscribeToX509BundlesRequest{
			Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
		}, &fakeX509BundlesStream{ctx: ctx})
		require.Error(t, err)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	})

	t.Run("sends bundle updates until context is cancelled", func(t *testing.T) {
		bundleCache := cache.NewBundleCache(trustDomain, ca.Bundle())
		s := New(Config{
			Attestor: fakeAttestor{},
			Manager:  &fakeManager{bundleCache: bundleCache},
		})

		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		stream := &fakeX509BundlesStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToX509BundlesResponse, 2)}

		errCh := make(chan error, 1)
		go func() {
			errCh <- s.SubscribeToX509Bundles(&broker.SubscribeToX509BundlesRequest{
				Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
			}, stream)
		}()

		first := <-stream.sentCh
		assert.Contains(t, first.Bundles, trustDomain.IDString())

		federatedTD := spiffeid.RequireTrustDomainFromString("federated.test")
		federatedBundle := testca.New(t, federatedTD).Bundle()
		bundleCache.Update(map[spiffeid.TrustDomain]*cache.Bundle{
			trustDomain: ca.Bundle(),
			federatedTD: federatedBundle,
		})

		second := <-stream.sentCh
		assert.Contains(t, second.Bundles, federatedTD.IDString())

		cancel()
		require.NoError(t, <-errCh)
	})
}

type fakeX509BundlesStream struct {
	grpc.ServerStream

	ctx    context.Context
	sentCh chan *broker.SubscribeToX509BundlesResponse
}

func (s *fakeX509BundlesStream) Context() context.Context { return s.ctx }

func (s *fakeX509BundlesStream) Send(resp *broker.SubscribeToX509BundlesResponse) error {
	s.sentCh <- resp
	return nil
}

func TestFetchJWTSVID(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")
	workloadID := "spiffe://example.org/workload"
	workload2ID := "spiffe://example.org/workload2"
	adminID := "spiffe://example.org/admin"
	downstreamID := "spiffe://example.org/downstream"

	jwtSVID := &client.JWTSVID{
		Token:     "jwt-token",
		IssuedAt:  time.Unix(1000, 0),
		ExpiresAt: time.Unix(2000, 0),
	}
	jwtSVID2 := &client.JWTSVID{
		Token:     "jwt-token-2",
		IssuedAt:  time.Unix(1000, 0),
		ExpiresAt: time.Unix(2000, 0),
	}

	for _, tt := range []struct {
		name        string
		audience    []string
		spiffeID    string
		byCaller    map[spiffeid.ID]ReferenceTypePolicy
		attestErr   error
		fetchErr    error
		entries     []*common.RegistrationEntry
		expectCode  codes.Code
		expectSvids []*broker.JWTSVID
	}{
		{
			name:       "missing audience",
			expectCode: codes.InvalidArgument,
		},
		{
			name:       "invalid spiffe id",
			audience:   []string{"aud"},
			spiffeID:   "foo",
			expectCode: codes.InvalidArgument,
		},
		{
			name:     "invalid entry spiffe id",
			audience: []string{"aud"},
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: "foo"},
			},
			expectCode: codes.Internal,
		},
		{
			name:       "attestation error",
			audience:   []string{"aud"},
			attestErr:  errors.New("attest failed"),
			expectCode: codes.Unauthenticated,
		},
		{
			name:     "reference type not allowed for caller",
			audience: []string{"aud"},
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{
				caller: {Types: map[string]ReferenceTypeAccess{pidType: {}}},
			},
			expectCode: codes.PermissionDenied,
		},
		{
			name:     "success",
			audience: []string{"aud"},
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: workloadID},
			},
			expectCode: codes.OK,
			expectSvids: []*broker.JWTSVID{
				{SpiffeId: workloadID, Svid: jwtSVID.Token},
			},
		},
		{
			name:     "success with two entries",
			audience: []string{"aud"},
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: workloadID},
				{EntryId: "2", SpiffeId: workload2ID},
			},
			expectCode: codes.OK,
			expectSvids: []*broker.JWTSVID{
				{SpiffeId: workloadID, Svid: jwtSVID.Token},
				{SpiffeId: workload2ID, Svid: jwtSVID2.Token},
			},
		},
		{
			name:     "success with requested spiffe id",
			audience: []string{"aud"},
			spiffeID: workload2ID,
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: workloadID},
				{EntryId: "2", SpiffeId: workload2ID},
			},
			expectCode: codes.OK,
			expectSvids: []*broker.JWTSVID{
				{SpiffeId: workload2ID, Svid: jwtSVID2.Token},
			},
		},
		{
			name:     "requested spiffe id not entitled",
			audience: []string{"aud"},
			spiffeID: workload2ID,
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: workloadID},
			},
			expectCode: codes.PermissionDenied,
		},
		{
			name:     "fetch error",
			audience: []string{"aud"},
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: workloadID},
			},
			fetchErr:   errors.New("fetch failed"),
			expectCode: codes.Unavailable,
		},
		{
			name:     "admin entries are excluded",
			audience: []string{"aud"},
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: adminID, Admin: true},
			},
			expectCode: codes.PermissionDenied,
		},
		{
			name:     "downstream entries are excluded",
			audience: []string{"aud"},
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: downstreamID, Downstream: true},
			},
			expectCode: codes.PermissionDenied,
		},
		{
			name:     "admin and downstream excluded, normal entry returned",
			audience: []string{"aud"},
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: adminID, Admin: true},
				{EntryId: "2", SpiffeId: downstreamID, Downstream: true},
				{EntryId: "3", SpiffeId: workloadID},
			},
			expectCode: codes.OK,
			expectSvids: []*broker.JWTSVID{
				{SpiffeId: workloadID, Svid: jwtSVID.Token},
			},
		},
		{
			name:     "duplicate hints are excluded",
			audience: []string{"aud"},
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: workloadID, Hint: "internal", CreatedAt: 1},
				{EntryId: "2", SpiffeId: workload2ID, Hint: "internal", CreatedAt: 2},
			},
			expectCode: codes.OK,
			expectSvids: []*broker.JWTSVID{
				{SpiffeId: workloadID, Svid: jwtSVID.Token},
			},
		},
		{
			name:     "requested spiffe id shares its hint with another entry",
			audience: []string{"aud"},
			spiffeID: workload2ID,
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: workloadID, Hint: "internal", CreatedAt: 1},
				{EntryId: "2", SpiffeId: workload2ID, Hint: "internal", CreatedAt: 2},
			},
			expectCode: codes.OK,
			expectSvids: []*broker.JWTSVID{
				{SpiffeId: workload2ID, Svid: jwtSVID2.Token},
			},
		},
		{
			name:     "admin and downstream entries share their hint with an eligible entry",
			audience: []string{"aud"},
			entries: []*common.RegistrationEntry{
				{EntryId: "1", SpiffeId: adminID, Admin: true, Hint: "internal", CreatedAt: 1},
				{EntryId: "2", SpiffeId: downstreamID, Downstream: true, Hint: "internal", CreatedAt: 2},
				{EntryId: "3", SpiffeId: workloadID, Hint: "internal", CreatedAt: 3},
			},
			expectCode: codes.OK,
			expectSvids: []*broker.JWTSVID{
				{SpiffeId: workloadID, Svid: jwtSVID.Token},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := New(Config{
				Manager: &fakeManager{
					entries: tt.entries,
					jwtSVIDs: map[string]*client.JWTSVID{
						workloadID:  jwtSVID,
						workload2ID: jwtSVID2,
					},
					err: tt.fetchErr,
				},
				Attestor:                      fakeAttestor{err: tt.attestErr},
				AllowedReferenceTypesByCaller: tt.byCaller,
			})

			resp, err := s.FetchJWTSVID(brokerCallerContext(caller), &broker.FetchJWTSVIDRequest{
				Audience:  tt.audience,
				SpiffeId:  tt.spiffeID,
				Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
			})

			if tt.expectCode != codes.OK {
				require.Error(t, err)
				assert.Equal(t, tt.expectCode, status.Code(err))
				assert.Nil(t, resp)
				return
			}

			require.NoError(t, err)
			require.Len(t, resp.Svids, len(tt.expectSvids))
			for i, want := range tt.expectSvids {
				assert.Equal(t, want.SpiffeId, resp.Svids[i].SpiffeId)
				assert.Equal(t, want.Svid, resp.Svids[i].Svid)
			}
		})
	}
}

func TestSubscribeToJWTBundles(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")
	trustDomain := spiffeid.RequireTrustDomainFromString("example.org")
	ca := testca.New(t, trustDomain)

	t.Run("attestation error", func(t *testing.T) {
		s := New(Config{Attestor: fakeAttestor{err: errors.New("boom")}})
		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		defer cancel()

		err := s.SubscribeToJWTBundles(&broker.SubscribeToJWTBundlesRequest{
			Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
		}, &fakeJWTBundlesStream{ctx: ctx})
		require.Error(t, err)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	})

	t.Run("sends JWKS-encoded bundle updates", func(t *testing.T) {
		bundleCache := cache.NewBundleCache(trustDomain, ca.Bundle())
		s := New(Config{
			Attestor: fakeAttestor{},
			Manager:  &fakeManager{bundleCache: bundleCache},
		})

		ctx, cancel := context.WithCancel(brokerCallerContext(caller))
		stream := &fakeJWTBundlesStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToJWTBundlesResponse, 1)}

		errCh := make(chan error, 1)
		go func() {
			errCh <- s.SubscribeToJWTBundles(&broker.SubscribeToJWTBundlesRequest{
				Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
			}, stream)
		}()

		resp := <-stream.sentCh
		wantJWKS, err := bundleutil.Marshal(ca.Bundle(), bundleutil.NoX509SVIDKeys(), bundleutil.StandardJWKS())
		require.NoError(t, err)
		assert.Equal(t, wantJWKS, resp.Bundles[trustDomain.IDString()])

		cancel()
		require.NoError(t, <-errCh)
	})
}

type fakeJWTBundlesStream struct {
	grpc.ServerStream

	ctx    context.Context
	sentCh chan *broker.SubscribeToJWTBundlesResponse
}

func (s *fakeJWTBundlesStream) Context() context.Context { return s.ctx }

func (s *fakeJWTBundlesStream) Send(resp *broker.SubscribeToJWTBundlesResponse) error {
	s.sentCh <- resp
	return nil
}

type fakeWITManager struct {
	manager.Manager

	// subscribers are handed out in order, one per subscription
	subscribers  []*fakeWITSubscriber
	subscribeErr error

	subscribedSelectors []cache.Selectors
}

func (m *fakeWITManager) SubscribeToWITCacheChanges(_ context.Context, selectors cache.Selectors) (cache.Subscriber[cache.WITWorkloadUpdate], error) {
	if m.subscribeErr != nil {
		return nil, m.subscribeErr
	}
	if len(m.subscribers) == 0 {
		return nil, errors.New("unexpected subscription")
	}
	m.subscribedSelectors = append(m.subscribedSelectors, selectors)
	sub := m.subscribers[0]
	m.subscribers = m.subscribers[1:]
	return sub, nil
}

type fakeWITSubscriber struct {
	ch       chan *cache.WITWorkloadUpdate
	finished bool
}

func newFakeWITSubscriber(updates ...*cache.WITWorkloadUpdate) *fakeWITSubscriber {
	sub := &fakeWITSubscriber{ch: make(chan *cache.WITWorkloadUpdate, len(updates))}
	for _, update := range updates {
		sub.ch <- update
	}
	return sub
}

func (s *fakeWITSubscriber) Updates() <-chan *cache.WITWorkloadUpdate { return s.ch }
func (s *fakeWITSubscriber) Finish()                                  { s.finished = true }

type fakeWITSVIDStream struct {
	grpc.ServerStream

	ctx     context.Context
	sentCh  chan *broker.SubscribeToWITSVIDResponse
	sendErr error
}

func (s *fakeWITSVIDStream) Context() context.Context { return s.ctx }

func (s *fakeWITSVIDStream) Send(resp *broker.SubscribeToWITSVIDResponse) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	s.sentCh <- resp
	return nil
}

type fakeWITBundlesStream struct {
	grpc.ServerStream

	ctx    context.Context
	sentCh chan *broker.SubscribeToWITBundlesResponse
}

func (s *fakeWITBundlesStream) Context() context.Context { return s.ctx }

func (s *fakeWITBundlesStream) Send(resp *broker.SubscribeToWITBundlesResponse) error {
	s.sentCh <- resp
	return nil
}

func newWITIdentity(t *testing.T, entry *common.RegistrationEntry) cache.WITIdentity {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return cache.WITIdentity{
		Entry:      entry,
		Token:      "token-for-" + entry.EntryId,
		PrivateKey: key,
	}
}

func expectWITSVID(t *testing.T, identity cache.WITIdentity) *broker.WITSVID {
	keyJWK, err := (&jose.JSONWebKey{Key: identity.PrivateKey}).MarshalJSON()
	require.NoError(t, err)
	return &broker.WITSVID{
		SpiffeId:   identity.Entry.SpiffeId,
		WitSvid:    identity.Token,
		WitSvidKey: string(keyJWK),
		Hint:       identity.Entry.Hint,
	}
}

func witBundle(t *testing.T, td spiffeid.TrustDomain) *spiffebundle.Bundle {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	bundle := spiffebundle.New(td)
	require.NoError(t, bundle.AddWITAuthority("wit-"+td.Name(), key.Public()))
	// Must not be part of the WIT bundles
	require.NoError(t, bundle.AddJWTAuthority("jwt-"+td.Name(), key.Public()))
	return bundle
}

func TestSubscribeToWITSVID(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")

	one := newWITIdentity(t, &common.RegistrationEntry{EntryId: "1", SpiffeId: "spiffe://example.org/one", Hint: "internal", CreatedAt: 1})
	two := newWITIdentity(t, &common.RegistrationEntry{EntryId: "2", SpiffeId: "spiffe://example.org/two"})
	duplicateHint := newWITIdentity(t, &common.RegistrationEntry{EntryId: "3", SpiffeId: "spiffe://example.org/three", Hint: "internal", CreatedAt: 2})
	admin := newWITIdentity(t, &common.RegistrationEntry{EntryId: "4", SpiffeId: "spiffe://example.org/admin", Admin: true})
	downstream := newWITIdentity(t, &common.RegistrationEntry{EntryId: "5", SpiffeId: "spiffe://example.org/downstream", Downstream: true})
	// Both would win the hint tie-breaking against "one", being older
	adminWithHint := newWITIdentity(t, &common.RegistrationEntry{EntryId: "6", SpiffeId: "spiffe://example.org/admin", Admin: true, Hint: "internal"})
	downstreamWithHint := newWITIdentity(t, &common.RegistrationEntry{EntryId: "7", SpiffeId: "spiffe://example.org/downstream", Downstream: true, Hint: "internal"})
	badKey := cache.WITIdentity{Entry: two.Entry, Token: two.Token}

	for _, tt := range []struct {
		name         string
		disabled     bool
		noReference  bool
		spiffeID     string
		byCaller     map[spiffeid.ID]ReferenceTypePolicy
		attestErr    error
		subscribeErr error
		sendErr      error
		identities   []cache.WITIdentity
		expectCode   codes.Code
		expectSVIDs  []*broker.WITSVID
	}{
		{
			name:       "WIT-SVIDs disabled",
			disabled:   true,
			identities: []cache.WITIdentity{one},
			expectCode: codes.Unimplemented,
		},
		{
			name:        "missing reference",
			noReference: true,
			expectCode:  codes.InvalidArgument,
		},
		{
			name:       "invalid spiffe id",
			spiffeID:   "foo",
			expectCode: codes.InvalidArgument,
		},
		{
			name: "reference type not allowed for caller",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{
				caller: {Types: map[string]ReferenceTypeAccess{pidType: {}}},
			},
			expectCode: codes.PermissionDenied,
		},
		{
			name:       "attestation error",
			attestErr:  status.Error(codes.NotFound, "no such workload"),
			expectCode: codes.NotFound,
		},
		{
			name:         "subscribe error",
			subscribeErr: status.Error(codes.Unavailable, "subscribe failed"),
			expectCode:   codes.Unavailable,
		},
		{
			name:       "send error",
			identities: []cache.WITIdentity{one},
			sendErr:    status.Error(codes.Canceled, "send failed"),
			expectCode: codes.Canceled,
		},
		{
			name:       "key cannot be serialized",
			identities: []cache.WITIdentity{badKey},
			expectCode: codes.Internal,
		},
		{
			name:       "no identity",
			expectCode: codes.PermissionDenied,
		},
		{
			name:       "only admin and downstream identities",
			identities: []cache.WITIdentity{admin, downstream},
			expectCode: codes.PermissionDenied,
		},
		{
			name:       "requested spiffe id not entitled",
			spiffeID:   "spiffe://example.org/other",
			identities: []cache.WITIdentity{one, two},
			expectCode: codes.PermissionDenied,
		},
		{
			name:        "all identities",
			identities:  []cache.WITIdentity{one, two},
			expectSVIDs: []*broker.WITSVID{expectWITSVID(t, one), expectWITSVID(t, two)},
		},
		{
			name:        "requested spiffe id",
			spiffeID:    two.Entry.SpiffeId,
			identities:  []cache.WITIdentity{one, two},
			expectSVIDs: []*broker.WITSVID{expectWITSVID(t, two)},
		},
		{
			name:        "admin, downstream and duplicate hints are excluded",
			identities:  []cache.WITIdentity{admin, downstream, duplicateHint, one},
			expectSVIDs: []*broker.WITSVID{expectWITSVID(t, one)},
		},
		{
			name:        "requested spiffe id shares its hint with another identity",
			spiffeID:    duplicateHint.Entry.SpiffeId,
			identities:  []cache.WITIdentity{one, duplicateHint},
			expectSVIDs: []*broker.WITSVID{expectWITSVID(t, duplicateHint)},
		},
		{
			name:        "admin identity shares its hint with an eligible identity",
			identities:  []cache.WITIdentity{adminWithHint, one},
			expectSVIDs: []*broker.WITSVID{expectWITSVID(t, one)},
		},
		{
			name:        "downstream identity shares its hint with an eligible identity",
			identities:  []cache.WITIdentity{downstreamWithHint, one},
			expectSVIDs: []*broker.WITSVID{expectWITSVID(t, one)},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sub := newFakeWITSubscriber(&cache.WITWorkloadUpdate{Identities: tt.identities})
			metrics := fakemetrics.New()
			s := New(Config{
				Metrics:                       metrics,
				Attestor:                      fakeAttestor{err: tt.attestErr},
				Manager:                       &fakeWITManager{subscribers: []*fakeWITSubscriber{sub}, subscribeErr: tt.subscribeErr},
				AllowedReferenceTypesByCaller: tt.byCaller,
				EnableWITSVIDs:                !tt.disabled,
			})

			ctx, cancel := context.WithTimeout(brokerCallerContext(caller), time.Minute)
			defer cancel()
			stream := &fakeWITSVIDStream{
				ctx:     ctx,
				sentCh:  make(chan *broker.SubscribeToWITSVIDResponse, 1),
				sendErr: tt.sendErr,
			}
			req := &broker.SubscribeToWITSVIDRequest{SpiffeId: tt.spiffeID}
			if !tt.noReference {
				req.Reference = &broker.WorkloadReference{Reference: ref(k8sType)}
			}

			errCh := make(chan error, 1)
			go func() { errCh <- s.SubscribeToWITSVID(req, stream) }()

			if tt.expectCode != codes.OK {
				err := <-errCh
				require.Error(t, err)
				assert.Equal(t, tt.expectCode, status.Code(err))
				assert.Empty(t, stream.sentCh)
				if len(tt.identities) == 0 {
					assert.Empty(t, metrics.AllMetrics())
				}
				return
			}

			select {
			case resp := <-stream.sentCh:
				spiretest.AssertProtoEqual(t, &broker.SubscribeToWITSVIDResponse{Svids: tt.expectSVIDs}, resp)
			case err := <-errCh:
				require.FailNow(t, "stream ended early", "error: %v", err)
			}

			// The latency is only measured for the first update
			sub.ch <- &cache.WITWorkloadUpdate{Identities: tt.identities}
			select {
			case <-stream.sentCh:
			case err := <-errCh:
				require.FailNow(t, "stream ended early", "error: %v", err)
			}

			cancel()
			require.NoError(t, <-errCh)
			assert.True(t, sub.finished)
			assert.Equal(t, []fakemetrics.MetricItem{
				{
					Type:   fakemetrics.MeasureSinceWithLabelsType,
					Key:    []string{telemetry.BrokerAPI, telemetry.SubscribeWITSVIDs, telemetry.FirstUpdate, telemetry.ElapsedTime},
					Val:    0,
					Labels: []telemetry.Label{},
				},
			}, metrics.AllMetrics())
		})
	}
}

func TestSubscribeToWITSVIDReattestation(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")
	before := []*common.Selector{{Type: "k8s", Value: "sa:before"}}
	after := []*common.Selector{{Type: "k8s", Value: "sa:after"}}
	identity := newWITIdentity(t, &common.RegistrationEntry{EntryId: "1", SpiffeId: "spiffe://example.org/workload"})

	setup := func(t *testing.T, attestor workloadattestor.Attestor, mgr manager.Manager) (*fakeWITSVIDStream, context.CancelFunc, <-chan error) {
		clk := testclock.NewMock(t)
		s := New(Config{
			Attestor:         attestor,
			Manager:          mgr,
			Metrics:          fakemetrics.New(),
			Clock:            clk,
			ReattestInterval: time.Minute,
			EnableWITSVIDs:   true,
		})
		ctx, cancel := context.WithTimeout(brokerCallerContext(caller), time.Minute)
		t.Cleanup(cancel)
		stream := &fakeWITSVIDStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToWITSVIDResponse, 1)}

		errCh := make(chan error, 1)
		go func() {
			errCh <- s.SubscribeToWITSVID(&broker.SubscribeToWITSVIDRequest{
				Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
			}, stream)
		}()

		clk.WaitForTimer(time.Second*10, "waiting for re-attestation timer")
		clk.Add(time.Minute + time.Minute/10)
		return stream, cancel, errCh
	}

	t.Run("terminates the stream when the reference no longer resolves", func(t *testing.T) {
		sub := newFakeWITSubscriber()
		_, _, errCh := setup(t, &scriptedAttestor{results: []fakeAttestation{
			{selectors: before},
			{err: status.Error(codes.NotFound, "pod not found")},
		}}, &fakeWITManager{subscribers: []*fakeWITSubscriber{sub}})

		assert.Equal(t, codes.NotFound, status.Code(<-errCh))
		assert.True(t, sub.finished)
	})

	t.Run("resubscribes when selectors change", func(t *testing.T) {
		subBefore := newFakeWITSubscriber()
		subAfter := newFakeWITSubscriber(&cache.WITWorkloadUpdate{Identities: []cache.WITIdentity{identity}})
		mgr := &fakeWITManager{subscribers: []*fakeWITSubscriber{subBefore, subAfter}}
		stream, cancel, errCh := setup(t, &scriptedAttestor{results: []fakeAttestation{
			{selectors: before},
			{selectors: after},
		}}, mgr)

		select {
		case resp := <-stream.sentCh:
			spiretest.AssertProtoEqual(t, &broker.SubscribeToWITSVIDResponse{
				Svids: []*broker.WITSVID{expectWITSVID(t, identity)},
			}, resp)
		case err := <-errCh:
			require.FailNow(t, "stream ended early", "error: %v", err)
		}

		cancel()
		require.NoError(t, <-errCh)
		assert.True(t, subBefore.finished)
		assert.True(t, subAfter.finished)
		assert.Equal(t, []cache.Selectors{before, after}, mgr.subscribedSelectors)
	})
}

func TestSubscribeToWITBundles(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")
	td := spiffeid.RequireTrustDomainFromString("example.org")
	federatedTD := spiffeid.RequireTrustDomainFromString("federated.test")
	req := &broker.SubscribeToWITBundlesRequest{
		Reference: &broker.WorkloadReference{Reference: ref(k8sType)},
	}

	for _, tt := range []struct {
		name       string
		config     Config
		expectCode codes.Code
	}{
		{
			name:       "WIT-SVIDs disabled",
			config:     Config{Attestor: fakeAttestor{}},
			expectCode: codes.Unimplemented,
		},
		{
			name: "reference type not allowed for caller",
			config: Config{
				Attestor:       fakeAttestor{},
				EnableWITSVIDs: true,
				AllowedReferenceTypesByCaller: map[spiffeid.ID]ReferenceTypePolicy{
					caller: {Types: map[string]ReferenceTypeAccess{pidType: {}}},
				},
			},
			expectCode: codes.PermissionDenied,
		},
		{
			name:       "attestation error",
			config:     Config{Attestor: fakeAttestor{err: errors.New("boom")}, EnableWITSVIDs: true},
			expectCode: codes.Unauthenticated,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := New(tt.config).SubscribeToWITBundles(req, &fakeWITBundlesStream{ctx: brokerCallerContext(caller)})
			require.Error(t, err)
			assert.Equal(t, tt.expectCode, status.Code(err))
		})
	}

	bundle := witBundle(t, td)
	federatedBundle := witBundle(t, federatedTD)
	identity := newWITIdentity(t, &common.RegistrationEntry{EntryId: "1", SpiffeId: "spiffe://example.org/workload"})
	before := []*common.Selector{{Type: "k8s", Value: "sa:before"}}
	after := []*common.Selector{{Type: "k8s", Value: "sa:after"}}

	setup := func(t *testing.T, attestor workloadattestor.Attestor, mgr manager.Manager) (*fakeWITBundlesStream, *testclock.Mock, context.CancelFunc, <-chan error) {
		clk := testclock.NewMock(t)
		s := New(Config{
			Attestor:         attestor,
			Manager:          mgr,
			Clock:            clk,
			ReattestInterval: time.Minute,
			EnableWITSVIDs:   true,
		})
		ctx, cancel := context.WithTimeout(brokerCallerContext(caller), time.Minute)
		t.Cleanup(cancel)
		stream := &fakeWITBundlesStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToWITBundlesResponse, 1)}
		errCh := make(chan error, 1)
		go func() { errCh <- s.SubscribeToWITBundles(req, stream) }()
		return stream, clk, cancel, errCh
	}

	assertNext := func(t *testing.T, stream *fakeWITBundlesStream, errCh <-chan error, bundles ...*spiffebundle.Bundle) {
		t.Helper()
		select {
		case resp := <-stream.sentCh:
			require.Len(t, resp.Bundles, len(bundles))
			for _, want := range bundles {
				jwks, err := bundleutil.Marshal(want, bundleutil.NoX509SVIDKeys(), bundleutil.NoJWTSVIDKeys(), bundleutil.StandardJWKS())
				require.NoError(t, err)
				got := resp.Bundles[want.TrustDomain().IDString()]
				assert.JSONEq(t, string(jwks), got)
				assert.Contains(t, got, "wit-"+want.TrustDomain().Name())
				assert.NotContains(t, got, "jwt-"+want.TrustDomain().Name())
			}
		case err := <-errCh:
			require.FailNow(t, "stream ended early", "error: %v", err)
		}
	}

	t.Run("subscribe error", func(t *testing.T) {
		_, _, _, errCh := setup(t, fakeAttestor{}, &fakeWITManager{subscribeErr: errors.New("boom")})
		require.EqualError(t, <-errCh, "boom")
	})

	t.Run("bundle not available", func(t *testing.T) {
		sub := newFakeWITSubscriber(&cache.WITWorkloadUpdate{})
		_, _, _, errCh := setup(t, fakeAttestor{}, &fakeWITManager{subscribers: []*fakeWITSubscriber{sub}})
		assert.Equal(t, codes.Internal, status.Code(<-errCh))
		assert.True(t, sub.finished)
	})

	t.Run("sends only the bundles the workload federates with", func(t *testing.T) {
		sub := &fakeWITSubscriber{ch: make(chan *cache.WITWorkloadUpdate, 1)}
		mgr := &fakeWITManager{subscribers: []*fakeWITSubscriber{sub}}
		stream, _, cancel, errCh := setup(t, fakeAttestor{selectors: before}, mgr)

		// The workload doesn't federate with any trust domain
		sub.ch <- &cache.WITWorkloadUpdate{Identities: []cache.WITIdentity{identity}, Bundle: bundle}
		assertNext(t, stream, errCh, bundle)

		// The workload starts federating
		sub.ch <- &cache.WITWorkloadUpdate{
			Identities:       []cache.WITIdentity{identity},
			Bundle:           bundle,
			FederatedBundles: map[spiffeid.TrustDomain]*spiffebundle.Bundle{federatedTD: federatedBundle},
		}
		assertNext(t, stream, errCh, bundle, federatedBundle)

		// Updates that don't change the bundles, such as an SVID rotation,
		// aren't sent. The following update is, which wouldn't fit in the
		// stream otherwise.
		sub.ch <- &cache.WITWorkloadUpdate{
			Identities:       []cache.WITIdentity{newWITIdentity(t, identity.Entry)},
			Bundle:           bundle,
			FederatedBundles: map[spiffeid.TrustDomain]*spiffebundle.Bundle{federatedTD: federatedBundle},
		}

		// Trust domains the workload no longer federates with are dropped
		sub.ch <- &cache.WITWorkloadUpdate{Identities: []cache.WITIdentity{identity}, Bundle: bundle}
		assertNext(t, stream, errCh, bundle)

		cancel()
		require.NoError(t, <-errCh)
		assert.True(t, sub.finished)
		assert.Equal(t, []cache.Selectors{before}, mgr.subscribedSelectors)
	})

	t.Run("terminates the stream when the reference no longer resolves", func(t *testing.T) {
		sub := newFakeWITSubscriber(&cache.WITWorkloadUpdate{Bundle: bundle})
		stream, clk, _, errCh := setup(t, &scriptedAttestor{results: []fakeAttestation{
			{selectors: before},
			{err: status.Error(codes.NotFound, "pod not found")},
		}}, &fakeWITManager{subscribers: []*fakeWITSubscriber{sub}})

		assertNext(t, stream, errCh, bundle)

		clk.WaitForTimer(time.Second*10, "waiting for re-attestation timer")
		clk.Add(time.Minute + time.Minute/10)

		assert.Equal(t, codes.NotFound, status.Code(<-errCh))
		assert.True(t, sub.finished)
	})

	t.Run("resubscribes when selectors change", func(t *testing.T) {
		subBefore := newFakeWITSubscriber(&cache.WITWorkloadUpdate{
			Bundle:           bundle,
			FederatedBundles: map[spiffeid.TrustDomain]*spiffebundle.Bundle{federatedTD: federatedBundle},
		})
		subAfter := newFakeWITSubscriber(&cache.WITWorkloadUpdate{Bundle: bundle})
		mgr := &fakeWITManager{subscribers: []*fakeWITSubscriber{subBefore, subAfter}}
		stream, clk, cancel, errCh := setup(t, &scriptedAttestor{results: []fakeAttestation{
			{selectors: before},
			{selectors: after},
		}}, mgr)

		assertNext(t, stream, errCh, bundle, federatedBundle)

		clk.WaitForTimer(time.Second*10, "waiting for re-attestation timer")
		clk.Add(time.Minute + time.Minute/10)

		// The new selectors don't match the federated entry anymore
		assertNext(t, stream, errCh, bundle)

		cancel()
		require.NoError(t, <-errCh)
		assert.True(t, subBefore.finished)
		assert.True(t, subAfter.finished)
		assert.Equal(t, []cache.Selectors{before, after}, mgr.subscribedSelectors)
	})
}
