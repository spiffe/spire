package api

import (
	"context"
	"errors"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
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

	// nonCanonicalSelectorType is a SelectorReference under a non-canonical
	// type URL prefix. anypb resolves a type URL by the segment after the last
	// "/", so this unmarshals into a SelectorReference exactly as the canonical
	// URL does, and must be gated identically.
	nonCanonicalSelectorType = "example.com/spire.api.types.SelectorReference"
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
		name        string
		byCaller    map[spiffeid.ID]ReferenceTypePolicy
		selByCaller map[spiffeid.ID]SelectorAssertionPolicy
		ctx         context.Context
		caller      spiffeid.ID
		ref         *anypb.Any
		expectCode  codes.Code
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
		{
			// The wildcard means "any type my attestor stack can resolve". A
			// selector reference is resolved by nothing, so inheriting it from
			// the wildcard would silently escalate existing wildcard brokers.
			name: "wildcard does not grant the selector reference",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				AllowAny: true,
			}},
			ctx:        udsContext(),
			caller:     caller,
			ref:        ref(SelectorReferenceTypeURL),
			expectCode: codes.PermissionDenied,
		},
		{
			// The gate matches on protobuf message name, not the raw type URL,
			// so a non-canonical prefix cannot smuggle a selector reference
			// past the wildcard exclusion.
			name: "wildcard does not grant a non-canonically prefixed selector reference",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				AllowAny: true,
			}},
			ctx:        udsContext(),
			caller:     caller,
			ref:        ref(nonCanonicalSelectorType),
			expectCode: codes.PermissionDenied,
		},
		{
			name: "selector reference allowed over UDS when explicitly granted",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				Types: map[string]ReferenceTypeAccess{SelectorReferenceTypeURL: {}},
			}},
			selByCaller: map[spiffeid.ID]SelectorAssertionPolicy{caller: {
				AllowedSelectorTypes: map[string]struct{}{"k8s_psat": {}},
			}},
			ctx:        udsContext(),
			caller:     caller,
			ref:        ref(SelectorReferenceTypeURL),
			expectCode: codes.OK,
		},
		{
			// TCP for asserted selectors is governed by allow_over_tcp on the
			// explicitly named entry, exactly as for any other reference type.
			name: "selector reference denied over TCP without allow_over_tcp",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				Types: map[string]ReferenceTypeAccess{SelectorReferenceTypeURL: {}},
			}},
			selByCaller: map[spiffeid.ID]SelectorAssertionPolicy{caller: {
				AllowedSelectorTypes: map[string]struct{}{"k8s_psat": {}},
			}},
			ctx:        tcpContext(),
			caller:     caller,
			ref:        ref(SelectorReferenceTypeURL),
			expectCode: codes.PermissionDenied,
		},
		{
			name: "selector reference allowed over TCP when the entry opts in",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				Types: map[string]ReferenceTypeAccess{SelectorReferenceTypeURL: {AllowOverTCP: true}},
			}},
			selByCaller: map[spiffeid.ID]SelectorAssertionPolicy{caller: {
				AllowedSelectorTypes: map[string]struct{}{"k8s_psat": {}},
			}},
			ctx:        tcpContext(),
			caller:     caller,
			ref:        ref(SelectorReferenceTypeURL),
			expectCode: codes.OK,
		},
		{
			// The wildcard grants TCP to types it covers, but must not reach the
			// selector reference even when AllowAnyOverTCP is set.
			name: "wildcard with TCP does not grant selector reference over TCP",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				AllowAny:        true,
				AllowAnyOverTCP: true,
			}},
			ctx:        tcpContext(),
			caller:     caller,
			ref:        ref(SelectorReferenceTypeURL),
			expectCode: codes.PermissionDenied,
		},
		{
			// The fail-open-over-UDS default for unconfigured callers must not
			// extend to the selector reference.
			name: "selector reference denied when caller has no policy",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{other: {
				AllowAny: true,
			}},
			ctx:        udsContext(),
			caller:     caller,
			ref:        ref(SelectorReferenceTypeURL),
			expectCode: codes.PermissionDenied,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := New(Config{
				AllowedReferenceTypesByCaller: tt.byCaller,
				SelectorAssertionByCaller:     tt.selByCaller,
			})
			log, hook := test.NewNullLogger()
			err := s.authorizeReferenceType(tt.ctx, log, tt.caller, tt.ref)
			if tt.expectCode == codes.OK {
				require.NoError(t, err)
				assert.Empty(t, hook.AllEntries())
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.expectCode, status.Code(err))

			// The status only reaches the broker. Every denial must also leave
			// a record for the agent operator, naming what was refused and over
			// which transport.
			if tt.expectCode != codes.PermissionDenied {
				assert.Empty(t, hook.AllEntries())
				return
			}
			entries := hook.AllEntries()
			require.Len(t, entries, 1)
			assert.Equal(t, logrus.ErrorLevel, entries[0].Level)
			assert.Contains(t, entries[0].Message, "Permission denied")
			assert.Equal(t, tt.ref.GetTypeUrl(), entries[0].Data[telemetry.ReferenceType])
			assert.Equal(t, callerTransport(tt.ctx), entries[0].Data["transport"])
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

			selectors, err := s.constructValidSelectorsFromReference(brokerCallerContext(caller), log, caller, tt.ref)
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

	t.Run("admin and downstream identities are excluded", func(t *testing.T) {
		update := &cache.X509WorkloadUpdate{
			Bundle: bundle,
			Identities: []cache.X509Identity{
				{Entry: &common.RegistrationEntry{SpiffeId: adminID.String(), Admin: true}, SVID: adminSVID.Certificates, PrivateKey: adminSVID.PrivateKey},
				{Entry: &common.RegistrationEntry{SpiffeId: downstreamID.String(), Downstream: true}, SVID: downstreamSVID.Certificates, PrivateKey: downstreamSVID.PrivateKey},
				{Entry: &common.RegistrationEntry{SpiffeId: workloadID.String()}, SVID: workloadSVID.Certificates, PrivateKey: workloadSVID.PrivateKey},
			},
		}

		resp, notAfters, err := composeX509SVIDBySelectors(update)
		require.NoError(t, err)
		require.Len(t, resp.Svids, 1)
		require.Len(t, notAfters, 1)
		assert.Equal(t, workloadID.String(), resp.Svids[0].SpiffeId)
	})

	t.Run("missing SVID is an error", func(t *testing.T) {
		update := &cache.X509WorkloadUpdate{
			Bundle: bundle,
			Identities: []cache.X509Identity{
				{Entry: &common.RegistrationEntry{SpiffeId: workloadID.String()}, SVID: nil, PrivateKey: workloadSVID.PrivateKey},
			},
		}

		_, _, err := composeX509SVIDBySelectors(update)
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

		resp, _, err := composeX509SVIDBySelectors(update)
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
				Type: fakemetrics.IncrCounterWithLabelsType,
				Key:  []string{telemetry.BrokerAPI, telemetry.ReferenceResolution},
				Val:  1,
				Labels: []telemetry.Label{
					{Name: telemetry.ReferenceType, Value: "type_googleapis_com_spiffe_broker_KubernetesObjectReference"},
					{Name: telemetry.ResolutionMode, Value: telemetry.ResolutionModeAttested},
				},
			},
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

// TestAuthorizeReferenceTypeDenialLogs pins the message for each of the four
// denial paths, so an operator can tell them apart in the agent log.
func TestAuthorizeReferenceTypeDenialLogs(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")

	for _, tt := range []struct {
		name            string
		byCaller        map[spiffeid.ID]ReferenceTypePolicy
		ctx             context.Context
		typeURL         string
		expectMessage   string
		expectTransport string
	}{
		{
			name: "configured caller, reference type not allowed",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				Types: map[string]ReferenceTypeAccess{k8sType: {}},
			}},
			ctx:             udsContext(),
			typeURL:         SelectorReferenceTypeURL,
			expectMessage:   "Permission denied; broker is not allowed to use this reference type",
			expectTransport: "uds",
		},
		{
			name: "configured caller, reference type not allowed over TCP",
			byCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
				Types: map[string]ReferenceTypeAccess{SelectorReferenceTypeURL: {}},
			}},
			ctx:             tcpContext(),
			typeURL:         SelectorReferenceTypeURL,
			expectMessage:   "Permission denied; reference type is not allowed over TCP for this broker",
			expectTransport: "tcp",
		},
		{
			name:            "unconfigured caller attempting selector assertion",
			ctx:             udsContext(),
			typeURL:         nonCanonicalSelectorType,
			expectMessage:   "Permission denied; broker has no reference type policy and this reference type requires an explicit grant",
			expectTransport: "uds",
		},
		{
			name:            "unconfigured caller over TCP",
			ctx:             tcpContext(),
			typeURL:         k8sType,
			expectMessage:   "Permission denied; broker has no reference type policy and is not allowed over TCP",
			expectTransport: "tcp",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := New(Config{AllowedReferenceTypesByCaller: tt.byCaller})
			log, hook := test.NewNullLogger()

			err := s.authorizeReferenceType(tt.ctx, log, caller, ref(tt.typeURL))
			require.Equal(t, codes.PermissionDenied, status.Code(err))

			entries := hook.AllEntries()
			require.Len(t, entries, 1)
			assert.Equal(t, logrus.ErrorLevel, entries[0].Level)
			assert.Equal(t, tt.expectMessage, entries[0].Message)
			assert.Equal(t, logrus.Fields{
				telemetry.ReferenceType: tt.typeURL,
				"transport":             tt.expectTransport,
			}, entries[0].Data)
		})
	}
}

// TestSubscribeToX509SVIDDoesNotReattestSelectorReference checks that the
// periodic re-attestation leaves an asserted selector stream alone: there is
// nothing to re-attest, and re-resolving would repeat the audit log and the
// resolution counter on every interval.
func TestSubscribeToX509SVIDDoesNotReattestSelectorReference(t *testing.T) {
	caller := spiffeid.RequireFromString("spiffe://example.org/broker")

	trustDomain := spiffeid.RequireTrustDomainFromString("example.org")
	ca := testca.New(t, trustDomain)
	workloadID := spiffeid.RequireFromPath(trustDomain, "/workload")
	workloadSVID := ca.CreateX509SVID(workloadID)
	update := &cache.X509WorkloadUpdate{
		Bundle: ca.Bundle(),
		Identities: []cache.X509Identity{
			{Entry: &common.RegistrationEntry{SpiffeId: workloadID.String()}, SVID: workloadSVID.Certificates, PrivateKey: workloadSVID.PrivateKey},
		},
	}

	sub := &fakeCacheSubscriber{ch: make(chan *cache.X509WorkloadUpdate)}
	mgr := &fakeManager{cacheSubscriber: sub}
	attestor := &countingAttestor{}
	metrics := fakemetrics.New()
	clk := testclock.NewMock(t)
	s := New(Config{
		Attestor:         attestor,
		Manager:          mgr,
		Metrics:          metrics,
		Clock:            clk,
		ReattestInterval: time.Minute,
		AllowedReferenceTypesByCaller: map[spiffeid.ID]ReferenceTypePolicy{caller: {
			Types: map[string]ReferenceTypeAccess{SelectorReferenceTypeURL: {}},
		}},
		SelectorAssertionByCaller: map[spiffeid.ID]SelectorAssertionPolicy{caller: {
			AllowedSelectorTypes: map[string]struct{}{"k8s_psat": {}},
		}},
	})

	log, hook := test.NewNullLogger()
	ctx, cancel := context.WithCancel(rpccontext.WithLogger(brokerCallerContext(caller), log))
	defer cancel()
	stream := &fakeX509SVIDStream{ctx: ctx, sentCh: make(chan *broker.SubscribeToX509SVIDResponse, 1)}

	reference := selectorRef(t, sel("k8s_psat", "ns:default"))
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.SubscribeToX509SVID(&broker.SubscribeToX509SVIDRequest{
			Reference: &broker.WorkloadReference{Reference: reference},
		}, stream)
	}()

	// Let the re-attestation timer fire, then push an update through the
	// stream. The stream loop handles one event at a time, so the update
	// coming out the other side shows the loop survived the timer.
	clk.WaitForTimer(time.Second, "waiting for re-attestation timer")
	clk.Add(2 * time.Minute)

	select {
	case sub.ch <- update:
	case err := <-errCh:
		require.FailNow(t, "stream ended on re-attestation", "%v", err)
	case <-time.After(time.Second):
		require.FailNow(t, "timed out feeding the stream an update")
	}
	select {
	case resp := <-stream.sentCh:
		require.Len(t, resp.Svids, 1)
	case <-time.After(time.Second):
		require.FailNow(t, "timed out waiting for the stream to send the update")
	}

	cancel()
	require.NoError(t, <-errCh)

	assert.Zero(t, attestor.AttestReferenceCalls())
	assert.Len(t, mgr.subscribedSelectorsSnapshot(), 1, "stream must not resubscribe")

	var resolutions int
	for _, m := range metrics.AllMetrics() {
		if len(m.Key) == 2 && m.Key[1] == telemetry.ReferenceResolution {
			resolutions++
		}
	}
	assert.Equal(t, 1, resolutions, "asserted resolution must be counted once per stream")

	var audits int
	for _, entry := range hook.AllEntries() {
		if entry.Message == "Broker asserted selectors without attestation" {
			audits++
		}
	}
	assert.Equal(t, 1, audits, "asserted selectors must be audited once per stream")
}
