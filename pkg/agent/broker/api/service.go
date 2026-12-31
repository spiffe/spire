package api

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/exp/proto/spiffe/broker"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/agent/api/rpccontext"
	workloadattestor "github.com/spiffe/spire/pkg/agent/attestor/workload"
	"github.com/spiffe/spire/pkg/agent/broker/brokercontext"
	"github.com/spiffe/spire/pkg/agent/client"
	"github.com/spiffe/spire/pkg/agent/common/hintsfilter"
	"github.com/spiffe/spire/pkg/agent/manager"
	"github.com/spiffe/spire/pkg/agent/manager/cache"
	"github.com/spiffe/spire/pkg/common/bundleutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	brokertelemetry "github.com/spiffe/spire/pkg/common/telemetry/agent/broker"
	"github.com/spiffe/spire/pkg/common/util"
	"github.com/spiffe/spire/pkg/common/x509util"
	"github.com/spiffe/spire/proto/spire/common"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

// RegisterService registers the SPIFFE Broker API service on the provided server.
func RegisterService(s *grpc.Server, service *Service) {
	broker.RegisterAPIServer(s, service)
}

// defaultReattestInterval is how often an active X.509-SVID subscription
// re-attests its workload reference. References are not immutable: a
// Kubernetes object can be deleted or recreated with different attributes,
// and the selectors attested from it can change while the stream is open. The
// SPIFFE Broker API requires the server to stop sending responses once the
// referenced workload is gone, so the reference must be re-resolved
// periodically rather than only once at subscription time.
const defaultReattestInterval = 10 * time.Minute

// defaultReattestJitter is the fraction of the re-attestation interval used
// to spread re-attestations out over time.
const defaultReattestJitter = 0.1

type Config struct {
	Log      logrus.FieldLogger
	Metrics  telemetry.Metrics
	Manager  manager.Manager
	Attestor workloadattestor.Attestor

	// AllowedReferenceTypesByCaller restricts which WorkloadReference type
	// URLs each authenticated caller (broker SPIFFE ID) may use and whether
	// each type is also allowed over TCP. A caller missing from the map has
	// no restriction over UDS for reference types the agent can attest, but
	// remains denied over TCP, and is always denied reference types that
	// require an explicit grant (see RequiresExplicitGrant).
	AllowedReferenceTypesByCaller map[spiffeid.ID]ReferenceTypePolicy

	// ReattestInterval is how often workload references are re-attested while
	// an X.509-SVID subscription is active. Defaults to
	// defaultReattestInterval when unset.
	ReattestInterval time.Duration

	// ReattestJitter is the fraction of ReattestInterval used to jitter each
	// re-attestation interval. Must be in the [0, 1) range. Defaults to
	// defaultReattestJitter when unset.
	ReattestJitter *float64

	// Clock is used for re-attestation timing. Defaults to the system clock.
	Clock clock.Clock

	// SelectorAssertionByCaller holds the per-caller policy for reference
	// types that carry broker-asserted selectors. A caller missing from the
	// map may not assert selectors at all.
	SelectorAssertionByCaller map[spiffeid.ID]SelectorAssertionPolicy
}

func New(config Config) *Service {
	reattestInterval := config.ReattestInterval
	if reattestInterval <= 0 {
		reattestInterval = defaultReattestInterval
	}
	reattestJitter := defaultReattestJitter
	if config.ReattestJitter != nil {
		reattestJitter = *config.ReattestJitter
	}
	clk := config.Clock
	if clk == nil {
		clk = clock.New()
	}
	metrics := config.Metrics
	if metrics == nil {
		metrics = telemetry.Blackhole{}
	}
	return &Service{
		manager:                       config.Manager,
		peerAttestor:                  config.Attestor,
		metrics:                       metrics,
		allowedReferenceTypesByCaller: config.AllowedReferenceTypesByCaller,
		reattestInterval:              reattestInterval,
		reattestJitter:                reattestJitter,
		clock:                         clk,
		selectorAssertionByCaller:     config.SelectorAssertionByCaller,
	}
}

// ReferenceTypeAccess describes how a broker may use a WorkloadReference type.
type ReferenceTypeAccess struct {
	AllowOverTCP bool
}

// ReferenceTypePolicy is the per-broker WorkloadReference type policy.
type ReferenceTypePolicy struct {
	AllowAny        bool
	AllowAnyOverTCP bool
	Types           map[string]ReferenceTypeAccess
}

func (p ReferenceTypePolicy) AccessFor(typeURL string) (ReferenceTypeAccess, bool) {
	// An explicit entry always wins, so the wildcard can coexist with an
	// explicitly granted reference type.
	if access, ok := p.Types[typeURL]; ok {
		return access, true
	}
	// The wildcard covers only reference types the agent can attest for
	// itself. Types requiring an explicit grant are never inherited from it.
	if p.AllowAny && !RequiresExplicitGrant(typeURL) {
		return ReferenceTypeAccess{AllowOverTCP: p.AllowAnyOverTCP}, true
	}
	return ReferenceTypeAccess{}, false
}

// Service implements the SPIFFE Broker API server.
type Service struct {
	broker.UnimplementedAPIServer

	manager                       manager.Manager
	peerAttestor                  workloadattestor.Attestor
	metrics                       telemetry.Metrics
	allowedReferenceTypesByCaller map[spiffeid.ID]ReferenceTypePolicy
	reattestInterval              time.Duration
	reattestJitter                float64
	clock                         clock.Clock
	selectorAssertionByCaller     map[spiffeid.ID]SelectorAssertionPolicy
}

// authorizeReferenceType applies the per-broker reference type policy. UDS
// requests only need the type to be allowed. TCP requests additionally need
// that same allowed type to opt in to TCP use via allow_over_tcp.
//
// Reference types requiring an explicit grant (see RequiresExplicitGrant) are
// never granted by the "*" wildcard, and are denied outright for callers with
// no policy at all.
//
// Every denial is logged. The gRPC status only reaches the calling broker, so
// without this the agent operator has no record that a broker was refused a
// reference type, in particular an attempt to assert selectors.
func (s *Service) authorizeReferenceType(ctx context.Context, log logrus.FieldLogger, caller spiffeid.ID, ref *anypb.Any) error {
	// Reject malformed requests before the allowlist gates so a missing or
	// empty reference yields InvalidArgument rather than PermissionDenied.
	if ref.GetTypeUrl() == "" {
		return status.Error(codes.InvalidArgument, "workload reference must be provided")
	}

	log = log.WithFields(logrus.Fields{
		telemetry.ReferenceType: ref.GetTypeUrl(),
		"transport":             callerTransport(ctx),
	})

	policy, ok := s.allowedReferenceTypesByCaller[caller]
	if ok {
		access, ok := policy.AccessFor(ref.GetTypeUrl())
		if !ok {
			log.Error("Permission denied; broker is not allowed to use this reference type")
			return status.Errorf(codes.PermissionDenied, "broker %q is not allowed to use reference type %q", caller, ref.GetTypeUrl())
		}
		if isTCPCaller(ctx) && !access.AllowOverTCP {
			log.Error("Permission denied; reference type is not allowed over TCP for this broker")
			return status.Errorf(codes.PermissionDenied, "reference type %q is not allowed over TCP for broker %q", ref.GetTypeUrl(), caller)
		}
		return nil
	}
	// The caller has no policy at all. Reference types the agent can attest
	// stay permitted over UDS for backward compatibility, but types requiring
	// an explicit grant are denied outright — an unconfigured caller must never
	// inherit the ability to assert selectors.
	if RequiresExplicitGrant(ref.GetTypeUrl()) {
		log.Error("Permission denied; broker has no reference type policy and this reference type requires an explicit grant")
		return status.Errorf(codes.PermissionDenied, "broker %q is not allowed to use reference type %q", caller, ref.GetTypeUrl())
	}
	if isTCPCaller(ctx) {
		log.Error("Permission denied; broker has no reference type policy and is not allowed over TCP")
		return status.Errorf(codes.PermissionDenied, "reference type %q is not allowed over TCP for broker %q", ref.GetTypeUrl(), caller)
	}
	return nil
}

// isTCPCaller reports whether the incoming gRPC connection is over TCP
// (as opposed to a Unix domain socket).
func isTCPCaller(ctx context.Context) bool {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return false
	}
	_, tcp := p.Addr.(*net.TCPAddr)
	return tcp
}

func (s *Service) getCallerContext(ctx context.Context) (spiffeid.ID, error) {
	// The broker endpoint configures the gRPC server with plain
	// credentials.NewTLS (to keep SessionTicketsDisabled and TLS policy
	// customizations on the *tls.Config). That credentials wrapper exposes
	// the peer SPIFFE ID via credentials.TLSInfo rather than go-spiffe's
	// grpccredentials authInfo, so we extract it ourselves here.
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return spiffeid.ID{}, status.Error(codes.Unauthenticated, "unable to determine caller identity")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || tlsInfo.SPIFFEID == nil {
		return spiffeid.ID{}, status.Error(codes.Unauthenticated, "unable to determine caller identity")
	}
	id, err := spiffeid.FromString(tlsInfo.SPIFFEID.String())
	if err != nil {
		return spiffeid.ID{}, status.Errorf(codes.Unauthenticated, "invalid caller SPIFFE ID: %v", err)
	}
	return id, nil
}

func (s *Service) SubscribeToX509SVID(req *broker.SubscribeToX509SVIDRequest, stream broker.API_SubscribeToX509SVIDServer) error {
	latency := brokertelemetry.StartFirstX509SVIDUpdateLatency(s.metrics)
	ctx := stream.Context()
	log := rpccontext.Logger(ctx)
	var receivedFirstUpdate bool

	peer, err := s.getCallerContext(ctx)
	if err != nil {
		return err
	}
	log = log.WithField("broker_peer", peer.String())

	if err := s.authorizeReferenceType(ctx, log, peer, req.GetReference().GetReference()); err != nil {
		return err
	}

	selectors, err := s.constructValidSelectorsFromReference(brokercontext.WithCallerID(ctx, peer), log, peer, req.Reference)
	if err != nil {
		return err
	}

	log.WithField(telemetry.Selectors, selectors).Debug("Subscribing to cache changes")

	subscriber, err := s.manager.SubscribeToX509CacheChanges(ctx, selectors)
	if err != nil {
		log.WithError(err).Error("Subscribe to cache changes failed")
		return err
	}
	// Finish through a closure so the subscriber active at return time is
	// finished even after re-attestation swaps it below.
	defer func() { subscriber.Finish() }()

	// The reference can resolve to a different selector set over time (for
	// example, a pod is recreated or its labels change), or stop resolving
	// altogether. Re-attest it periodically and either move the subscription
	// to the new selectors or terminate the stream.
	reattest := func() error {
		// Asserted selectors have nothing to re-attest: the reference is the
		// selector set, so it always resolves to the same thing. Skipping also
		// keeps the audit log and resolution counter at one record per stream.
		if isSelectorReference(req.GetReference().GetReference().GetTypeUrl()) {
			return nil
		}
		newSelectors, err := s.constructValidSelectorsFromReference(brokercontext.WithCallerID(ctx, peer), log, peer, req.Reference)
		if err != nil {
			return err
		}
		if util.EqualsSelectors(selectors, newSelectors) {
			return nil
		}

		log.WithField(telemetry.Selectors, newSelectors).Debug("Workload reference resolved to new selectors; resubscribing")

		newSubscriber, err := s.manager.SubscribeToX509CacheChanges(ctx, newSelectors)
		if err != nil {
			log.WithError(err).Error("Subscribe to cache changes failed")
			return err
		}
		subscriber.Finish()
		subscriber = newSubscriber
		selectors = newSelectors
		return nil
	}

	reattestTimer := s.clock.Timer(s.jitteredReattestInterval())
	defer reattestTimer.Stop()

	for {
		select {
		case update := <-subscriber.Updates():
			update.Identities = hintsfilter.FilterIdentities(update.Identities, log)
			if len(update.Identities) > 0 && !receivedFirstUpdate {
				// emit latency metric for first update containing an SVID.
				latency.Measure()
				receivedFirstUpdate = true
			}

			if err := sendX509SVIDResponse(update, stream, log); err != nil {
				return err
			}
		case <-reattestTimer.C:
			if err := reattest(); err != nil {
				return err
			}
			reattestTimer.Reset(s.jitteredReattestInterval())
		case <-ctx.Done():
			return nil
		}
	}
}

// jitteredReattestInterval returns the re-attestation interval with the
// configured jitter so that streams established around the same time do not
// re-attest at the same instant.
func (s *Service) jitteredReattestInterval() time.Duration {
	maxJitter := time.Duration(float64(s.reattestInterval) * s.reattestJitter)
	if maxJitter <= 0 {
		return s.reattestInterval
	}
	return s.reattestInterval + time.Duration(rand.Int64N(int64(2*maxJitter))) - maxJitter //nolint:gosec // no need for cryptographic randomness here
}

func (s *Service) SubscribeToX509Bundles(req *broker.SubscribeToX509BundlesRequest, stream broker.API_SubscribeToX509BundlesServer) error {
	ctx := stream.Context()
	log := rpccontext.Logger(ctx)

	peer, err := s.getCallerContext(ctx)
	if err != nil {
		return err
	}
	log = log.WithField("broker_peer", peer.String())

	if err := s.authorizeReferenceType(ctx, log, peer, req.GetReference().GetReference()); err != nil {
		return err
	}

	// The bundle response is workload-independent, but per the SPIFFE Broker
	// API spec the request still identifies a workload. Validate the reference
	// resolves so a caller can't pull bundles for workloads it can't attest.
	if _, err := s.constructValidSelectorsFromReference(brokercontext.WithCallerID(ctx, peer), log, peer, req.Reference); err != nil {
		return err
	}

	subscriber := s.manager.SubscribeToBundleChanges()

	send := func(bundles map[spiffeid.TrustDomain]*cache.Bundle) error {
		// Rebuild the map each tick — Next()/Value() return the full set of
		// trust domains, so reusing the previous map would leave entries for
		// trust domains that have since been removed.
		caCerts := make(map[string][]byte, len(bundles))
		for td, bundle := range bundles {
			caCerts[td.IDString()] = marshalBundle(bundle.X509Authorities())
		}
		return stream.Send(&broker.SubscribeToX509BundlesResponse{Bundles: caCerts})
	}

	if err := send(subscriber.Value()); err != nil {
		return err
	}

	for {
		select {
		case <-subscriber.Changes():
			if err := send(subscriber.Next()); err != nil {
				return err
			}
		case <-ctx.Done():
			return nil
		}
	}
}

func (s *Service) FetchJWTSVID(ctx context.Context, req *broker.FetchJWTSVIDRequest) (*broker.FetchJWTSVIDResponse, error) {
	log := rpccontext.Logger(ctx)
	if len(req.Audience) == 0 {
		log.Error("Missing required audience parameter")
		return nil, status.Error(codes.InvalidArgument, "audience must be specified")
	}
	if req.SpiffeId != "" {
		if _, err := spiffeid.FromString(req.SpiffeId); err != nil {
			log.WithField(telemetry.SPIFFEID, req.SpiffeId).WithError(err).Error("Invalid requested SPIFFE ID")
			return nil, status.Errorf(codes.InvalidArgument, "invalid requested SPIFFE ID: %v", err)
		}
	}

	peer, err := s.getCallerContext(ctx)
	if err != nil {
		return nil, err
	}
	log = log.WithField("broker_peer", peer.String())

	if err := s.authorizeReferenceType(ctx, log, peer, req.GetReference().GetReference()); err != nil {
		return nil, err
	}

	selectors, err := s.constructValidSelectorsFromReference(brokercontext.WithCallerID(ctx, peer), log, peer, req.Reference)
	if err != nil {
		return nil, err
	}

	resp := new(broker.FetchJWTSVIDResponse)
	entries := s.manager.MatchingRegistrationEntries(selectors)
	entries = hintsfilter.FilterRegistrations(entries, log)
	for _, entry := range entries {
		// Do not send admin nor downstream SVIDs to the caller
		if entry.Admin || entry.Downstream {
			continue
		}
		if req.SpiffeId != "" && entry.SpiffeId != req.SpiffeId {
			continue
		}

		spiffeID, err := spiffeid.FromString(entry.SpiffeId)
		if err != nil {
			log.WithField(telemetry.SPIFFEID, entry.SpiffeId).WithError(err).Error("Invalid entry SPIFFE ID")
			return nil, status.Errorf(codes.Internal, "invalid entry SPIFFE ID: %v", err)
		}

		loopLog := log.WithField(telemetry.SPIFFEID, spiffeID.String())

		var svid *client.JWTSVID
		svid, err = s.manager.FetchJWTSVID(ctx, entry, req.Audience)
		if err != nil {
			loopLog.WithError(err).Error("Could not fetch JWT-SVID")
			return nil, status.Errorf(codes.Unavailable, "could not fetch JWT-SVID: %v", err)
		}
		resp.Svids = append(resp.Svids, &broker.JWTSVID{
			SpiffeId: spiffeID.String(),
			Hint:     entry.Hint,
			Svid:     svid.Token,
		})

		ttl := time.Until(svid.ExpiresAt)
		loopLog.WithField(telemetry.TTL, ttl.Seconds()).Debug("Fetched JWT SVID")
	}

	if len(resp.Svids) == 0 {
		log.Error("No identity issued")
		return nil, status.Error(codes.PermissionDenied, "no identity issued")
	}

	return resp, nil
}

func (s *Service) SubscribeToJWTBundles(req *broker.SubscribeToJWTBundlesRequest, stream broker.API_SubscribeToJWTBundlesServer) error {
	ctx := stream.Context()
	log := rpccontext.Logger(ctx)

	peer, err := s.getCallerContext(ctx)
	if err != nil {
		return err
	}
	log = log.WithField("broker_peer", peer.String())

	if err := s.authorizeReferenceType(ctx, log, peer, req.GetReference().GetReference()); err != nil {
		return err
	}

	// The bundle response is workload-independent, but per the SPIFFE Broker
	// API spec the request still identifies a workload. Validate the reference
	// resolves so a caller can't pull bundles for workloads it can't attest.
	if _, err := s.constructValidSelectorsFromReference(brokercontext.WithCallerID(ctx, peer), log, peer, req.Reference); err != nil {
		return err
	}

	subscriber := s.manager.SubscribeToBundleChanges()

	send := func(bundles map[spiffeid.TrustDomain]*cache.Bundle) error {
		// Rebuild the map each tick — Next()/Value() return the full set of
		// trust domains, so reusing the previous map would leave entries for
		// trust domains that have since been removed.
		jwtbundles := make(map[string][]byte, len(bundles))
		for td, bundle := range bundles {
			jwksBytes, err := bundleutil.MarshalJWTSVIDBundle(bundle, bundleutil.StandardJWKS())
			if err != nil {
				return err
			}
			jwtbundles[td.IDString()] = jwksBytes
		}
		return stream.Send(&broker.SubscribeToJWTBundlesResponse{Bundles: jwtbundles})
	}

	if err := send(subscriber.Value()); err != nil {
		return err
	}

	for {
		select {
		case <-subscriber.Changes():
			if err := send(subscriber.Next()); err != nil {
				return err
			}
		case <-ctx.Done():
			return nil
		}
	}
}

func (s *Service) constructValidSelectorsFromReference(ctx context.Context, log logrus.FieldLogger, caller spiffeid.ID, ref *broker.WorkloadReference) ([]*common.Selector, error) {
	if ref == nil {
		log.Error("No workload reference provided")
		return nil, status.Error(codes.InvalidArgument, "workload reference must be provided")
	}

	// Reference types that carry selectors are resolved here rather than by the
	// attestor catalog. A workload attestor plugin cannot express them: the
	// plugin facade stamps its own name as the type of every selector it
	// returns (see workloadattestor.V1.selectorsFrom), so a plugin can never
	// round-trip an asserted set spanning arbitrary selector types.
	if isSelectorReference(ref.GetReference().GetTypeUrl()) {
		selectors, err := s.selectorsFromSelectorReference(ctx, log, caller, ref.Reference)
		if err != nil {
			return nil, err
		}
		brokertelemetry.IncrReferenceResolutionCounter(s.metrics, SelectorReferenceTypeURL, telemetry.ResolutionModeAsserted)
		return selectors, nil
	}

	selectors, err := s.peerAttestor.AttestReference(ctx, ref.Reference)
	if err != nil {
		log.WithError(err).Error("Workload attestation failed")
		// Preserve the plugin's status (InvalidArgument, NotFound,
		// PermissionDenied, etc.); only opaque errors are wrapped as
		// Unauthenticated.
		if _, ok := status.FromError(err); ok {
			return nil, err
		}
		return nil, status.Errorf(codes.Unauthenticated, "workload attestation failed: %v", err)
	}

	brokertelemetry.IncrReferenceResolutionCounter(s.metrics, ref.GetReference().GetTypeUrl(), telemetry.ResolutionModeAttested)
	return selectors, nil
}

func sendX509SVIDResponse(update *cache.X509WorkloadUpdate, stream broker.API_SubscribeToX509SVIDServer, log logrus.FieldLogger) (err error) {
	resp, notAfters, err := composeX509SVIDBySelectors(update)
	if err != nil {
		log.WithError(err).Error("Could not serialize X.509 SVID response")
		return status.Error(codes.Internal, "could not serialize response")
	}

	if err := stream.Send(resp); err != nil {
		log.WithError(err).Error("Failed to send X.509 SVID response")
		return err
	}

	log = log.WithField(telemetry.Count, len(resp.Svids))

	// log details on each SVID
	// a response has already been sent so nothing is
	// blocked on this logic
	for i, svid := range resp.Svids {
		ttl := time.Until(notAfters[i])
		log.WithFields(logrus.Fields{
			telemetry.SPIFFEID: svid.SpiffeId,
			telemetry.TTL:      ttl.Seconds(),
		}).Debug("Fetched X.509 SVID for broker")
	}

	return nil
}

func composeX509SVIDBySelectors(update *cache.X509WorkloadUpdate) (*broker.SubscribeToX509SVIDResponse, []time.Time, error) {
	resp := new(broker.SubscribeToX509SVIDResponse)
	resp.Svids = make([]*broker.X509SVID, 0, len(update.Identities))
	resp.FederatedBundles = make(map[string][]byte, len(update.FederatedBundles))
	notAfters := make([]time.Time, 0, len(update.Identities))

	x509Bundle := marshalBundle(update.Bundle.X509Authorities())
	for _, identity := range update.Identities {
		// Do not send admin nor downstream SVIDs to the caller
		if identity.Entry.Admin || identity.Entry.Downstream {
			continue
		}

		// check if SVIDs exist for the identity
		if len(identity.SVID) == 0 {
			return nil, nil, errors.New("unable to get SVID from identity")
		}

		id, err := spiffeid.FromString(identity.Entry.SpiffeId)
		if err != nil {
			return nil, nil, fmt.Errorf("error during SPIFFE ID parsing: %w", err)
		}

		keyData, err := x509.MarshalPKCS8PrivateKey(identity.PrivateKey)
		if err != nil {
			return nil, nil, fmt.Errorf("marshal key for %v: %w", id, err)
		}

		svid := &broker.X509SVID{
			SpiffeId:    id.String(),
			X509Svid:    x509util.DERFromCertificates(identity.SVID),
			Bundle:      x509Bundle,
			Hint:        identity.Entry.Hint,
			X509SvidKey: keyData,
		}
		resp.Svids = append(resp.Svids, svid)
		notAfters = append(notAfters, identity.SVID[0].NotAfter)
	}

	for td, bundle := range update.FederatedBundles {
		resp.FederatedBundles[td.IDString()] = marshalBundle(bundle.X509Authorities())
	}

	return resp, notAfters, nil
}

func marshalBundle(certs []*x509.Certificate) []byte {
	bundle := []byte{}
	for _, c := range certs {
		bundle = append(bundle, c.Raw...)
	}
	return bundle
}
