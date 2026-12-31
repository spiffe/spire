package broker

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	attestor "github.com/spiffe/spire/pkg/agent/attestor/workload"
	brokerapi "github.com/spiffe/spire/pkg/agent/broker/api"
	"github.com/spiffe/spire/pkg/agent/endpoints"
	"github.com/spiffe/spire/pkg/agent/manager"
	"github.com/spiffe/spire/pkg/common/api/middleware"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/tlspolicy"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"golang.org/x/sync/errgroup"
)

// SelectorReferenceTypeURL is re-exported so the agent CLI can validate broker
// configuration without importing the api package directly.
const SelectorReferenceTypeURL = brokerapi.SelectorReferenceTypeURL

// RequiresExplicitGrant reports whether a reference type is excluded from the
// `"*"` wildcard and so must be named verbatim in allowed_reference_types. It
// is the runtime's own check, re-exported so config validation cannot disagree
// with request-time enforcement.
func RequiresExplicitGrant(typeURL string) bool {
	return brokerapi.RequiresExplicitGrant(typeURL)
}

type Config struct {
	// BindAddrs are the addresses the endpoint listens on. Each may be a
	// `*net.UnixAddr` or a `*net.TCPAddr`; the same gRPC server (and same
	// mTLS configuration) is fanned out across all of them.
	BindAddrs []net.Addr

	Manager manager.Manager

	Log logrus.FieldLogger

	Metrics telemetry.Metrics

	Attestor attestor.Attestor

	// Brokers enumerates the brokers authorized to talk to this endpoint.
	// mTLS at the listener gates the set; brokers absent from it are
	// rejected at the TLS layer.
	Brokers []Broker

	SVIDSource   x509svid.Source
	BundleSource x509bundle.Source

	// TLSPolicy controls the post-quantum-safe TLS policy applied to the
	// inbound mTLS listener.
	TLSPolicy tlspolicy.Policy

	// ReattestInterval is how often active X.509-SVID subscriptions re-attest
	// their workload reference. Defaults to 10 minutes when unset.
	ReattestInterval time.Duration

	// ReattestJitter is the fraction of ReattestInterval used to jitter each
	// re-attestation interval. Defaults to 10% when unset.
	ReattestJitter *float64
}

// Broker identifies a broker authorized to talk to the SPIFFE Broker API
// endpoint, and carries any per-broker configuration.
type Broker struct {
	// ID is the SPIFFE ID of the broker. Cross-trust-domain broker
	// identities are allowed.
	ID string

	// AllowedReferenceTypes restricts which WorkloadReference types this
	// broker is permitted to use. Each entry is the verbatim protobuf type
	// URL the workload attestor plugin matches against (e.g.
	// `type.googleapis.com/spiffe.broker.KubernetesObjectReference`). Use
	// `"*"` to allow any reference type this agent's workload attestor stack
	// understands. Must list at least one entry.
	//
	// The wildcard does not cover reference types that carry broker-asserted
	// selectors; those must be named verbatim and configured via
	// SelectorAssertion.
	AllowedReferenceTypes []AllowedReferenceType

	// SelectorAssertion configures this broker's use of reference types that
	// carry asserted selectors. It is required when, and only when,
	// AllowedReferenceTypes names such a type.
	SelectorAssertion *SelectorAssertion
}

// AllowedReferenceType describes a WorkloadReference type the broker may use.
type AllowedReferenceType struct {
	// TypeURL is the verbatim protobuf type URL. The wildcard `"*"` allows
	// any reference type.
	TypeURL string

	// AllowOverTCP permits this reference type over TCP. When false, the
	// reference type is only allowed over UDS.
	AllowOverTCP bool
}

// SelectorAssertion is a broker's policy for asserting selectors directly,
// rather than naming a workload the agent attests for itself. Whether the
// broker may do so over TCP is governed by AllowOverTCP on the corresponding
// AllowedReferenceType entry, as for any other reference type.
type SelectorAssertion struct {
	// AllowedSelectorTypes is the set of selector types the broker may assert.
	// Must list at least one entry.
	AllowedSelectorTypes []string

	// MaxSelectors caps how many selectors one reference may carry. Zero means
	// brokerapi.DefaultMaxAssertedSelectors.
	MaxSelectors int
}

type Endpoints struct {
	c *Config

	hooks struct {
		listening chan struct{}
	}
}

func New(c *Config) (*Endpoints, error) {
	switch {
	case len(c.BindAddrs) == 0:
		return nil, errors.New("at least one bind address is required")
	case c.Manager == nil:
		return nil, errors.New("manager is required")
	case c.Log == nil:
		return nil, errors.New("log is required")
	case c.Metrics == nil:
		return nil, errors.New("metrics is required")
	case c.Attestor == nil:
		return nil, errors.New("attestor is required")
	case c.SVIDSource == nil:
		return nil, errors.New("SVID source is required")
	case c.BundleSource == nil:
		return nil, errors.New("bundle source is required")
	}
	return &Endpoints{
		c: c,
		hooks: struct {
			listening chan struct{}
		}{
			listening: make(chan struct{}),
		},
	}, nil
}

// WaitForListening signals on listening after all configured Broker API
// listeners have been created.
func (e *Endpoints) WaitForListening(listening chan struct{}) {
	<-e.hooks.listening
	listening <- struct{}{}
}

func (e *Endpoints) ListenAndServe(ctx context.Context) error {
	unaryInterceptor, streamInterceptor := middleware.Interceptors(
		middleware.Chain(
			endpoints.Middleware(e.c.Log, e.c.Metrics),
			middleware.Preprocess(restrictReflectionToUDS),
			middleware.Preprocess(verifyBrokerSecurityHeader),
		),
	)

	// TODO(arndt): Delegated Identity API allows to be served without any authorized peer.
	// I think it's better to fail as it's a misconfiguration and having that socket up
	// without any authorized peer is just a potential security risk.
	if len(e.c.Brokers) == 0 {
		return errors.New("at least one broker is required")
	}

	// In comparison to the admin endpoints, this API is secured by mutual TLS using X.509 SVIDs.
	// Clients of this API are expected to use the Workload API to obtain their SVIDs first.
	// This is to accommodate environments where this API is served over network.
	tlsConfig, err := buildListenerTLSConfig(e.c)
	if err != nil {
		return err
	}
	server := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsConfig)),
		grpc.UnaryInterceptor(unaryInterceptor),
		grpc.StreamInterceptor(streamInterceptor),
	)

	e.registerBrokerAPI(server)
	reflection.Register(server)

	listeners := make([]net.Listener, 0, len(e.c.BindAddrs))
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	for _, addr := range e.c.BindAddrs {
		var l net.Listener
		switch addr.Network() {
		case "unix":
			l, err = createUDSListener(addr)
		case "tcp":
			// TCP is permitted because the SPIFFE Broker API is secured by
			// mutual TLS using X.509-SVIDs, so the listener is safe to
			// expose over the network.
			l, err = net.Listen("tcp", addr.String())
		default:
			err = fmt.Errorf("unsupported network type %q for broker endpoint", addr.Network())
		}
		if err != nil {
			return fmt.Errorf("failed to listen on broker address %q: %w", addr.String(), err)
		}
		listeners = append(listeners, l)
		e.c.Log.WithFields(logrus.Fields{
			telemetry.Network: l.Addr().Network(),
			telemetry.Address: l.Addr().String(),
		}).Info("Starting SPIFFE Broker Endpoint")
	}
	// Fan one gRPC server out across every listener with an errgroup. The
	// first goroutine to error (or context cancellation) cancels the
	// errgroup's context, which the watcher goroutine uses to call
	// server.Stop(), causing every blocked Serve to return.
	g, gCtx := errgroup.WithContext(ctx)
	for _, l := range listeners {
		g.Go(func() error {
			if err := server.Serve(l); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				return err
			}
			return nil
		})
	}
	g.Go(func() error {
		<-gCtx.Done()
		e.c.Log.Info("Stopping SPIFFE Broker Endpoint")
		server.Stop()
		return nil
	})

	close(e.hooks.listening)
	if err := g.Wait(); err != nil {
		e.c.Log.WithError(err).Error("SPIFFE Broker Endpoint stopped prematurely")
		return err
	}
	e.c.Log.Info("SPIFFE Broker Endpoint has stopped")
	return nil
}

func (e *Endpoints) registerBrokerAPI(server *grpc.Server) {
	service := brokerapi.New(brokerapi.Config{
		Manager:                       e.c.Manager,
		Attestor:                      e.c.Attestor,
		Metrics:                       e.c.Metrics,
		Log:                           e.c.Log.WithField(telemetry.SubsystemName, telemetry.BrokerAPI),
		AllowedReferenceTypesByCaller: buildAllowedReferenceTypeMap(e.c.Brokers),
		ReattestInterval:              e.c.ReattestInterval,
		ReattestJitter:                e.c.ReattestJitter,
		SelectorAssertionByCaller:     buildSelectorAssertionMap(e.c.Brokers),
	})

	brokerapi.RegisterService(server, service)
}

// buildAllowedReferenceTypeMap pre-computes the per-caller policy used by
// the api service to gate WorkloadReference type usage. Brokers whose ID
// fails to parse are skipped; the mTLS authorizer will already have rejected
// them at the listener level since the same parse runs in brokerIDsAsSPIFFEIDs.
func buildAllowedReferenceTypeMap(brokers []Broker) map[spiffeid.ID]brokerapi.ReferenceTypePolicy {
	if len(brokers) == 0 {
		return nil
	}
	out := make(map[spiffeid.ID]brokerapi.ReferenceTypePolicy)
	for _, b := range brokers {
		id, err := spiffeid.FromString(b.ID)
		if err != nil {
			continue
		}

		policy := brokerapi.ReferenceTypePolicy{
			Types: make(map[string]brokerapi.ReferenceTypeAccess, len(b.AllowedReferenceTypes)),
		}
		for _, allowed := range b.AllowedReferenceTypes {
			access := brokerapi.ReferenceTypeAccess{AllowOverTCP: allowed.AllowOverTCP}
			if allowed.TypeURL == "*" {
				policy.AllowAny = true
				policy.AllowAnyOverTCP = allowed.AllowOverTCP
				// Keep collecting explicit entries. The wildcard does not
				// cover reference types requiring an explicit grant, so it
				// must be able to coexist with them.
				continue
			}
			policy.Types[allowed.TypeURL] = access
		}
		out[id] = policy
	}
	return out
}

// buildSelectorAssertionMap pre-computes the per-caller asserted-selector
// policy. Brokers without a SelectorAssertion block are absent from the map,
// which the api service treats as "may not assert selectors". Brokers whose ID
// fails to parse are skipped, as in buildAllowedReferenceTypeMap.
func buildSelectorAssertionMap(brokers []Broker) map[spiffeid.ID]brokerapi.SelectorAssertionPolicy {
	if len(brokers) == 0 {
		return nil
	}
	var out map[spiffeid.ID]brokerapi.SelectorAssertionPolicy
	for _, b := range brokers {
		if b.SelectorAssertion == nil {
			continue
		}
		id, err := spiffeid.FromString(b.ID)
		if err != nil {
			continue
		}

		allowedTypes := make(map[string]struct{}, len(b.SelectorAssertion.AllowedSelectorTypes))
		for _, selectorType := range b.SelectorAssertion.AllowedSelectorTypes {
			allowedTypes[selectorType] = struct{}{}
		}

		maxSelectors := b.SelectorAssertion.MaxSelectors
		if maxSelectors <= 0 {
			maxSelectors = brokerapi.DefaultMaxAssertedSelectors
		}

		if out == nil {
			out = make(map[spiffeid.ID]brokerapi.SelectorAssertionPolicy)
		}
		out[id] = brokerapi.SelectorAssertionPolicy{
			AllowedSelectorTypes: allowedTypes,
			MaxSelectors:         maxSelectors,
		}
	}
	return out
}

func restrictReflectionToUDS(ctx context.Context, fullMethod string, _ any) (context.Context, error) {
	if !isReflectionMethod(fullMethod) {
		return ctx, nil
	}

	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Internal, "no peer information available")
	}
	if p.Addr.Network() != "unix" {
		return nil, status.Error(codes.PermissionDenied, "server reflection is only available over Unix sockets")
	}
	return ctx, nil
}

func isReflectionMethod(fullMethod string) bool {
	return strings.HasPrefix(fullMethod, "/"+middleware.ServerReflectionServiceName+"/") ||
		strings.HasPrefix(fullMethod, "/"+middleware.ServerReflectionV1AlphaServiceName+"/")
}

// verifyBrokerSecurityHeader enforces the SPIFFE Broker Endpoint spec
// requirement that every request carries the `broker.spiffe.io: true` gRPC
// metadata header — an SSRF mitigation analogous to the Workload API's
// `workload.spiffe.io` header. Requests missing or mismatching it are
// rejected with InvalidArgument.
func verifyBrokerSecurityHeader(ctx context.Context, _ string, _ any) (context.Context, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	values := md["broker.spiffe.io"]
	if len(values) != 1 || values[0] != "true" {
		return nil, status.Error(codes.InvalidArgument, "security header missing from request")
	}
	return ctx, nil
}

// brokerIDsAsSPIFFEIDs parses each broker's ID into a spiffeid.ID. Brokers
// from any trust domain are allowed; mTLS at the listener still pins
// authorization to the configured set of identities.
func brokerIDsAsSPIFFEIDs(brokers []Broker) ([]spiffeid.ID, error) {
	ids := make([]spiffeid.ID, 0, len(brokers))
	for _, b := range brokers {
		id, err := spiffeid.FromString(b.ID)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func buildListenerTLSConfig(c *Config) (*tls.Config, error) {
	brokerIDs, err := brokerIDsAsSPIFFEIDs(c.Brokers)
	if err != nil {
		return nil, fmt.Errorf("failed to parse broker IDs: %w", err)
	}
	tlsConfig := tlsconfig.MTLSServerConfig(c.SVIDSource, c.BundleSource, tlsconfig.AuthorizeOneOf(brokerIDs...))
	// Disable session ticket resumption so the peer-authorization callback
	// runs on every connection — same rationale as the SPIRE server endpoint.
	tlsConfig.SessionTicketsDisabled = true
	if err := tlspolicy.ApplyPolicy(tlsConfig, c.TLSPolicy, tlspolicy.WithServerTLSConfig()); err != nil {
		return nil, fmt.Errorf("failed to apply TLS policy: %w", err)
	}
	return tlsConfig, nil
}
