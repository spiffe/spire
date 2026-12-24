package spireplugin

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/hashicorp/go-hclog"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	plugintypes "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/types"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/coretypes/bundle"
	"github.com/spiffe/spire/pkg/common/coretypes/jwtkey"
	"github.com/spiffe/spire/pkg/common/coretypes/witkey"
	"github.com/spiffe/spire/pkg/common/coretypes/x509certificate"
	"github.com/spiffe/spire/pkg/common/idutil"
	"github.com/spiffe/spire/pkg/common/pluginconf"
	"github.com/spiffe/spire/pkg/common/plugindecode"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/tlspolicy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	pluginName       = "spire"
	upstreamPollFreq = 5 * time.Second
	internalPollFreq = time.Second
)

type Configuration struct {
	ServerAddr        string             `hcl:"server_address" json:"server_address" yaml:"server_address"`
	ServerPort        string             `hcl:"server_port" json:"server_port" yaml:"server_port"`
	WorkloadAPISocket string             `hcl:"workload_api_socket" json:"workload_api_socket" yaml:"workload_api_socket"`
	RequirePQKEM      bool               `hcl:"require_pq_kem" json:"require_pq_kem" yaml:"require_pq_kem"`
	Experimental      experimentalConfig `hcl:"experimental" yaml:"experimental"`
}

func buildConfig(coreConfig catalog.CoreConfig, text string, format catalog.ConfigFormat, status *pluginconf.Status) *Configuration {
	newConfig := new(Configuration)
	if err := plugindecode.DecodeConfig(text, format, newConfig); err != nil {
		status.ReportError("plugin configuration is malformed")
		return nil
	}

	if newConfig.ServerAddr == "" {
		status.ReportError("server_address is required")
	}
	if newConfig.ServerPort == "" {
		status.ReportError("server_port is required")
	}
	validateWorkloadAPIConfig(newConfig, status)
	if newConfig.Experimental.RequirePQKEM {
		status.ReportInfo("experimental.require_pq_kem is deprecated; use top-level require_pq_kem instead")
	}
	return newConfig
}

type experimentalConfig struct {
	WorkloadAPINamedPipeName string `hcl:"workload_api_named_pipe_name" json:"workload_api_named_pipe_name" yaml:"workload_api_named_pipe_name"`
	RequirePQKEM             bool   `hcl:"require_pq_kem" json:"require_pq_kem" yaml:"require_pq_kem"`
}

func BuiltIn() catalog.BuiltIn {
	return builtin(New())
}

func builtin(p *Plugin) catalog.BuiltIn {
	return catalog.MakeBuiltIn(pluginName,
		upstreamauthorityv1.UpstreamAuthorityPluginServer(p),
		configv1.ConfigServiceServer(p),
	)
}

type Plugin struct {
	upstreamauthorityv1.UnsafeUpstreamAuthorityServer
	configv1.UnsafeConfigServer

	clk clock.Clock
	log hclog.Logger

	mtx         sync.RWMutex
	trustDomain spiffeid.TrustDomain
	config      *Configuration

	// Server's client. It uses an X509 source to fetch SVIDs from Workload API
	serverClient *serverClient

	pollMtx                sync.Mutex
	stopPolling            context.CancelFunc
	pollDone               <-chan struct{}
	currentPollSubscribers uint64

	bundleMtx     sync.RWMutex
	bundleVersion uint64
	currentBundle *plugintypes.Bundle
	// bundleUpdated is closed and replaced each time the bundle changes,
	// allowing subscribers to be notified immediately rather than waiting for
	// the internalPollFreq ticker.
	bundleUpdated chan struct{}
}

func New() *Plugin {
	return &Plugin{
		clk:           clock.New(),
		currentBundle: &plugintypes.Bundle{},
		bundleUpdated: make(chan struct{}),
	}
}

func (p *Plugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	newConfig, _, err := pluginconf.Build(req, buildConfig)
	if err != nil {
		return nil, err
	}

	p.mtx.Lock()
	defer p.mtx.Unlock()

	// Swap Running Config
	p.trustDomain, _ = spiffeid.TrustDomainFromString(req.CoreConfiguration.TrustDomain)
	p.config = newConfig

	// Create spire-server client
	serverAddr := fmt.Sprintf("%s:%s", p.config.ServerAddr, p.config.ServerPort)
	workloadAPIAddr, err := p.getWorkloadAPIAddr()
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "unable to set Workload API address: %v", err)
	}

	serverID, err := idutil.ServerID(p.trustDomain)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "unable to build server ID: %v", err)
	}

	if p.config.Experimental.RequirePQKEM {
		p.log.Warn("experimental.require_pq_kem is deprecated; use top-level require_pq_kem instead",
			telemetry.Alert, true,
			telemetry.AlertType, telemetry.DeprecatedConfigAlertType,
		)
	}

	tlsPolicy := tlspolicy.Policy{
		RequirePQKEM: p.config.RequirePQKEM || p.config.Experimental.RequirePQKEM,
	}

	tlspolicy.LogPolicy(tlsPolicy, p.log)

	p.serverClient = newServerClient(serverID, serverAddr, workloadAPIAddr, p.log, tlsPolicy)

	return &configv1.ConfigureResponse{}, nil
}

func (p *Plugin) Validate(_ context.Context, req *configv1.ValidateRequest) (*configv1.ValidateResponse, error) {
	_, notes, err := pluginconf.Build(req, buildConfig)

	return &configv1.ValidateResponse{
		Valid: err == nil,
		Notes: notes,
	}, nil
}

func (p *Plugin) SetLogger(log hclog.Logger) {
	p.log = log
}

func (p *Plugin) MintX509CAAndSubscribe(request *upstreamauthorityv1.MintX509CARequest, stream upstreamauthorityv1.UpstreamAuthority_MintX509CAAndSubscribeServer) error {
	err := p.subscribeToPolling(stream.Context())
	if err != nil {
		return err
	}
	defer p.unsubscribeToPolling()

	// TODO: downstream RPC is not returning authority metadata, like tainted bit
	// avoid using it for now in favor of a call to get bundle RPC
	certChain, _, err := p.serverClient.newDownstreamX509CA(stream.Context(), request.Csr, request.PreferredTtl)
	if err != nil {
		return status.Errorf(codes.Internal, "unable to request a new Downstream X509CA: %v", err)
	}

	serverBundle, err := p.serverClient.getBundle(stream.Context())
	if err != nil {
		return status.Errorf(codes.Internal, "failed to fetch bundle from upstream server: %v", err)
	}

	bundles, err := x509certificate.ToPluginFromAPIProtos(serverBundle.X509Authorities)
	if err != nil {
		return status.Errorf(codes.Internal, "failed to parse X.509 authorities: %v", err)
	}

	// Set X509 Authorities
	p.setBundleX509Authorities(bundles)

	x509CAChain, err := x509certificate.ToPluginFromCertificates(certChain)
	if err != nil {
		return status.Errorf(codes.Internal, "unable to form response X.509 CA chain: %v", err)
	}

	err = stream.Send(&upstreamauthorityv1.MintX509CAResponse{
		X509CaChain:       x509CAChain,
		UpstreamX509Roots: bundles,
	})
	if err != nil {
		p.log.Error("Cannot send X.509 CA chain and roots", "error", err)
		return err
	}

	return nil
}

func (p *Plugin) SubscribeToLocalBundle(req *upstreamauthorityv1.SubscribeToLocalBundleRequest, stream upstreamauthorityv1.UpstreamAuthority_SubscribeToLocalBundleServer) error {
	err := p.subscribeToPolling(stream.Context())
	if err != nil {
		return err
	}
	defer p.unsubscribeToPolling()

	serverBundle, err := p.serverClient.getBundle(stream.Context())
	if err != nil {
		return status.Errorf(codes.Internal, "failed to fetch bundle from upstream server: %v", err)
	}

	bundles, err := x509certificate.ToPluginFromAPIProtos(serverBundle.X509Authorities)
	if err != nil {
		return status.Errorf(codes.Internal, "failed to parse X.509 authorities: %v", err)
	}
	rootCAs := bundles

	var jwtKeys []*plugintypes.JWTKey
	for _, jwtKey := range serverBundle.JwtAuthorities {
		pluginKey, err := jwtkey.ToPluginFromAPIProto(jwtKey)
		if err != nil {
			return err
		}
		jwtKeys = append(jwtKeys, pluginKey)
	}

	witKeys, err := witkey.ToPluginFromAPIProtos(serverBundle.WitAuthorities)
	if err != nil {
		return err
	}

	err = stream.Send(&upstreamauthorityv1.SubscribeToLocalBundleResponse{
		UpstreamX509Roots: rootCAs,
		UpstreamJwtKeys:   jwtKeys,
		UpstreamWitKeys:   witKeys,
	})
	if err != nil {
		return err
	}

	p.setBundleX509Authorities(rootCAs)
	p.setBundleJWTAuthorities(jwtKeys)
	p.setBundleWITAuthorities(witKeys)

	ticker := p.clk.Ticker(internalPollFreq)
	defer ticker.Stop()
	for {
		// Capture the notification channel before reading the bundle.
		// If the bundle is updated after getBundleUpdateCh() returns but
		// before the select below, the old channel will already be closed
		// and the select will fire immediately rather than sleeping until
		// the next internalPollFreq tick.
		updateCh := p.getBundleUpdateCh()

		currentBundle := p.getBundle()
		newRootCAs := currentBundle.X509Authorities
		newJWTKeys := currentBundle.JwtAuthorities
		newWITKeys := currentBundle.WitAuthorities
		if !areProtosEqual(rootCAs, newRootCAs) || !areProtosEqual(jwtKeys, newJWTKeys) || !areProtosEqual(witKeys, newWITKeys) {
			err := stream.Send(&upstreamauthorityv1.SubscribeToLocalBundleResponse{
				UpstreamX509Roots: newRootCAs,
				UpstreamJwtKeys:   newJWTKeys,
				UpstreamWitKeys:   newWITKeys,
			})
			if err == nil {
				rootCAs = newRootCAs
				jwtKeys = newJWTKeys
				witKeys = newWITKeys
			}
		}
		select {
		case <-ticker.C:
		case <-updateCh:
		case <-stream.Context().Done():
			return nil
		}
	}
}

func (p *Plugin) PublishJWTKeyAndSubscribe(req *upstreamauthorityv1.PublishJWTKeyRequest, stream upstreamauthorityv1.UpstreamAuthority_PublishJWTKeyAndSubscribeServer) error {
	err := p.subscribeToPolling(stream.Context())
	if err != nil {
		return err
	}
	defer p.unsubscribeToPolling()

	jwtKey, err := jwtkey.ToAPIFromPluginProto(req.JwtKey)
	if err != nil {
		return status.Errorf(codes.Internal, "unable to parse JWTKey into api JWTKey: %v", err)
	}

	// Publish JWT authority
	resp, err := p.serverClient.publishJWTAuthority(stream.Context(), jwtKey)
	if err != nil {
		return err
	}

	var jwtKeys []*plugintypes.JWTKey
	for _, jwtKey := range resp {
		pluginKey, err := jwtkey.ToPluginFromAPIProto(jwtKey)
		if err != nil {
			return err
		}
		jwtKeys = append(jwtKeys, pluginKey)
	}

	// Set JWT authority
	p.setBundleJWTAuthorities(jwtKeys)

	err = stream.Send(&upstreamauthorityv1.PublishJWTKeyResponse{
		UpstreamJwtKeys: jwtKeys,
	})
	if err != nil {
		p.log.Error("Cannot send upstream JWT keys", "error", err)
		return err
	}
	return nil
}

func (p *Plugin) PublishWITKeyAndSubscribe(req *upstreamauthorityv1.PublishWITKeyRequest, stream upstreamauthorityv1.UpstreamAuthority_PublishWITKeyAndSubscribeServer) error {
	err := p.subscribeToPolling(stream.Context())
	if err != nil {
		return err
	}
	defer p.unsubscribeToPolling()

	witKey, err := witkey.ToAPIFromPluginProto(req.WitKey)
	if err != nil {
		return status.Errorf(codes.Internal, "unable to parse WITKey into api WITKey: %v", err)
	}

	resp, err := p.serverClient.publishWITAuthority(stream.Context(), witKey)
	if err != nil {
		return err
	}

	witKeys, err := witkey.ToPluginFromAPIProtos(resp)
	if err != nil {
		return err
	}

	p.setBundleWITAuthorities(witKeys)

	err = stream.Send(&upstreamauthorityv1.PublishWITKeyResponse{
		UpstreamWitKeys: witKeys,
	})
	if err != nil {
		p.log.Error("Cannot send upstream WIT keys", "error", err)
		return err
	}
	return nil
}

func (p *Plugin) pollBundleUpdates(ctx context.Context) {
	ticker := p.clk.Ticker(upstreamPollFreq)
	defer ticker.Stop()
	defer func() {
		p.serverClient.release()
		if ctx.Err() != nil {
			p.log.Debug("Poll bundle updates context done", "reason", ctx.Err())
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		preFetchCallVersion := p.getBundleVersion()
		resp, err := p.serverClient.getBundle(ctx)
		if err != nil {
			p.log.Warn("Failed to fetch bundle while polling", "error", err)
		} else {
			err := p.setBundleIfVersionMatches(resp, preFetchCallVersion)
			if err != nil {
				p.log.Warn("Failed to set bundle while polling", "error", err)
			}
		}

		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

// setBundleIfVersionMatches updates currentBundle only when bundleVersion
// still equals expectedVersion. This prevents a fetch that started before a
// local mutation (setBundle*Authorities) from overwriting the newer local
// state. bundleVersion is intentionally not incremented here; it is only
// incremented by the local-mutation helpers so that it remains a reliable
// guard against concurrent upstream fetches.
func (p *Plugin) setBundleIfVersionMatches(b *types.Bundle, expectedVersion uint64) error {
	p.bundleMtx.Lock()
	defer p.bundleMtx.Unlock()

	if p.bundleVersion == expectedVersion {
		currentBundle, err := bundle.ToPluginFromAPIProto(b)
		if err != nil {
			return err
		}
		p.currentBundle = currentBundle
		p.signalBundleUpdate()
	}

	return nil
}

func (p *Plugin) getBundle() *plugintypes.Bundle {
	p.bundleMtx.RLock()
	defer p.bundleMtx.RUnlock()
	return p.currentBundle
}

// getBundleUpdateCh returns the current bundle update notification channel.
// When the bundle is updated, this channel is closed and a new one is created.
func (p *Plugin) getBundleUpdateCh() <-chan struct{} {
	p.bundleMtx.RLock()
	defer p.bundleMtx.RUnlock()
	return p.bundleUpdated
}

// signalBundleUpdate closes the current bundleUpdated channel and replaces it
// with a new one, waking any goroutines waiting on the previous channel.
// Must be called with bundleMtx write lock held.
func (p *Plugin) signalBundleUpdate() {
	close(p.bundleUpdated)
	p.bundleUpdated = make(chan struct{})
}

func (p *Plugin) setBundleJWTAuthorities(keys []*plugintypes.JWTKey) {
	p.bundleMtx.Lock()
	defer p.bundleMtx.Unlock()
	p.currentBundle.JwtAuthorities = keys
	p.bundleVersion++
	p.signalBundleUpdate()
}

func (p *Plugin) setBundleWITAuthorities(keys []*plugintypes.WITKey) {
	p.bundleMtx.Lock()
	defer p.bundleMtx.Unlock()
	p.currentBundle.WitAuthorities = keys
	p.bundleVersion++
	p.signalBundleUpdate()
}

func (p *Plugin) setBundleX509Authorities(rootCAs []*plugintypes.X509Certificate) {
	p.bundleMtx.Lock()
	defer p.bundleMtx.Unlock()
	p.currentBundle.X509Authorities = rootCAs
	p.bundleVersion++
	p.signalBundleUpdate()
}

func (p *Plugin) getBundleVersion() uint64 {
	p.bundleMtx.RLock()
	defer p.bundleMtx.RUnlock()
	return p.bundleVersion
}

func (p *Plugin) subscribeToPolling(streamCtx context.Context) error {
	p.pollMtx.Lock()
	defer p.pollMtx.Unlock()
	if p.currentPollSubscribers == 0 {
		if err := p.startPolling(streamCtx); err != nil {
			return err
		}
	}
	p.currentPollSubscribers++
	return nil
}

func (p *Plugin) unsubscribeToPolling() {
	p.pollMtx.Lock()
	defer p.pollMtx.Unlock()
	p.currentPollSubscribers--
	if p.currentPollSubscribers == 0 {
		p.stopPolling()
		// Wait for the polling goroutine to fully exit so its deferred
		// release() call — which nils out bundleClient — cannot race with
		// a future startPolling call.
		<-p.pollDone
		p.pollDone = nil
	}
}

func (p *Plugin) startPolling(streamCtx context.Context) error {
	var pollCtx context.Context
	pollCtx, p.stopPolling = context.WithCancel(context.Background())

	if err := p.serverClient.start(streamCtx); err != nil {
		return err
	}

	done := make(chan struct{})
	p.pollDone = done
	go func() {
		defer close(done)
		p.pollBundleUpdates(pollCtx)
	}()
	return nil
}

func areProtosEqual[T proto.Message](a, b []T) bool {
	return slices.EqualFunc(a, b, func(x, y T) bool {
		return proto.Equal(x, y)
	})
}
