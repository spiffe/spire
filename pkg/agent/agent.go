package agent

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	_ "net/http/pprof" //nolint: gosec // import registers routes on DefaultServeMux
	"runtime"
	"sync"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	admin_api "github.com/spiffe/spire/pkg/agent/api"
	node_attestor "github.com/spiffe/spire/pkg/agent/attestor/node"
	workload_attestor "github.com/spiffe/spire/pkg/agent/attestor/workload"
	"github.com/spiffe/spire/pkg/agent/broker"
	"github.com/spiffe/spire/pkg/agent/catalog"
	"github.com/spiffe/spire/pkg/agent/endpoints"
	"github.com/spiffe/spire/pkg/agent/manager"
	"github.com/spiffe/spire/pkg/agent/manager/storecache"
	"github.com/spiffe/spire/pkg/agent/plugin/nodeattestor"
	"github.com/spiffe/spire/pkg/agent/storage"
	"github.com/spiffe/spire/pkg/agent/svid/store"
	"github.com/spiffe/spire/pkg/common/backoff"
	"github.com/spiffe/spire/pkg/common/diskutil"
	"github.com/spiffe/spire/pkg/common/errorutil"
	"github.com/spiffe/spire/pkg/common/health"
	"github.com/spiffe/spire/pkg/common/nodeutil"
	"github.com/spiffe/spire/pkg/common/profiling"
	"github.com/spiffe/spire/pkg/common/rotationutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/uptime"
	"github.com/spiffe/spire/pkg/common/util"
	"github.com/spiffe/spire/pkg/common/version"
	"github.com/spiffe/spire/pkg/common/x509util"
	_ "golang.org/x/net/trace" // registers handlers on the DefaultServeMux
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	bootstrapBackoffInterval         = 5 * time.Second
	bootstrapBackoffMaxElapsedTime   = 1 * time.Minute
	startHealthChecksTimeout         = 8 * time.Second
	rebootstrapBackoffMaxElapsedTime = 24 * time.Hour
	profilingServerShutdownTimeout   = 500 * time.Millisecond
)

type Agent struct {
	c       *Config
	started bool
}

// Run the agent
// This method initializes the agent, including its plugins,
// and then blocks on the main event loop.
func (a *Agent) Run(ctx context.Context) error {
	a.c.Log.WithFields(logrus.Fields{
		telemetry.DataDir: a.c.DataDir,
		telemetry.Version: version.Version(),
	}).Info("Starting agent")
	if err := diskutil.CreateDataDirectory(a.c.DataDir); err != nil {
		return err
	}

	sto, err := storage.Open(a.c.DataDir)
	if err != nil {
		return fmt.Errorf("failed to open storage: %w", err)
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	if a.c.ProfilingEnabled {
		stopProfiling := a.setupProfiling(ctx)
		defer stopProfiling()
	}

	// mgr is assigned by newManager well after the telemetry sinks are started, so
	// the callbacks below can run on exporter goroutines before that write lands.
	// An interface value is two words, making an unsynchronized read a data race
	// rather than just a torn nil check, so all reads from other goroutines go
	// through getManager.
	var (
		mgrMu sync.Mutex
		mgr   manager.Manager
	)
	getManager := func() manager.Manager {
		mgrMu.Lock()
		defer mgrMu.Unlock()
		return mgr
	}
	// Kept separate from newManager so the lock is only held for the assignment.
	// newManager retries Initialize for up to bootstrapBackoffMaxElapsedTime, or
	// rebootstrapBackoffMaxElapsedTime when rebootstrapping, and holding mgrMu
	// across that would stall every scrape for the same period.
	setManager := func(m manager.Manager) {
		mgrMu.Lock()
		defer mgrMu.Unlock()
		mgr = m
	}

	metrics, err := telemetry.NewMetrics(&telemetry.MetricsConfig{
		FileConfig:  a.c.Telemetry,
		Logger:      a.c.Log.WithField(telemetry.SubsystemName, telemetry.Telemetry),
		ServiceName: telemetry.SpireAgent,
		TrustDomain: a.c.TrustDomain.Name(),
		TLSPolicy:   a.c.TLSPolicy,
		GetX509SVID: func() (*x509svid.SVID, error) {
			mgr := getManager()
			if mgr == nil {
				return nil, errors.New("agent manager is not initialized")
			}

			credentials := mgr.GetCurrentCredentials()
			if len(credentials.SVID) == 0 {
				return nil, errors.New("no certificates found")
			}

			id, err := x509svid.IDFromCert(credentials.SVID[0])
			if err != nil {
				return nil, err
			}

			return &x509svid.SVID{
				ID:           id,
				Certificates: credentials.SVID,
				PrivateKey:   credentials.Key,
			}, nil
		},
		GetX509BundleAuthorities: func(td spiffeid.TrustDomain) ([]*x509.Certificate, error) {
			mgr := getManager()
			if mgr == nil {
				return nil, errors.New("agent manager is not initialized")
			}

			bundle := mgr.GetBundles()[td]
			if bundle == nil {
				return nil, fmt.Errorf("no bundle found for trust domain %q", td)
			}

			return bundle.X509Authorities(), nil
		},
	})
	if err != nil {
		return err
	}
	telemetry.EmitStarted(metrics, a.c.TrustDomain)
	uptime.ReportMetrics(ctx, metrics)

	cat, err := catalog.Load(ctx, catalog.Config{
		Log:           a.c.Log.WithField(telemetry.SubsystemName, telemetry.Catalog),
		Metrics:       metrics,
		TrustDomain:   a.c.TrustDomain,
		PluginConfigs: a.c.PluginConfigs,
	})
	if err != nil {
		return err
	}
	defer cat.Close()

	healthChecker := health.NewChecker(a.c.HealthChecks, a.c.Log)
	if err := healthChecker.AddCheck("agent", a); err != nil {
		return fmt.Errorf("failed adding healthcheck: %w", err)
	}

	taskRunner := util.NewTaskRunner(ctx, cancel)

	// Start the telemetry sinks before node attestation. Attestation can retry for
	// bootstrapBackoffMaxElapsedTime, or rebootstrapBackoffMaxElapsedTime when
	// rebootstrapping, and every return before StartTasks(tasks...) below would
	// otherwise leave the exporter unbound - so an agent that never attests
	// successfully exposes no metrics at all, including spire_agent_started,
	// spire_agent_uptime and the bootstrap gauges. This also gates the InMem sink's
	// signal handler, since MetricsImpl.ListenAndServe drives every sink runner.
	taskRunner.StartTasks(metrics.ListenAndServe)

	nodeAttestor := nodeattestor.JoinToken(a.c.Log, a.c.JoinToken)
	if a.c.JoinToken == "" {
		nodeAttestor = cat.GetNodeAttestor()
	}

	var as *node_attestor.AttestationResult

	readyForHealthChecks := make(chan struct{})
	go func() {
		a.startHealthChecks(readyForHealthChecks, taskRunner, healthChecker)
	}()

	a.c.TrustBundleSources.SetMetrics(metrics)
	err = a.c.TrustBundleSources.SetStorage(sto)
	if err != nil {
		return err
	}

	if a.c.RebootstrapMode != RebootstrapNever {
		_, reattestable, err := sto.LoadSVID()
		if err == nil && !reattestable {
			if a.c.RebootstrapMode == RebootstrapAlways {
				return errors.New("you have requested rebootstrap support but the NodeAttestor plugin or the spire server configuration is not allowing it")
			} else {
				a.c.Log.Warn("you have requested rebootstrap support but the NodeAttestor plugin or the spire server configuration is not allowing it. Disabling")
				a.c.RebootstrapMode = RebootstrapNever
			}
		}
	}

	attBackoffClock := clock.New()
	backoffTime := bootstrapBackoffMaxElapsedTime
	if a.c.RebootstrapMode != RebootstrapNever {
		backoffTime = rebootstrapBackoffMaxElapsedTime
	}
	attBackoff := backoff.NewBackoff(
		attBackoffClock,
		bootstrapBackoffInterval,
		backoff.WithMaxElapsedTime(backoffTime),
	)

	for {
		insecureBootstrap := false
		bootstrapTrustBundle, err := sto.LoadBundle()
		if errors.Is(err, storage.ErrNotCached) {
			bootstrapTrustBundle, insecureBootstrap, err = a.c.TrustBundleSources.GetBundle()
		}
		if err == nil {
			as, err = a.attest(ctx, sto, cat, metrics, nodeAttestor, bootstrapTrustBundle, insecureBootstrap)
			if err == nil {
				err = a.c.TrustBundleSources.SetSuccessIfRunning()
				if err != nil {
					return err
				}
				if a.c.RebootstrapMode != RebootstrapNever {
					_, reattestable, err := sto.LoadSVID()
					if err == nil && !reattestable {
						if a.c.RebootstrapMode == RebootstrapAlways {
							return errors.New("you have requested rebootstrap support but the NodeAttestor plugin or the spire server configuration is not allowing it")
						} else {
							a.c.Log.Warn("you have requested rebootstrap support but the NodeAttestor plugin or the spire server configuration is not allowing it. Disabling")
							a.c.RebootstrapMode = RebootstrapNever
						}
					}
				}
				break
			}

			if x509util.IsUnknownAuthorityError(err) {
				if uaErr := a.handleUnknownAuthority(sto); uaErr != nil {
					return uaErr
				}
			}

			if status.Code(err) == codes.PermissionDenied {
				return err
			}
		}

		nextDuration := attBackoff.NextBackOff()
		if nextDuration == backoff.Stop {
			return err
		}

		a.c.Log.WithFields(logrus.Fields{
			telemetry.Error:         err,
			telemetry.RetryInterval: nextDuration,
		}).Warn("Failed to retrieve attestation result")

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-attBackoffClock.After(nextDuration):
			continue
		}
	}

	svidStoreCache := a.newSVIDStoreCache(metrics)

	newMgr, err := a.newManager(ctx, sto, cat, metrics, as, svidStoreCache, nodeAttestor)
	if err != nil {
		return err
	}
	// Publish it; the telemetry callbacks may already be reading via getManager.
	// Reads below are on this goroutine and need no locking, as nothing else
	// writes mgr.
	setManager(newMgr)

	storeService := a.newSVIDStoreService(svidStoreCache, cat, metrics)
	workloadAttestor := workload_attestor.New(&workload_attestor.Config{
		Catalog: cat,
		Log:     a.c.Log.WithField(telemetry.SubsystemName, telemetry.WorkloadAttestor),
		Metrics: metrics,
	})

	tasks := []func(context.Context) error{
		mgr.Run,
		storeService.Run,
		catalog.ReconfigureTask(a.c.Log.WithField(telemetry.SubsystemName, "reconfigurer"), cat),
	}
	var apiReadyChannels []chan struct{}

	if a.c.BindAddress != nil {
		agentEndpoints := a.newEndpoints(metrics, mgr, workloadAttestor)
		listening := make(chan struct{})
		apiReadyChannels = append(apiReadyChannels, listening)
		go agentEndpoints.WaitForListening(listening)
		tasks = append(tasks, agentEndpoints.ListenAndServe)
	} else {
		a.c.Log.WithField("apis", "Workload and SDS APIs").Info("Skipping agent APIs because public endpoint is disabled")
	}

	if a.c.AdminBindAddress != nil {
		adminEndpoints := a.newAdminEndpoints(metrics, mgr, workloadAttestor, a.c.AuthorizedDelegates)
		tasks = append(tasks, adminEndpoints.ListenAndServe)
	}

	if len(a.c.Broker.BindAddresses) != 0 {
		brokerEndpoints, err := broker.New(&broker.Config{
			BindAddrs:        a.c.Broker.BindAddresses,
			Manager:          mgr,
			Log:              a.c.Log,
			Metrics:          metrics,
			Attestor:         workloadAttestor,
			Brokers:          a.c.Broker.Brokers,
			SVIDSource:       liveAgentSVIDSource{m: mgr},
			BundleSource:     mgr.GetX509Bundle(),
			TLSPolicy:        a.c.TLSPolicy,
			ReattestInterval: a.c.Broker.ReattestInterval,
			ReattestJitter:   a.c.Broker.ReattestJitter,
		})
		if err != nil {
			return fmt.Errorf("failed to create broker endpoints: %w", err)
		}
		listening := make(chan struct{})
		apiReadyChannels = append(apiReadyChannels, listening)
		go brokerEndpoints.WaitForListening(listening)
		tasks = append(tasks, brokerEndpoints.ListenAndServe)
	}

	go func() {
		for _, listening := range apiReadyChannels {
			<-listening
		}
		a.started = true
		close(readyForHealthChecks)
	}()

	if a.c.LogReopener != nil {
		tasks = append(tasks, a.c.LogReopener)
	}

	taskRunner.StartTasks(tasks...)
	err = taskRunner.Wait()
	if errors.Is(err, context.Canceled) || errorutil.IsSIGINTOrSIGTERMError(err) {
		err = nil
	}
	return err
}

func (a *Agent) setupProfiling(ctx context.Context) (stop func()) {
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(ctx)

	if runtime.MemProfileRate == 0 {
		a.c.Log.Warn("Memory profiles are disabled")
	}
	if a.c.ProfilingPort > 0 {
		grpc.EnableTracing = true

		server := http.Server{
			Addr:              fmt.Sprintf("localhost:%d", a.c.ProfilingPort),
			Handler:           http.DefaultServeMux,
			ReadHeaderTimeout: time.Second * 10,
		}

		// kick off a goroutine to serve the pprof endpoints and one to
		// gracefully shut down the server when profiling is being torn down
		wg.Go(func() {
			if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.c.Log.WithError(err).Warn("Unable to serve profiling server")
			}
		})
		wg.Go(func() {
			<-ctx.Done()
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), profilingServerShutdownTimeout)
			defer shutdownCancel()
			if err := server.Shutdown(shutdownCtx); err != nil {
				a.c.Log.WithError(err).Warn("Unable to cleanly shut down profiling server")
			}
		})
	}
	if a.c.ProfilingFreq > 0 {
		c := &profiling.Config{
			Tag:                    "agent",
			Frequency:              a.c.ProfilingFreq,
			DebugLevel:             0,
			RunGCBeforeHeapProfile: true,
			Profiles:               a.c.ProfilingNames,
		}
		wg.Go(func() {
			if err := profiling.Run(ctx, c); err != nil {
				a.c.Log.WithError(err).Warn("Failed to run profiling")
			}
		})
	}

	return func() {
		cancel()
		wg.Wait()
	}
}

// handleUnknownAuthority runs when attestation fails because the trust bundle
// and the server don't agree. Once the rebootstrap delay has passed it drops
// the stored bundle so the next attempt bootstraps again.
func (a *Agent) handleUnknownAuthority(sto storage.Storage) error {
	if a.c.TrustBundleSources.IsBootstrap() {
		a.c.Log.Info("Trust Bundle and Server don't agree, bootstrapping again")
		return nil
	}
	if a.c.RebootstrapMode == RebootstrapNever {
		return nil
	}
	startTime, err := a.c.TrustBundleSources.GetStartTime()
	if err != nil {
		return err
	}
	seconds := time.Since(startTime)
	if seconds < a.c.RebootstrapDelay {
		a.c.Log.WithFields(logrus.Fields{
			"time_left": a.c.RebootstrapDelay - seconds,
		}).Info("Trust Bundle and Server don't agree, ignoring for now")
		return nil
	}
	a.c.Log.WithFields(logrus.Fields{
		telemetry.Alert:          true,
		telemetry.AlertType:      telemetry.AgentIdentityAlertType,
		telemetry.AlertCondition: telemetry.RebootstrapAlertCondition,
	}).Warn("Trust Bundle and Server don't agree, rebootstrapping")
	return sto.StoreBundle(nil)
}

func (a *Agent) attest(ctx context.Context, sto storage.Storage, cat catalog.Catalog, metrics telemetry.Metrics, na nodeattestor.NodeAttestor, bootstrapTrustBundle []*x509.Certificate, insecureBootstrap bool) (*node_attestor.AttestationResult, error) {
	config := node_attestor.Config{
		Catalog:              cat,
		Metrics:              metrics,
		JoinToken:            a.c.JoinToken,
		TrustDomain:          a.c.TrustDomain,
		BootstrapTrustBundle: bootstrapTrustBundle,
		InsecureBootstrap:    insecureBootstrap,
		Storage:              sto,
		Log:                  a.c.Log.WithField(telemetry.SubsystemName, telemetry.Attestor),
		ServerAddress:        a.c.ServerAddress,
		NodeAttestor:         na,
		SVIDKeyType:          a.c.SVIDKeyType,
		TLSPolicy:            a.c.TLSPolicy,
		LoadBalancingConfig:  a.c.ServerLoadBalancingConfig,
	}
	return node_attestor.New(&config).Attest(ctx)
}

func (a *Agent) newManager(ctx context.Context, sto storage.Storage, cat catalog.Catalog, metrics telemetry.Metrics, as *node_attestor.AttestationResult, cache *storecache.Cache, na nodeattestor.NodeAttestor) (manager.Manager, error) {
	if !as.Reattestable && cat.GetKeyManager().Name() == "memory" {
		a.c.Log.Warn("Node attestation is not reattestable and the 'memory' key manager is in use; if the agent process is restarted, it will be unable to obtain a new SVID and will need to be manually evicted to be able to re-attest.")
	}

	config := &manager.Config{
		SVID:                            as.SVID,
		SVIDKey:                         as.Key,
		Bundle:                          as.Bundle,
		Reattestable:                    as.Reattestable,
		Catalog:                         cat,
		TrustDomain:                     a.c.TrustDomain,
		ServerAddr:                      a.c.ServerAddress,
		Log:                             a.c.Log.WithField(telemetry.SubsystemName, telemetry.Manager),
		Metrics:                         metrics,
		SVIDKeyType:                     a.c.SVIDKeyType,
		WorkloadKeyType:                 a.c.WorkloadKeyType,
		Storage:                         sto,
		TrustBundleSources:              a.c.TrustBundleSources,
		RebootstrapMode:                 a.c.RebootstrapMode,
		RebootstrapDelay:                a.c.RebootstrapDelay,
		SyncInterval:                    a.c.SyncInterval,
		SyncRetryBackoff:                a.c.SyncRetryBackoff,
		X509SVIDCacheMaxSize:            a.c.X509SVIDCacheMaxSize,
		JWTSVIDCacheMaxSize:             a.c.JWTSVIDCacheMaxSize,
		AllowedJWTSVIDSigningAlgorithms: a.c.AllowedJWTSVIDSigningAlgorithms,
		WITSVIDCacheMaxSize:             a.c.WITSVIDCacheMaxSize,
		EnableWITSVIDs:                  a.c.EnableWITSVIDs,
		SVIDStoreCache:                  cache,
		NodeAttestor:                    na,
		RotationStrategy:                rotationutil.NewRotationStrategy(a.c.AvailabilityTarget),
		TLSPolicy:                       a.c.TLSPolicy,
		LoadBalancingConfig:             a.c.ServerLoadBalancingConfig,
	}

	mgr := manager.New(config)
	initBackoffClock := clock.New()
	backoffTime := bootstrapBackoffMaxElapsedTime
	if a.c.RebootstrapMode != RebootstrapNever {
		backoffTime = rebootstrapBackoffMaxElapsedTime
	}
	initBackoff := backoff.NewBackoff(
		initBackoffClock,
		bootstrapBackoffInterval,
		backoff.WithMaxElapsedTime(backoffTime),
	)

	for {
		err := mgr.Initialize(ctx)
		if err == nil {
			err = a.c.TrustBundleSources.SetSuccessIfRunning()
			if err != nil {
				return nil, err
			}
			return mgr, nil
		}
		if x509util.IsUnknownAuthorityError(err) && a.c.RebootstrapMode != RebootstrapNever {
			startTime, err := a.c.TrustBundleSources.GetStartTime()
			if err != nil {
				return nil, err
			}
			seconds := time.Since(startTime)
			if seconds < a.c.RebootstrapDelay {
				a.c.Log.WithFields(logrus.Fields{
					"time_left": a.c.RebootstrapDelay - seconds,
				}).Info("Trust Bundle and Server don't agree, ignoring for now")
			} else {
				a.c.Log.Info("Trust Bundle and Server don't agree, rebootstrapping")
				err = a.c.TrustBundleSources.SetForceRebootstrap()
				if err != nil {
					return nil, err
				}
				return nil, errors.New("Agent needs to rebootstrap. shutting down")
			}
		}

		if nodeutil.ShouldAgentReattest(err) || nodeutil.ShouldAgentShutdown(err) {
			return nil, err
		}

		nextDuration := initBackoff.NextBackOff()
		if nextDuration == backoff.Stop {
			return nil, err
		}

		a.c.Log.WithFields(logrus.Fields{
			telemetry.Error:         err,
			telemetry.RetryInterval: nextDuration,
		}).Warn("Failed to initialize manager")

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-initBackoffClock.After(nextDuration):
			continue
		}
	}
}

func (a *Agent) newSVIDStoreCache(metrics telemetry.Metrics) *storecache.Cache {
	config := &storecache.Config{
		Log:         a.c.Log.WithField(telemetry.SubsystemName, "svid_store_cache"),
		TrustDomain: a.c.TrustDomain,
		Metrics:     metrics,
	}

	return storecache.New(config)
}

func (a *Agent) newSVIDStoreService(cache *storecache.Cache, cat catalog.Catalog, metrics telemetry.Metrics) *store.SVIDStoreService {
	config := &store.Config{
		Log:         a.c.Log.WithField(telemetry.SubsystemName, "svid_store_service"),
		TrustDomain: a.c.TrustDomain,
		Cache:       cache,
		Catalog:     cat,
		Metrics:     metrics,
	}

	return store.New(config)
}

func (a *Agent) newEndpoints(metrics telemetry.Metrics, mgr manager.Manager, attestor workload_attestor.Attestor) endpoints.Server {
	return endpoints.New(endpoints.Config{
		BindAddr:                        a.c.BindAddress,
		Attestor:                        attestor,
		Manager:                         mgr,
		Log:                             a.c.Log.WithField(telemetry.SubsystemName, telemetry.Endpoints),
		Metrics:                         metrics,
		DefaultSVIDName:                 a.c.DefaultSVIDName,
		DefaultBundleName:               a.c.DefaultBundleName,
		DefaultAllBundlesName:           a.c.DefaultAllBundlesName,
		DisableSPIFFECertValidation:     a.c.DisableSPIFFECertValidation,
		AllowUnauthenticatedVerifiers:   a.c.AllowUnauthenticatedVerifiers,
		AllowedForeignJWTClaims:         a.c.AllowedForeignJWTClaims,
		AllowedJWTSVIDSigningAlgorithms: a.c.AllowedJWTSVIDSigningAlgorithms,
		LogSelectors:                    a.c.LogSelectors,
		TrustDomain:                     a.c.TrustDomain,
		AllowPIDFDUIDGIDMismatch:        a.c.AllowPIDFDUIDGIDMismatch,
		DisableWorkloadAPI:              a.c.DisableWorkloadAPI,
		DisableSDSAPI:                   a.c.DisableSDSAPI,
		WorkloadAPIRateLimit:            a.c.WorkloadAPIRateLimit,
	})
}

func (a *Agent) newAdminEndpoints(metrics telemetry.Metrics, mgr manager.Manager, attestor workload_attestor.Attestor, authorizedDelegates []string) admin_api.Server {
	config := &admin_api.Config{
		BindAddr:            a.c.AdminBindAddress,
		Manager:             mgr,
		Log:                 a.c.Log,
		RootLog:             a.c.Log,
		Metrics:             metrics,
		TrustDomain:         a.c.TrustDomain,
		Uptime:              uptime.Uptime,
		Attestor:            attestor,
		AuthorizedDelegates: authorizedDelegates,
	}

	return admin_api.New(config)
}

// CheckHealth is used as a top-level health check for the agent.
func (a *Agent) CheckHealth() health.State {
	if a.c.BindAddress == nil {
		return health.State{
			Started: &a.started,
			Ready:   a.started,
			Live:    true,
		}
	}

	err := a.checkWorkloadAPI()

	// Both liveness and readiness checks are done by
	// agents ability to create new Workload API client
	// for the X509SVID service.
	// TODO: Better live check for agent.
	return health.State{
		Started: &a.started,
		Ready:   err == nil,
		Live:    (!a.started || err == nil),
		ReadyDetails: agentHealthDetails{
			WorkloadAPIErr: errString(false, err),
		},
		LiveDetails: agentHealthDetails{
			WorkloadAPIErr: errString(!a.started, err),
		},
	}
}

func (a *Agent) checkWorkloadAPI() error {
	clientOption, err := util.GetWorkloadAPIClientOption(a.c.BindAddress)
	if err != nil {
		a.c.Log.WithError(err).Error("Failed to get Workload API client options for health check")
		return err
	}

	_, err = workloadapi.FetchX509Bundles(context.TODO(), clientOption)
	if status.Code(err) == codes.Unavailable {
		// Only an unavailable status fails the health check.
		return errors.New("workload api is unavailable")
	}
	return nil
}

type agentHealthDetails struct {
	WorkloadAPIErr string `json:"make_new_x509_err,omitempty"`
}

// liveAgentSVIDSource adapts the agent manager into an x509svid.Source that
// always reflects the manager's currently rotated agent SVID. Without this,
// passing the bootstrap AttestationResult directly would freeze the listener
// on the bootstrap cert until it expires.
type liveAgentSVIDSource struct {
	m manager.Manager
}

func (s liveAgentSVIDSource) GetX509SVID() (*x509svid.SVID, error) {
	state := s.m.GetCurrentCredentials()
	id, err := x509svid.IDFromCert(state.SVID[0])
	if err != nil {
		return nil, err
	}
	return &x509svid.SVID{
		ID:           id,
		Certificates: state.SVID,
		PrivateKey:   state.Key,
	}, nil
}

func errString(suppress bool, err error) string {
	if suppress {
		return ""
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func (a *Agent) startHealthChecks(readyForHealthChecks chan struct{}, taskRunner *util.TaskRunner, healthChecker health.ServableChecker) {
	select {
	case <-readyForHealthChecks:
		// Endpoints are ready for health checks, proceed with health checks.
	case <-time.After(startHealthChecksTimeout):
		// Timeout waiting for endpoints to start listening.
	}
	taskRunner.StartTasks(healthChecker.ListenAndServe)
}
