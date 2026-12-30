package manager

import (
	"crypto/x509"
	"sync"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/go-jose/go-jose/v4"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/agent/catalog"
	managerCache "github.com/spiffe/spire/pkg/agent/manager/cache"
	"github.com/spiffe/spire/pkg/agent/manager/storecache"
	"github.com/spiffe/spire/pkg/agent/plugin/keymanager"
	"github.com/spiffe/spire/pkg/agent/plugin/nodeattestor"
	"github.com/spiffe/spire/pkg/agent/storage"
	"github.com/spiffe/spire/pkg/agent/svid"
	"github.com/spiffe/spire/pkg/agent/trustbundlesources"
	"github.com/spiffe/spire/pkg/agent/workloadkey"
	"github.com/spiffe/spire/pkg/common/rotationutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/tlspolicy"
)

// SyncRetryBackoffConfig configures the exponential backoff applied between
// failed synchronizations with the server. The backoff always starts at the
// sync interval; unset fields fall back to values derived from it.
type SyncRetryBackoffConfig struct {
	// MaxInterval is the upper limit of the interval between retries.
	// Defaults to 48 times the sync interval, capped at 8 minutes.
	MaxInterval time.Duration

	// Multiplier is the factor the interval is multiplied by after each
	// failure. Defaults to 1.5.
	Multiplier *float64

	// Jitter is the fraction of the interval the interval is randomized by.
	// Defaults to 0.10.
	Jitter *float64
}

// EffectiveSyncRetryMaxInterval returns the maximum interval the
// synchronization retry backoff uses for the given sync interval and
// configuration, after the default of the unset field is applied.
func EffectiveSyncRetryMaxInterval(syncInterval time.Duration, c *SyncRetryBackoffConfig) time.Duration {
	if c != nil && c.MaxInterval > 0 {
		return c.MaxInterval
	}
	// upper limit of backoff is 8 mins
	return min(synchronizeMaxInterval, synchronizeMaxIntervalMultiple*syncInterval)
}

// Config holds a cache manager configuration
type Config struct {
	// Agent SVID and key resulting from successful attestation.
	SVID                 []*x509.Certificate
	SVIDKey              keymanager.Key
	Bundle               *managerCache.Bundle
	Reattestable         bool
	Catalog              catalog.Catalog
	TrustDomain          spiffeid.TrustDomain
	Log                  logrus.FieldLogger
	Metrics              telemetry.Metrics
	ServerAddr           string
	Storage              storage.Storage
	TrustBundleSources   trustbundlesources.Bundle
	RebootstrapMode      string
	RebootstrapDelay     time.Duration
	SVIDKeyType          keymanager.KeyType
	WorkloadKeyType      workloadkey.KeyType
	SyncInterval         time.Duration
	SyncRetryBackoff     *SyncRetryBackoffConfig
	RotationInterval     time.Duration
	SVIDStoreCache       *storecache.Cache
	X509SVIDCacheMaxSize int
	JWTSVIDCacheMaxSize  int

	// AllowedJWTSVIDSigningAlgorithms is the set of signature algorithms
	// accepted when parsing JWT-SVIDs received from the server. If empty,
	// all signature algorithms supported by SPIRE are accepted.
	AllowedJWTSVIDSigningAlgorithms []jose.SignatureAlgorithm
	WITSVIDCacheMaxSize             int
	EnableWITSVIDs                  bool
	DisableLRUCache                 bool
	NodeAttestor                    nodeattestor.NodeAttestor
	RotationStrategy                *rotationutil.RotationStrategy
	TLSPolicy                       tlspolicy.Policy

	// LoadBalancingConfig is an optional, opaque payload used as the
	// loadBalancingConfig field of the gRPC service config.
	LoadBalancingConfig string

	// Clk is the clock the manager will use to get time
	Clk clock.Clock
}

// New creates a cache manager based on c's configuration
func New(c *Config) Manager {
	return newManager(c)
}

func newManager(c *Config) *manager {
	if c.SyncInterval == 0 {
		c.SyncInterval = DefaultSyncInterval
	}

	if c.RotationInterval == 0 {
		c.RotationInterval = svid.DefaultRotatorInterval
	}

	if c.Clk == nil {
		c.Clk = clock.New()
	}

	logger := c.Log.WithField(telemetry.SubsystemName, telemetry.CacheManager)
	x509Cache := managerCache.NewX509LRUCache(managerCache.X509LRUCacheConfig{
		Log:              logger,
		TrustDomain:      c.TrustDomain,
		Bundle:           c.Bundle,
		Metrics:          c.Metrics,
		SvidCacheMaxSize: c.X509SVIDCacheMaxSize,
		Clk:              c.Clk,
	})

	var witCache *managerCache.WITLRUCache
	if c.EnableWITSVIDs {
		witCache = managerCache.NewWITLRUCache(managerCache.WITLRUCacheConfig{
			Log:              logger,
			TrustDomain:      c.TrustDomain,
			Bundle:           c.Bundle,
			Metrics:          c.Metrics,
			SvidCacheMaxSize: c.WITSVIDCacheMaxSize,
			Clk:              c.Clk,
		})
	}

	jwtCache := managerCache.NewJWTSVIDCache(logger, c.Metrics, c.JWTSVIDCacheMaxSize, c.AllowedJWTSVIDSigningAlgorithms)

	bundleCache := managerCache.NewBundleCache(c.TrustDomain, c.Bundle)

	rotCfg := &svid.RotatorConfig{
		SVIDKeyManager:   keymanager.ForSVID(c.Catalog.GetKeyManager(), c.SVIDKeyType),
		Log:              c.Log,
		Metrics:          c.Metrics,
		SVID:             c.SVID,
		SVIDKey:          c.SVIDKey,
		BundleStream:     bundleCache.SubscribeToBundleChanges(),
		ServerAddr:       c.ServerAddr,
		TrustDomain:      c.TrustDomain,
		Interval:         c.RotationInterval,
		Clk:              c.Clk,
		NodeAttestor:     c.NodeAttestor,
		Reattestable:     c.Reattestable,
		RotationStrategy: c.RotationStrategy,
		TLSPolicy:        c.TLSPolicy,

		LoadBalancingConfig: c.LoadBalancingConfig,
	}
	svidRotator, client := svid.NewRotator(rotCfg)

	m := &manager{
		bundleCache:    bundleCache,
		x509Cache:      x509Cache,
		witCache:       witCache,
		jwtCache:       jwtCache,
		c:              c,
		mtx:            new(sync.RWMutex),
		svid:           svidRotator,
		storage:        c.Storage,
		client:         client,
		clk:            c.Clk,
		svidStoreCache: c.SVIDStoreCache,

		processedTaintedX509Authorities: make(map[string]struct{}),
		processedTaintedJWTAuthorities:  make(map[string]struct{}),
	}

	return m
}
