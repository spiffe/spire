package manager

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/agent/client"
	"github.com/spiffe/spire/pkg/agent/manager/cache"
	"github.com/spiffe/spire/pkg/agent/manager/storecache"
	"github.com/spiffe/spire/pkg/agent/storage"
	"github.com/spiffe/spire/pkg/agent/svid"
	"github.com/spiffe/spire/pkg/common/backoff"
	"github.com/spiffe/spire/pkg/common/errorutil"
	"github.com/spiffe/spire/pkg/common/jwtsvid"
	"github.com/spiffe/spire/pkg/common/nodeutil"
	"github.com/spiffe/spire/pkg/common/observer"
	"github.com/spiffe/spire/pkg/common/rotationutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/util"
	"github.com/spiffe/spire/pkg/common/version"
	"github.com/spiffe/spire/pkg/common/x509util"
	"github.com/spiffe/spire/pkg/server/api/limits"
	"github.com/spiffe/spire/proto/spire/common"
)

const (
	maxSVIDSyncInterval = 4 * time.Minute
	// for sync interval of 5 sec this will result in max of 4 mins of backoff
	synchronizeMaxIntervalMultiple = 48
	// for larger sync interval set max interval as 8 mins
	synchronizeMaxInterval = 8 * time.Minute
)

// DefaultSyncInterval is the interval between synchronizations with the server
// used when none is configured. It is also the interval used between retries of
// the initial sync.
const DefaultSyncInterval = 5 * time.Second

// ErrWITSVIDsDisabled is returned by WIT-SVID related operations when the
// manager was not configured to enable WIT-SVIDs.
var ErrWITSVIDsDisabled = errors.New("WIT-SVIDs are not enabled")

// Manager provides cache management functionalities for agents.
type Manager interface {
	// Initialize initializes the manager.
	Initialize(ctx context.Context) error

	// Run runs the manager. It will block until the context is cancelled.
	Run(ctx context.Context) error

	// SubscribeToX509CacheChanges returns a Subscriber on which cache entry updates are sent
	// for a particular set of selectors.
	SubscribeToX509CacheChanges(ctx context.Context, key cache.Selectors) (cache.Subscriber[cache.X509WorkloadUpdate], error)

	// SubscribeToWITCacheChanges returns a Subscriber on which cache entry updates are sent
	// for a particular set of selectors. It fails with ErrWITSVIDsDisabled if WIT-SVIDs are
	// not enabled.
	SubscribeToWITCacheChanges(ctx context.Context, key cache.Selectors) (cache.Subscriber[cache.WITWorkloadUpdate], error)

	// SubscribeToEntryAndBundleChanges returns a Subscriber on which the
	// registration entries matching a particular set of selectors are sent,
	// along with the bundles they rely on. Updates are sent each time selectors,
	// federation relationships or bundles are changed.
	// The first update is available as soon as the method returns. Unlike
	// SubscribeToX509CacheChanges, it does not cause X509-SVIDs to be minted
	// for the matching entries.
	SubscribeToEntryAndBundleChanges(key cache.Selectors) cache.Subscriber[cache.EntriesAndBundlesUpdate]

	// SubscribeToSVIDChanges returns a new observer.Stream on which svid.State instances are received
	// each time an SVID rotation finishes.
	SubscribeToSVIDChanges() observer.Stream

	// SubscribeToBundleChanges returns a new bundle stream on which
	// map[string][]*x509.Certificate instances are received each time the
	// bundle changes.
	SubscribeToBundleChanges() *cache.BundleStream

	// GetRotationMtx returns a mutex that locks in SVIDs rotations
	GetRotationMtx() *sync.RWMutex

	// GetCurrentCredentials returns the current SVID and key
	GetCurrentCredentials() svid.State

	// SetRotationFinishedHook sets a hook that will be called when a rotation finished
	SetRotationFinishedHook(func())

	// MatchingRegistrationEntries returns all the cached registration entries whose
	// selectors are a subset of the passed selectors.
	MatchingRegistrationEntries(selectors []*common.Selector) []*common.RegistrationEntry

	// FetchWorkloadUpdates gets the latest workload update for the selectors
	FetchWorkloadUpdate(selectors []*common.Selector) *cache.X509WorkloadUpdate

	// FetchEntriesAndBundles gets the registration entries matching the
	// selectors, along with the bundles they rely on. Unlike
	// FetchWorkloadUpdate, it does not depend on X509-SVIDs having been minted
	// for the matching entries.
	FetchEntriesAndBundles(selectors []*common.Selector) *cache.EntriesAndBundlesUpdate

	// FetchJWTSVID returns a JWT SVID for the specified SPIFFEID and audience. If there
	// is no JWT cached, the manager will get one signed upstream.
	FetchJWTSVID(ctx context.Context, entry *common.RegistrationEntry, audience []string) (*client.JWTSVID, error)

	// CountX509SVIDs returns the amount of X509 SVIDs on memory
	CountX509SVIDs() int

	// CountJWTSVIDs returns the amount of JWT SVIDs on memory
	CountJWTSVIDs() int

	// CountSVIDStoreX509SVIDs returns the amount of x509 SVIDs on SVIDStore in-memory cache
	CountSVIDStoreX509SVIDs() int

	// GetLastSync returns the last successful rotation timestamp
	GetLastSync() time.Time

	// GetBundle get latest cached bundle
	GetBundle() *cache.Bundle

	// GetBundles gets the latest cached bundles for all trust domains.
	GetBundles() map[spiffeid.TrustDomain]*cache.Bundle

	// GetX509Bundle returns an X509 bundle source
	GetX509Bundle() x509bundle.Source
}

type manager struct {
	c *Config

	// Fields protected by mtx mutex.
	mtx *sync.RWMutex
	// Serializes SVID signings with each other and with cache entry updates
	updateSVIDMu sync.RWMutex

	bundleCache *cache.BundleCache
	x509Cache   *cache.X509SVIDLRUCache
	// witCache is nil unless WIT-SVIDs are enabled
	witCache *cache.WITLRUCache
	jwtCache *cache.JWTSVIDCache
	svid     svid.Rotator

	storage storage.Storage

	// synchronizeBackoff calculator for fetch interval, backing off if error is returned on
	// fetch attempt
	synchronizeBackoff backoff.BackOff
	// X509 and WIT SVID minting use independent retry schedules so failures in
	// the optional WIT profile do not delay X509-SVID issuance.
	x509SVIDSyncBackoff backoff.BackOff
	witSVIDSyncBackoff  backoff.BackOff
	// csrSizeLimitedBackoff backs off the number of csrs if error is returned on fetch svid attempt
	csrSizeLimitedBackoff backoff.SizeLimitedBackOff
	// witSizeLimitedBackoff backs off the number of WIT-SVIDs requested at once if an error
	// is returned on a fetch attempt
	witSizeLimitedBackoff backoff.SizeLimitedBackOff

	client client.Client

	clk clock.Clock

	// Saves last success sync
	lastSync time.Time

	// Time of the first failed synchronization of the current streak, zero
	// when the last synchronization succeeded. Only used by the synchronizer.
	firstSyncFailure time.Time

	// Cache for 'storable' SVIDs
	svidStoreCache *storecache.Cache

	// These two maps hold onto the synced entries and bundles. They are used
	// to do efficient revision-based syncing and are updated with any changes
	// during each sync event. They are also used as the inputs to update the
	// cache.
	syncedEntries map[string]*common.RegistrationEntry
	syncedBundles map[string]*common.Bundle

	// processedTaintedX509Authorities holds all the already processed tainted X.509 Authorities
	// to prevent processing them again.
	processedTaintedX509Authorities map[string]struct{}

	// processedTaintedJWTAuthorities holds all the already processed tainted JWT Authorities
	// to prevent processing them again.
	processedTaintedJWTAuthorities map[string]struct{}
}

func newSynchronizeBackoff(clk clock.Clock, syncInterval time.Duration, c *SyncRetryBackoffConfig) backoff.BackOff {
	maxInterval := EffectiveSyncRetryMaxInterval(syncInterval, c)

	var opts []backoff.Options
	if c != nil {
		if c.Multiplier != nil {
			opts = append(opts, backoff.WithMultiplier(*c.Multiplier))
		}
		if c.Jitter != nil {
			opts = append(opts, backoff.WithRandomizationFactor(*c.Jitter))
		}
	}

	return backoff.NewBackoff(clk, syncInterval, append(opts, backoff.WithMaxInterval(maxInterval))...)
}

func (m *manager) Initialize(ctx context.Context) error {
	m.storeSVID(m.svid.State().SVID, m.svid.State().Reattestable)
	m.storeBundle(m.bundleCache.Bundle())

	m.synchronizeBackoff = newSynchronizeBackoff(m.clk, m.c.SyncInterval, m.c.SyncRetryBackoff)
	m.x509SVIDSyncBackoff = backoff.NewBackoff(m.clk, cache.SVIDSyncInterval, backoff.WithMaxInterval(maxSVIDSyncInterval))
	if m.witCache != nil {
		m.witSVIDSyncBackoff = backoff.NewBackoff(m.clk, cache.SVIDSyncInterval, backoff.WithMaxInterval(maxSVIDSyncInterval))
	}
	m.csrSizeLimitedBackoff = backoff.NewSizeLimitedBackOff(limits.SignLimitPerIP)
	m.witSizeLimitedBackoff = backoff.NewSizeLimitedBackOff(limits.SignLimitPerIP)
	m.syncedEntries = make(map[string]*common.RegistrationEntry)
	m.syncedBundles = make(map[string]*common.Bundle)

	// Post agent status with version information to the server
	if err := m.client.PostStatus(ctx, version.Version()); err != nil {
		// Log the error but don't fail initialization - the server may not support this yet
		m.c.Log.WithField(telemetry.AgentVersion, version.Version()).WithError(err).Error("Failed to post agent status")
	}

	err := m.synchronize(ctx)
	if err == nil && m.witCache != nil {
		// WIT-SVIDs are optional. Attempt the initial mint so they are available
		// immediately, but leave failures to the independent WIT retry loop.
		if witErr := m.syncWITSVIDs(ctx); witErr != nil {
			m.c.Log.WithError(witErr).Error("WIT-SVID sync failed")
		}
	}
	if nodeutil.ShouldAgentReattest(err) {
		m.alertLog(telemetry.ReattestationRequiredAlertCondition).WithError(err).Error("Agent needs to re-attest: removing SVID and shutting down")
		m.deleteSVID()
	}
	if nodeutil.ShouldAgentShutdown(err) {
		m.alertLog(telemetry.AgentBannedAlertCondition).WithError(err).Error("Agent is banned: removing SVID and shutting down")
		m.deleteSVID()
	}
	return err
}

func (m *manager) Run(ctx context.Context) error {
	defer m.client.Release()

	for {
		tasks := []func(context.Context) error{
			m.runSynchronizer,
			m.runSyncX509SVIDs,
			m.runSVIDObserver,
			m.runBundleObserver,
			m.svid.Run,
		}
		if m.witCache != nil {
			tasks = append(tasks, m.runSyncWITSVIDs)
		}
		err := util.RunTasks(ctx, tasks...)

		switch {
		case err == nil || errors.Is(err, context.Canceled) || errorutil.IsSIGINTOrSIGTERMError(err):
			m.c.Log.Info("Cache manager stopped")
			return nil
		case nodeutil.ShouldAgentReattest(err):
			m.c.Log.WithError(err).Warn("Agent needs to re-attest; will attempt to re-attest")
			reattestError := m.svid.Reattest(ctx)
			if reattestError != nil {
				m.alertLog(telemetry.ReattestationFailedAlertCondition).WithError(reattestError).Error("Agent failed re-attestation; removing SVID and shutting down")
				m.deleteSVID()
				return err
			}
		case nodeutil.ShouldAgentShutdown(err):
			m.alertLog(telemetry.AgentBannedAlertCondition).WithError(err).Warn("Agent is banned: removing SVID and shutting down")
			m.deleteSVID()
			return err
		default:
			m.c.Log.WithError(err).Error("Cache manager crashed")
			return err
		}
	}
}

func (m *manager) SubscribeToX509CacheChanges(ctx context.Context, selectors cache.Selectors) (cache.Subscriber[cache.X509WorkloadUpdate], error) {
	return m.x509Cache.SubscribeToWorkloadUpdates(ctx, selectors)
}

func (m *manager) SubscribeToWITCacheChanges(ctx context.Context, selectors cache.Selectors) (cache.Subscriber[cache.WITWorkloadUpdate], error) {
	if m.witCache == nil {
		return nil, ErrWITSVIDsDisabled
	}
	return m.witCache.SubscribeToWorkloadUpdates(ctx, selectors)
}

func (m *manager) SubscribeToEntryAndBundleChanges(selectors cache.Selectors) cache.Subscriber[cache.EntriesAndBundlesUpdate] {
	return m.x509Cache.SubscribeToEntryAndBundleUpdates(selectors)
}

func (m *manager) SubscribeToSVIDChanges() observer.Stream {
	return m.svid.Subscribe()
}

func (m *manager) SubscribeToBundleChanges() *cache.BundleStream {
	return m.bundleCache.SubscribeToBundleChanges()
}

func (m *manager) GetRotationMtx() *sync.RWMutex {
	return m.svid.GetRotationMtx()
}

func (m *manager) GetCurrentCredentials() svid.State {
	return m.svid.State()
}

func (m *manager) SetRotationFinishedHook(f func()) {
	m.svid.SetRotationFinishedHook(f)
}

func (m *manager) MatchingRegistrationEntries(selectors []*common.Selector) []*common.RegistrationEntry {
	return m.x509Cache.MatchingRegistrationEntries(selectors)
}

func (m *manager) CountX509SVIDs() int {
	return m.x509Cache.CountSVIDs()
}

func (m *manager) CountJWTSVIDs() int {
	return m.jwtCache.CountJWTSVIDs()
}

func (m *manager) CountSVIDStoreX509SVIDs() int {
	return m.svidStoreCache.CountX509SVIDs()
}

// FetchWorkloadUpdates gets the latest workload update for the selectors
func (m *manager) FetchWorkloadUpdate(selectors []*common.Selector) *cache.X509WorkloadUpdate {
	return m.x509Cache.FetchWorkloadUpdate(selectors)
}

func (m *manager) FetchEntriesAndBundles(selectors []*common.Selector) *cache.EntriesAndBundlesUpdate {
	return m.x509Cache.FetchEntriesAndBundles(selectors)
}

func (m *manager) FetchJWTSVID(ctx context.Context, entry *common.RegistrationEntry, audience []string) (*client.JWTSVID, error) {
	spiffeID, err := spiffeid.FromString(entry.SpiffeId)
	if err != nil {
		return nil, fmt.Errorf("invalid SPIFFE ID: %w", err)
	}

	// When the entry opts into a JTI claim, every request must yield a fresh token,
	// so the JWT-SVID cache is bypassed.
	bypassCache := entry.GetAdditionalAttributes().GetJwtSvidIncludeJti()

	now := m.clk.Now()
	var cachedSVID *client.JWTSVID
	var ok bool
	if !bypassCache {
		cachedSVID, ok = m.jwtCache.GetJWTSVID(spiffeID, audience)
		if ok && !m.c.RotationStrategy.JWTSVIDExpiresSoon(cachedSVID, now) {
			return cachedSVID, nil
		}
	}

	// Determine if an unexpired JWT-SVID exists in the cache to pass
	// to NewJWTSVID method. If this is true, we'll fall back to the
	// cache hit more quickly rather than wait longer for the Server
	isCacheHit := ok && !rotationutil.JWTSVIDExpired(cachedSVID, now)

	newSVID, svidSPIFFEID, err := m.client.NewJWTSVID(ctx, entry.EntryId, audience, isCacheHit)
	// The server that issued the SVID may have a different view of the
	// registration entry than the server the entry was synced from (e.g. when
	// an entry update has not propagated to all servers yet). In that case the
	// server can sign a JWT-SVID for a SPIFFE ID other than the one the
	// workload is authorized for, so validate it before returning or caching
	// it. See the equivalent X.509-SVID validation in fetchX509SVIDs.
	if err == nil {
		err = validateJWTSVIDForEntry(newSVID, svidSPIFFEID, spiffeID)
	}
	switch {
	case err == nil:
	case cachedSVID == nil:
		return nil, err
	case rotationutil.JWTSVIDExpired(cachedSVID, now):
		return nil, fmt.Errorf("unable to renew JWT for %q (err=%w)", spiffeID, err)
	default:
		m.c.Log.WithError(err).WithField(telemetry.SPIFFEID, spiffeID).Warn("Unable to renew JWT; returning cached copy")
		return cachedSVID, nil
	}

	if !bypassCache {
		m.jwtCache.SetJWTSVID(spiffeID, audience, newSVID)
	}
	return newSVID, nil
}

// validateJWTSVIDForEntry ensures that a JWT-SVID returned by the server was
// issued for the expected SPIFFE ID. It checks both the SPIFFE ID the server
// reports in the response and the subject claim in the signed token.
func validateJWTSVIDForEntry(svid *client.JWTSVID, reportedID, expectedID spiffeid.ID) error {
	if reportedID.String() != expectedID.String() {
		return fmt.Errorf("JWT-SVID issued for unexpected SPIFFE ID %q; expected %q", reportedID, expectedID)
	}

	subject, err := jwtsvid.GetTokenSubject(svid.Token)
	if err != nil {
		return fmt.Errorf("failed to parse JWT-SVID: %w", err)
	}
	if subject != expectedID.String() {
		return fmt.Errorf("JWT-SVID subject %q does not match expected SPIFFE ID %q", subject, expectedID)
	}
	return nil
}

func (m *manager) runSynchronizer(ctx context.Context) error {
	syncInterval := min(m.synchronizeBackoff.NextBackOff(), DefaultSyncInterval)
	for {
		select {
		case <-m.clk.After(syncInterval):
		case <-ctx.Done():
			return nil
		}

		err := m.synchronize(ctx)
		if err == nil {
			err = m.c.TrustBundleSources.SetSuccessIfRunning()
			if err != nil {
				return err
			}
		}
		switch {
		case x509util.IsUnknownAuthorityError(err):
			if m.c.RebootstrapMode == "never" {
				m.c.Log.WithError(err).Info("Synchronize failed, non-recoverable error")
				return fmt.Errorf("failed to sync with SPIRE Server: %w", err)
			}
			startTime, err := m.c.TrustBundleSources.GetStartTime()
			if err != nil {
				return err
			}
			seconds := time.Since(startTime)
			if seconds < m.c.RebootstrapDelay {
				m.c.Log.WithField("time_left", m.c.RebootstrapDelay-seconds).Info("Trust Bundle and Server don't agree, ignoring for now")
			} else {
				m.alertLog(telemetry.RebootstrapAlertCondition).Warn("Trust Bundle and Server don't agree, rebootstrapping")
				err = m.c.TrustBundleSources.SetForceRebootstrap()
				if err != nil {
					return err
				}
				return errors.New("shutting down for rebootstrapping")
			}
			m.synchronizeBackoff.Reset()
			syncInterval = m.synchronizeBackoff.NextBackOff()
			syncInterval = min(syncInterval, DefaultSyncInterval)
			continue
		case err != nil && nodeutil.ShouldAgentReattest(err):
			fallthrough
		case nodeutil.ShouldAgentShutdown(err):
			m.c.Log.WithError(err).Error("Synchronize failed")
			return err
		case err != nil:
			m.syncFailureLog().WithError(err).Error("Synchronize failed")
			// Increase sync interval and wait for next synchronization
			syncInterval = m.synchronizeBackoff.NextBackOff()
		default:
			m.firstSyncFailure = time.Time{}
			m.synchronizeBackoff.Reset()
			syncInterval = m.synchronizeBackoff.NextBackOff()

			// Clamp the sync interval to the default value when the agent doesn't have any SVIDs cached
			// AND the previous sync request succeeded
			if m.x509Cache.CountSVIDs() == 0 {
				syncInterval = min(syncInterval, DefaultSyncInterval)
			}
		}
	}
}

func (m *manager) runSyncX509SVIDs(ctx context.Context) error {
	for {
		select {
		case <-m.clk.After(m.x509SVIDSyncBackoff.NextBackOff()):
		case <-ctx.Done():
			return nil
		}

		err := m.syncX509SVIDs(ctx)
		switch {
		case err != nil:
			// Just log the error and wait for next synchronization
			m.c.Log.WithError(err).Error("SVID sync failed")
		default:
			m.x509SVIDSyncBackoff.Reset()
		}
	}
}

func (m *manager) runSyncWITSVIDs(ctx context.Context) error {
	for {
		select {
		case <-m.clk.After(m.witSVIDSyncBackoff.NextBackOff()):
		case <-ctx.Done():
			return nil
		}

		err := m.syncWITSVIDs(ctx)
		switch {
		case err != nil:
			// Just log the error and wait for next synchronization
			m.c.Log.WithError(err).Error("WIT-SVID sync failed")
		default:
			m.witSVIDSyncBackoff.Reset()
		}
	}
}

func (m *manager) setLastSync() {
	m.mtx.Lock()
	defer m.mtx.Unlock()

	m.lastSync = m.clk.Now()
}

func (m *manager) GetLastSync() time.Time {
	m.mtx.RLock()
	defer m.mtx.RUnlock()

	return m.lastSync
}

func (m *manager) GetBundle() *cache.Bundle {
	return m.bundleCache.Bundle()
}

func (m *manager) GetBundles() map[spiffeid.TrustDomain]*cache.Bundle {
	return m.bundleCache.Bundles()
}

func (m *manager) GetX509Bundle() x509bundle.Source {
	return m.bundleCache
}

func (m *manager) runSVIDObserver(ctx context.Context) error {
	svidStream := m.SubscribeToSVIDChanges()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-svidStream.Changes():
			s := svidStream.Next().(svid.State)
			m.storeSVID(s.SVID, s.Reattestable)
		}
	}
}

func (m *manager) runBundleObserver(ctx context.Context) error {
	bundleStream := m.SubscribeToBundleChanges()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-bundleStream.Changes():
			b := bundleStream.Next()
			m.storeBundle(b[m.c.TrustDomain])
		}
	}
}

func (m *manager) storeSVID(svidChain []*x509.Certificate, reattestable bool) {
	if err := m.storage.StoreSVID(svidChain, reattestable); err != nil {
		m.c.Log.WithError(err).Warn("Could not store SVID")
	}
}

func (m *manager) storeBundle(bundle *spiffebundle.Bundle) {
	var rootCAs []*x509.Certificate
	if bundle != nil {
		rootCAs = bundle.X509Authorities()
	}
	if err := m.storage.StoreBundle(rootCAs); err != nil {
		m.c.Log.WithError(err).Error("Could not store bundle")
	}
}

func (m *manager) deleteSVID() {
	if err := m.storage.DeleteSVID(); err != nil {
		m.c.Log.WithError(err).Error("Failed to remove SVID")
	}
}

// alertLog returns a logger that marks the record as an agent identity alert
// for the given condition.
func (m *manager) alertLog(condition string) logrus.FieldLogger {
	return m.c.Log.WithFields(logrus.Fields{
		telemetry.Alert:          true,
		telemetry.AlertType:      telemetry.AgentIdentityAlertType,
		telemetry.AlertCondition: condition,
	})
}

// syncFailureLog returns the logger for a failed synchronization. Once
// synchronizations have been failing for the maximum sync retry interval,
// counted from the first failure of the current streak, the failure is marked
// as an alert, so that a single failed sync during a server restart or network
// blip stays a plain error.
func (m *manager) syncFailureLog() logrus.FieldLogger {
	now := m.clk.Now()
	if m.firstSyncFailure.IsZero() {
		m.firstSyncFailure = now
	}
	if now.Sub(m.firstSyncFailure) < EffectiveSyncRetryMaxInterval(m.c.SyncInterval, m.c.SyncRetryBackoff) {
		return m.c.Log
	}
	fields := logrus.Fields{
		telemetry.Alert:     true,
		telemetry.AlertType: telemetry.SynchronizeAlertType,
	}
	if lastSync := m.GetLastSync(); !lastSync.IsZero() {
		fields[telemetry.LastSync] = lastSync.UTC().Format(time.RFC3339)
	}
	return m.c.Log.WithFields(fields)
}
