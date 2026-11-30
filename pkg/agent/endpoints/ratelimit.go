package endpoints

import (
	"crypto/sha256"
	"io"
	"slices"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/agent/endpoints/sdsv3"
	"github.com/spiffe/spire/pkg/agent/endpoints/workload"
	"github.com/spiffe/spire/pkg/common/ratelimit"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/telemetry/agent/workloadapi"
	"github.com/spiffe/spire/pkg/common/util"
	workloadx509v1 "github.com/spiffe/spire/proto/private/agent/workloadx509/v1"
	"github.com/spiffe/spire/proto/spire/common"
	"golang.org/x/time/rate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// perCallerRateLimiterOpts holds options for creating per-caller rate limiters.
// Exposed for testing (e.g., clock injection).
var perCallerRateLimiterOpts []ratelimit.Option

// perCallerRateLimiter wraps a ratelimit.PerKeyLimiter to provide a simple
// Allow(key) API for rate limiting by caller identity.
type perCallerRateLimiter struct {
	inner *ratelimit.PerKeyLimiter
}

func newPerCallerRateLimiter(limit int) *perCallerRateLimiter {
	return &perCallerRateLimiter{
		inner: ratelimit.NewPerKeyLimiter(func() ratelimit.Limiter {
			return rate.NewLimiter(rate.Limit(limit), limit)
		}, perCallerRateLimiterOpts...),
	}
}

// Allow reports whether 1 event may happen at the current time for the given key.
func (l *perCallerRateLimiter) Allow(key string) bool {
	limiter := l.inner.GetLimiter(key)
	return limiter.AllowN(l.inner.Now(), 1)
}

// selectorSetKey builds a collision-resistant key from a selector set by
// hashing the sorted type/value pairs with SHA-256. Hashing keeps the map key a
// fixed, small size regardless of how many selectors the caller has. Selectors
// are sorted for stability, and a nul byte is written after each item to avoid
// ambiguity between adjacent items. The raw digest is returned as a string;
// it's only ever used as a map key, so it does not need to be printable. Empty
// input returns "<unattested>".
func selectorSetKey(selectors []*common.Selector) string {
	if len(selectors) == 0 {
		return "<unattested>"
	}
	sorted := slices.Clone(selectors)
	util.SortSelectors(sorted)

	h := sha256.New()
	for _, s := range sorted {
		_, _ = io.WriteString(h, s.Type)
		h.Write([]byte{0})
		_, _ = io.WriteString(h, s.Value)
		h.Write([]byte{0})
	}
	return string(h.Sum(nil))
}

// WorkloadRateLimiter enforces per-selector-set rate limiting on Workload API
// methods. It is called from the handler after workload attestation, once the
// caller's attested selectors are known.
type WorkloadRateLimiter struct {
	limiters map[string]*perCallerRateLimiter
	metrics  telemetry.Metrics
}

// RateLimit checks whether the request for fullMethod should be allowed given
// the caller's attested selectors. The selector set is treated as a single key,
// so all workloads with the same selector set share one token bucket. Callers
// with no selectors share an "<unattested>" bucket. Methods without a
// configured limit pass through.
func (r *WorkloadRateLimiter) RateLimit(fullMethod string, selectors []*common.Selector) error {
	limiter, ok := r.limiters[fullMethod]
	if !ok {
		return nil
	}
	key := selectorSetKey(selectors)
	if !limiter.Allow(key) {
		workloadapi.IncrRateLimitExceededCounter(r.metrics, fullMethod)
		return status.Errorf(codes.Unavailable, "rate limit exceeded for %s", fullMethod)
	}
	return nil
}

// NewWorkloadRateLimiter creates a rate limiter from the given config. Methods
// with a zero limit are omitted from the limiters map and pass through at
// RateLimit time; if no methods are configured the result is effectively a
// no-op for every call.
func NewWorkloadRateLimiter(cfg WorkloadAPIRateLimitConfig, log logrus.FieldLogger, metrics telemetry.Metrics) *WorkloadRateLimiter {
	type methodLimit struct {
		method string
		limit  int
	}

	methods := []methodLimit{
		{workloadx509v1.WorkloadX509_IssueX509SVID_FullMethodName, cfg.IssueX509SVID},
		{workload.MethodFetchX509SVID, cfg.FetchX509SVID},
		{workload.MethodFetchJWTSVID, cfg.FetchJWTSVID},
		{workload.MethodFetchX509Bundles, cfg.FetchX509Bundles},
		{workload.MethodFetchJWTBundles, cfg.FetchJWTBundles},
		{workload.MethodFetchWITSVID, cfg.FetchWITSVID},
		{workload.MethodFetchWITBundles, cfg.FetchWITBundles},
		{sdsv3.MethodStreamSecrets, cfg.StreamSecrets},
		{sdsv3.MethodFetchSecrets, cfg.FetchSecrets},
	}

	limiters := make(map[string]*perCallerRateLimiter)
	for _, ml := range methods {
		if ml.limit > 0 {
			limiters[ml.method] = newPerCallerRateLimiter(ml.limit)
			log.WithFields(logrus.Fields{
				telemetry.Method: ml.method,
				telemetry.Limit:  ml.limit,
			}).Info("Workload API/SDS rate limiting enabled")
		}
	}

	return &WorkloadRateLimiter{
		limiters: limiters,
		metrics:  metrics,
	}
}
