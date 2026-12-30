package rotator

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/common/health"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/util"
	"github.com/spiffe/spire/pkg/server/ca/manager"
)

const (
	rotateInterval          = 10 * time.Second
	pruneBundleInterval     = 6 * time.Hour
	pruneCAJournalsInterval = 8 * time.Hour
)

type CAManager interface {
	NotifyBundleLoaded(ctx context.Context) error
	ProcessBundleUpdates(ctx context.Context)

	GetCurrentX509CASlot() manager.Slot
	GetNextX509CASlot() manager.Slot

	PrepareX509CA(ctx context.Context) error
	ActivateX509CA(ctx context.Context)
	RotateX509CA(ctx context.Context) error

	GetCurrentJWTKeySlot() manager.Slot
	GetNextJWTKeySlot() manager.Slot

	PrepareJWTKey(ctx context.Context) error
	ActivateJWTKey(ctx context.Context)
	RotateJWTKey(ctx context.Context)

	GetCurrentWITKeySlot() manager.Slot
	GetNextWITKeySlot() manager.Slot

	PrepareWITKey(ctx context.Context) error
	ActivateWITKey(ctx context.Context)
	RotateWITKey(ctx context.Context)

	SubscribeToLocalBundle(ctx context.Context) error

	PruneBundle(ctx context.Context) error
	PruneCAJournals(ctx context.Context) error
}

type Config struct {
	Manager       CAManager
	Log           logrus.FieldLogger
	Clock         clock.Clock
	HealthChecker health.Checker
}

type Rotator struct {
	c                       Config
	x509CARenewalFor        time.Time
	x509CARenewalRetryDelay time.Duration
	x509CARenewalRetryAt    time.Time
	x509CAFallbackFor       time.Time

	// For keeping track of number of failed rotations since the last fully
	// successful rotation cycle.
	failedRotationNum uint64
}

func NewRotator(c Config) *Rotator {
	if c.Clock == nil {
		c.Clock = clock.New()
	}

	m := &Rotator{
		c: c,
	}

	_ = c.HealthChecker.AddCheck("server.ca.rotator", &caSyncHealth{m: m})

	return m
}

func (r *Rotator) Initialize(ctx context.Context) error {
	x509CAErr, jwtKeyErr, witKeyErr := r.rotate(ctx)

	// Failures are logged by rotate and Run() will keep retrying. Only fail
	// startup for an authority that failed and has no usable current value to
	// serve with. Disabled JWT and WIT profiles never return an error.
	x509CA := r.c.Manager.GetCurrentX509CASlot()
	switch {
	case x509CAErr != nil && (x509CA.IsEmpty() || !x509CA.NotAfter().After(r.c.Clock.Now())):
		return x509CAErr
	case jwtKeyErr != nil && r.c.Manager.GetCurrentJWTKeySlot().IsEmpty():
		return jwtKeyErr
	case witKeyErr != nil && r.c.Manager.GetCurrentWITKeySlot().IsEmpty():
		return witKeyErr
	}
	return nil
}

func (r *Rotator) Run(ctx context.Context) error {
	if err := r.c.Manager.NotifyBundleLoaded(ctx); err != nil {
		return err
	}

	err := util.RunTasks(ctx,
		func(ctx context.Context) error {
			return r.rotateEvery(ctx, rotateInterval)
		},
		func(ctx context.Context) error {
			return r.c.Manager.SubscribeToLocalBundle(ctx)
		},
		func(ctx context.Context) error {
			return r.pruneBundleEvery(ctx, pruneBundleInterval)
		},
		func(ctx context.Context) error {
			return r.pruneCAJournalsEvery(ctx, pruneCAJournalsInterval)
		},
		func(ctx context.Context) error {
			// notifyOnBundleUpdate does not fail but rather logs any errors
			// encountered while notifying
			r.c.Manager.ProcessBundleUpdates(ctx)
			return nil
		},
	)
	if errors.Is(err, context.Canceled) {
		err = nil
	}
	return err
}

func (r *Rotator) rotateEvery(ctx context.Context, interval time.Duration) error {
	ticker := r.c.Clock.Ticker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// rotate() errors are logged by rotate() and shouldn't cause the
			// manager run task to bail so ignore them here. The errors
			// returned by rotate are used by Initialize and the unit tests.
			_, _, _ = r.rotate(ctx)
		case <-ctx.Done():
			return nil
		}
	}
}

func (r *Rotator) rotate(ctx context.Context) (x509CAErr, jwtKeyErr, witKeyErr error) {
	x509CAErr = r.rotateX509CA(ctx)
	if x509CAErr != nil {
		r.rotationFailureLog(x509CAErr).Error("Unable to rotate X509 CA")
		if r.c.Manager.GetCurrentX509CASlot().IsEmpty() {
			// Preparation of the X509 CA failed, and there is no active X509
			// authority. We will be unable to store the JWT authority, so we
			// don't try to rotate the JWT key in this case.
			return x509CAErr, nil, nil
		}
	}

	jwtKeyErr = r.rotateJWTKey(ctx)
	if jwtKeyErr != nil {
		r.rotationFailureLog(jwtKeyErr).Error("Unable to rotate JWT key")
	}

	witKeyErr = r.rotateWITKey(ctx)
	if witKeyErr != nil {
		r.rotationFailureLog(witKeyErr).Error("Unable to rotate WIT key")
	}

	if x509CAErr == nil && jwtKeyErr == nil && witKeyErr == nil {
		// All keys are rotated at this time, so we can reset any failed
		// rotation count.
		atomic.StoreUint64(&r.failedRotationNum, 0)
	}

	return x509CAErr, jwtKeyErr, witKeyErr
}

func (r *Rotator) rotateJWTKey(ctx context.Context) error {
	now := r.c.Clock.Now()

	currentJWTKey := r.c.Manager.GetCurrentJWTKeySlot()
	// if there is no current keypair set, generate one
	if currentJWTKey.IsEmpty() {
		if err := r.c.Manager.PrepareJWTKey(ctx); err != nil {
			return err
		}
		r.c.Manager.ActivateJWTKey(ctx)
	}

	// if there is no next keypair set and the current is within the
	// preparation threshold, generate one.
	if r.c.Manager.GetNextJWTKeySlot().IsEmpty() && currentJWTKey.ShouldPrepareNext(now) {
		if err := r.c.Manager.PrepareJWTKey(ctx); err != nil {
			return err
		}
	}

	if currentJWTKey.ShouldActivateNext(now) {
		r.c.Manager.RotateJWTKey(ctx)
	}

	return nil
}

func (r *Rotator) rotateWITKey(ctx context.Context) error {
	now := r.c.Clock.Now()

	currentWITKey := r.c.Manager.GetCurrentWITKeySlot()
	// if there is no current keypair set, generate one
	if currentWITKey.IsEmpty() {
		if err := r.c.Manager.PrepareWITKey(ctx); err != nil {
			return err
		}
		r.c.Manager.ActivateWITKey(ctx)
	}

	// if there is no next keypair set and the current is within the
	// preparation threshold, generate one.
	if r.c.Manager.GetNextWITKeySlot().IsEmpty() && currentWITKey.ShouldPrepareNext(now) {
		if err := r.c.Manager.PrepareWITKey(ctx); err != nil {
			return err
		}
	}

	if currentWITKey.ShouldActivateNext(now) {
		r.c.Manager.RotateWITKey(ctx)
	}

	return nil
}

func (r *Rotator) rotateX509CA(ctx context.Context) error {
	now := r.c.Clock.Now()

	currentX509CA := r.c.Manager.GetCurrentX509CASlot()
	// if there is no current keypair set, generate one
	if currentX509CA.IsEmpty() {
		if err := r.c.Manager.PrepareX509CA(ctx); err != nil {
			return err
		}
		r.c.Manager.ActivateX509CA(ctx)
	}
	if !r.x509CARenewalFor.Equal(currentX509CA.NotAfter()) {
		r.x509CARenewalFor = currentX509CA.NotAfter()
		r.x509CARenewalRetryDelay = 0
		r.x509CARenewalRetryAt = time.Time{}
	}

	// if there is no next keypair set and the current is within the
	// preparation threshold, generate one.
	if r.c.Manager.GetNextX509CASlot().IsEmpty() && currentX509CA.ShouldPrepareNext(now) {
		if err := r.prepareNextX509CA(ctx, currentX509CA); err != nil {
			return err
		}
	}

	if currentX509CA.ShouldActivateNext(now) {
		nextX509CA := r.c.Manager.GetNextX509CASlot()
		if nextX509CA.NotAfter().After(currentX509CA.NotAfter()) {
			r.x509CARenewalFor = nextX509CA.NotAfter()
			r.x509CARenewalRetryDelay = 0
			r.x509CARenewalRetryAt = time.Time{}
			return r.c.Manager.RotateX509CA(ctx)
		}

		if now.Before(r.x509CARenewalRetryAt) {
			return nil
		}

		if err := r.prepareNextX509CA(ctx, currentX509CA); err != nil {
			return err
		}
		nextX509CA = r.c.Manager.GetNextX509CASlot()
		if nextX509CA.NotAfter().After(currentX509CA.NotAfter()) {
			r.x509CARenewalFor = nextX509CA.NotAfter()
			r.x509CARenewalRetryDelay = 0
			r.x509CARenewalRetryAt = time.Time{}
			return r.c.Manager.RotateX509CA(ctx)
		}

		// The prepared CA does not extend the current one, so the current CA
		// keeps serving.
		r.activateCurrentX509CA(ctx, currentX509CA)

		if r.x509CARenewalRetryDelay == 0 {
			r.x509CARenewalRetryDelay = x509CARenewalRetryDelay(now, currentX509CA.NotAfter())
		}
		r.x509CARenewalRetryAt = now.Add(r.x509CARenewalRetryDelay)
	}

	return nil
}

func (r *Rotator) prepareNextX509CA(ctx context.Context, current manager.Slot) error {
	err := r.c.Manager.PrepareX509CA(ctx)
	if err != nil {
		r.activateCurrentX509CA(ctx, current)
	}
	return err
}

// activateCurrentX509CA activates the current CA (once per CA expiry) when it
// is inside its activation window and no next CA is taking over. The manager
// does not activate a CA loaded from the journal in that window, since it
// expects the next CA to take over, so without this the server could not issue
// while the current CA is still valid.
func (r *Rotator) activateCurrentX509CA(ctx context.Context, current manager.Slot) {
	now := r.c.Clock.Now()
	if current.ShouldActivateNext(now) && current.NotAfter().After(now) &&
		!r.x509CAFallbackFor.Equal(current.NotAfter()) {
		r.x509CAFallbackFor = current.NotAfter()
		r.c.Manager.ActivateX509CA(ctx)
	}
}

func x509CARenewalRetryDelay(now, expiration time.Time) time.Duration {
	return max(expiration.Sub(now)/2, rotateInterval)
}

func (r *Rotator) pruneBundleEvery(ctx context.Context, interval time.Duration) error {
	ticker := r.c.Clock.Ticker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := r.c.Manager.PruneBundle(ctx); err != nil {
				r.c.Log.WithError(err).Error("Could not prune CA certificates")
			}
		case <-ctx.Done():
			return nil
		}
	}
}

func (r *Rotator) pruneCAJournalsEvery(ctx context.Context, interval time.Duration) error {
	ticker := r.c.Clock.Ticker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := r.c.Manager.PruneCAJournals(ctx); err != nil {
				r.c.Log.WithError(err).Error("Could not prune CA journals")
			}
		case <-ctx.Done():
			return nil
		}
	}
}

// rotationFailureLog counts a failed rotation and returns the entry to log it
// with. Once failures exceed the threshold that makes the rotator unhealthy,
// the entry is marked as a ca alert so operators can alert on persistent
// rotation failures without paging on a single one.
func (r *Rotator) rotationFailureLog(err error) logrus.FieldLogger {
	failures := atomic.AddUint64(&r.failedRotationNum, 1)
	log := r.c.Log.WithError(err)
	if failures > failedRotationThreshold {
		log = log.WithFields(logrus.Fields{
			telemetry.Alert:          true,
			telemetry.AlertType:      telemetry.CAAlertType,
			telemetry.AlertCondition: telemetry.RotationFailedAlertCondition,
			telemetry.Failures:       failures,
		})
	}
	return log
}

func (r *Rotator) failedRotationResult() uint64 {
	return atomic.LoadUint64(&r.failedRotationNum)
}
