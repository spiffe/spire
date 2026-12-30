package rotator

import (
	"context"
	"crypto/x509/pkix"
	"errors"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/common/health"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/server/ca"
	"github.com/spiffe/spire/pkg/server/ca/manager"
	"github.com/spiffe/spire/pkg/server/credtemplate"
	"github.com/spiffe/spire/pkg/server/credvalidator"
	"github.com/spiffe/spire/pkg/server/plugin/keymanager"
	"github.com/spiffe/spire/proto/private/server/journal"
	"github.com/spiffe/spire/test/clock"
	"github.com/spiffe/spire/test/fakes/fakedatastore"
	"github.com/spiffe/spire/test/fakes/fakehealthchecker"
	"github.com/spiffe/spire/test/fakes/fakemetrics"
	"github.com/spiffe/spire/test/fakes/fakeservercatalog"
	"github.com/spiffe/spire/test/fakes/fakeserverkeymanager"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewRotator(t *testing.T) {
	fakeHealthChecker := fakehealthchecker.New()
	rotator := NewRotator(Config{
		Manager:       &fakeCAManager{},
		HealthChecker: fakeHealthChecker,
	})

	require.NotNil(t, rotator)
	require.NotNil(t, rotator.c)
	require.NotNil(t, rotator.c.Clock)
}

func TestHealthChecks(t *testing.T) {
	test := setupTest(t)

	expectStateMap := map[string]health.State{
		"server.ca.rotator": {
			Live:         true,
			Ready:        true,
			ReadyDetails: managerHealthDetails{},
			LiveDetails:  managerHealthDetails{},
		},
	}
	require.Equal(t, expectStateMap, test.healthChecker.RunChecks())

	// update failed rotations to force healthcheck to fail
	test.rotator.failedRotationNum = failedRotationThreshold + 1
	expectStateMap = map[string]health.State{
		"server.ca.rotator": {
			Live:  false,
			Ready: false,
			ReadyDetails: managerHealthDetails{
				RotationErr: "rotations exceed the threshold number of failures",
			},
			LiveDetails: managerHealthDetails{
				RotationErr: "rotations exceed the threshold number of failures",
			},
		},
	}
	require.Equal(t, expectStateMap, test.healthChecker.RunChecks())
}

func TestHealthCheckRecoversAfterSuccessfulRotation(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)

	healthy := map[string]health.State{
		"server.ca.rotator": {
			Live:         true,
			Ready:        true,
			ReadyDetails: managerHealthDetails{},
			LiveDetails:  managerHealthDetails{},
		},
	}
	unhealthy := map[string]health.State{
		"server.ca.rotator": {
			Live:  false,
			Ready: false,
			ReadyDetails: managerHealthDetails{
				RotationErr: "rotations exceed the threshold number of failures",
			},
			LiveDetails: managerHealthDetails{
				RotationErr: "rotations exceed the threshold number of failures",
			},
		},
	}

	// Move past the preparation mark so every authority attempts to prepare
	// its next slot.
	test.clock.Add(time.Minute + time.Second)

	// Only the JWT key fails to rotate. The X509 CA and WIT key keep
	// succeeding, which must not clear the failure count.
	test.fakeCAManager.prepareJWTKeyErr = errors.New("oh no")
	for range failedRotationThreshold + 1 {
		require.EqualError(t, test.rotator.rotate(ctx), "oh no")
	}
	require.Equal(t, uint64(failedRotationThreshold+1), test.rotator.failedRotationResult())
	require.Equal(t, unhealthy, test.healthChecker.RunChecks())

	test.fakeCAManager.prepareJWTKeyErr = nil
	require.NoError(t, test.rotator.rotate(ctx))

	require.Zero(t, test.rotator.failedRotationResult())
	require.Equal(t, healthy, test.healthChecker.RunChecks())
}

func TestRotationFailureAlert(t *testing.T) {
	for _, tt := range []struct {
		name    string
		message string
		setErr  func(m *fakeCAManager, err error)
	}{
		{
			name:    "X509 CA",
			message: "Unable to rotate X509 CA",
			setErr:  func(m *fakeCAManager, err error) { m.prepareX509CAErr = err },
		},
		{
			name:    "JWT key",
			message: "Unable to rotate JWT key",
			setErr:  func(m *fakeCAManager, err error) { m.prepareJWTKeyErr = err },
		},
		{
			name:    "WIT key",
			message: "Unable to rotate WIT key",
			setErr:  func(m *fakeCAManager, err error) { m.prepareWITKeyErr = err },
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			test := setupTest(t)

			// Move past the preparation mark so every authority attempts to
			// prepare its next slot.
			test.clock.Add(time.Minute + time.Second)
			tt.setErr(test.fakeCAManager, errors.New("oh no"))

			lastFailure := func() *logrus.Entry {
				var last *logrus.Entry
				for _, entry := range test.logHook.AllEntries() {
					if entry.Message == tt.message {
						last = entry
					}
				}
				require.NotNil(t, last)
				return last
			}

			// Failures up to the health threshold are logged without the
			// alert fields.
			for range failedRotationThreshold {
				require.EqualError(t, test.rotator.rotate(ctx), "oh no")
			}
			entry := lastFailure()
			assert.Equal(t, logrus.ErrorLevel, entry.Level)
			assert.NotContains(t, entry.Data, telemetry.Alert)
			assert.NotContains(t, entry.Data, telemetry.AlertType)
			assert.NotContains(t, entry.Data, telemetry.AlertCondition)

			// The failure that makes the rotator unhealthy is marked as a ca
			// alert.
			require.EqualError(t, test.rotator.rotate(ctx), "oh no")
			entry = lastFailure()
			assert.Equal(t, logrus.ErrorLevel, entry.Level)
			assert.Equal(t, true, entry.Data[telemetry.Alert])
			assert.Equal(t, telemetry.CAAlertType, entry.Data[telemetry.AlertType])
			assert.Equal(t, telemetry.RotationFailedAlertCondition, entry.Data[telemetry.AlertCondition])
			assert.Equal(t, uint64(failedRotationThreshold+1), entry.Data[telemetry.Failures])

			// A fully successful rotation resets the count the alert is based
			// on.
			tt.setErr(test.fakeCAManager, nil)
			require.NoError(t, test.rotator.rotate(ctx))
			require.Zero(t, test.rotator.failedRotationResult())
		})
	}
}

func TestInitialize(t *testing.T) {
	for _, tt := range []struct {
		name             string
		expectError      string
		hasCurrent       bool
		hasNext          bool
		prepareJWTKeyErr error
		prepareX509CAErr error
		prepareWITKeyErr error

		expectCurrentX509CAID string
		expectCurrentJWTKeyID string
		expectCurrentWITKeyID string
		moveToPrepare         bool
		moveToActivate        bool
	}{
		{
			name:                  "current authorities already exists",
			hasCurrent:            true,
			expectCurrentJWTKeyID: "jwt-a",
			expectCurrentX509CAID: "x509-a",
			expectCurrentWITKeyID: "wit-a",
		},
		{
			name:             "failed to prepare current X509CA",
			expectError:      "oh no",
			prepareX509CAErr: errors.New("oh no"),
		},
		{
			name:             "failed to prepare current JWT Key",
			expectError:      "oh no",
			prepareJWTKeyErr: errors.New("oh no"),
		},
		{
			name:             "failed to prepare current WIT Key",
			expectError:      "oh no",
			prepareWITKeyErr: errors.New("oh no"),
		},
		{
			name:                  "prepare and activate current when does not exist",
			expectCurrentJWTKeyID: "jwt-a",
			expectCurrentX509CAID: "x509-a",
			expectCurrentWITKeyID: "wit-a",
		},
		{
			name:                  "prepare next",
			hasCurrent:            true,
			expectCurrentJWTKeyID: "jwt-a",
			expectCurrentX509CAID: "x509-a",
			expectCurrentWITKeyID: "wit-a",
			moveToPrepare:         true,
		},
		{
			name:             "failed to prepare next X509CA",
			hasCurrent:       true,
			expectError:      "oh no",
			prepareX509CAErr: errors.New("oh no"),
			moveToPrepare:    true,
		},
		{
			name:             "failed to prepare next JWT Key",
			hasCurrent:       true,
			expectError:      "oh no",
			prepareJWTKeyErr: errors.New("oh no"),
			moveToPrepare:    true,
		},
		{
			name:             "failed to prepare next WIT Key",
			hasCurrent:       true,
			expectError:      "oh no",
			prepareWITKeyErr: errors.New("oh no"),
			moveToPrepare:    true,
		},
		{
			name:                  "activate next",
			hasCurrent:            true,
			expectCurrentJWTKeyID: "jwt-b",
			expectCurrentX509CAID: "x509-b",
			expectCurrentWITKeyID: "wit-b",
			moveToActivate:        true,
		},
		{
			name:                  "activate next",
			hasCurrent:            true,
			expectCurrentJWTKeyID: "jwt-b",
			expectCurrentX509CAID: "x509-b",
			expectCurrentWITKeyID: "wit-b",
			moveToActivate:        true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			test := setupTest(t)

			now := test.clock.Now()
			test.fakeCAManager.currentJWTKeySlot = createSlot("jwt-a", now, tt.hasCurrent)
			test.fakeCAManager.currentX509CASlot = createSlot("x509-a", now, tt.hasCurrent)
			test.fakeCAManager.currentWITKeySlot = createSlot("wit-a", now, tt.hasCurrent)
			test.fakeCAManager.nextJWTKeySlot = createSlot("jwt-b", now, tt.hasNext)
			test.fakeCAManager.nextX509CASlot = createSlot("x509-b", now, tt.hasNext)
			test.fakeCAManager.nextWITKeySlot = createSlot("wit-b", now, tt.hasNext)
			test.fakeCAManager.prepareJWTKeyErr = tt.prepareJWTKeyErr
			test.fakeCAManager.prepareX509CAErr = tt.prepareX509CAErr
			test.fakeCAManager.prepareWITKeyErr = tt.prepareWITKeyErr

			switch {
			case tt.moveToPrepare:
				test.clock.Add(time.Minute + time.Second)
			case tt.moveToActivate:
				test.clock.Add(2*time.Minute + time.Second)
			}

			err := test.rotator.Initialize(context.Background())

			if tt.expectError != "" {
				require.EqualError(t, err, tt.expectError)
				return
			}
			require.NoError(t, err)

			require.Equal(t, tt.expectCurrentJWTKeyID, test.fakeCAManager.currentJWTKeySlot.KmKeyID())
			require.Equal(t, tt.expectCurrentX509CAID, test.fakeCAManager.currentX509CASlot.KmKeyID())
			require.Equal(t, tt.expectCurrentWITKeyID, test.fakeCAManager.currentWITKeySlot.KmKeyID())
			require.True(t, test.fakeCAManager.currentX509CASlot.isActive)
			require.True(t, test.fakeCAManager.currentJWTKeySlot.isActive)
			require.True(t, test.fakeCAManager.currentWITKeySlot.isActive)

			if tt.moveToPrepare {
				require.False(t, test.fakeCAManager.nextX509CASlot.IsEmpty())
				require.False(t, test.fakeCAManager.nextJWTKeySlot.IsEmpty())
				require.False(t, test.fakeCAManager.nextWITKeySlot.IsEmpty())
			} else {
				require.True(t, test.fakeCAManager.nextX509CASlot.IsEmpty())
				require.True(t, test.fakeCAManager.nextJWTKeySlot.IsEmpty())
				require.True(t, test.fakeCAManager.nextWITKeySlot.IsEmpty())
			}
		})
	}
}

func TestRunNotifyBundleFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)
	test.fakeCAManager.notifyBundleLoadedErr = errors.New("oh no")

	err := test.rotator.Run(ctx)
	require.EqualError(t, err, "oh no")
}

func TestRunJWTKeyRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	test := setupTest(t)

	go func() {
		err := test.rotator.Run(ctx)
		assert.NoError(t, err)
	}()
	test.clock.WaitForTickerMulti(time.Minute, 3, "waiting for the Run() ticker")

	require.Equal(t, "jwt-a", test.fakeCAManager.currentJWTKeySlot.keyID)
	require.True(t, test.fakeCAManager.currentJWTKeySlot.isActive)
	// No next prepared
	require.True(t, test.fakeCAManager.nextJWTKeySlot.IsEmpty())

	// Move to preparation mark nothing should change
	test.clock.Add(time.Minute)

	require.Equal(t, "jwt-a", test.fakeCAManager.currentJWTKeySlot.keyID)
	require.True(t, test.fakeCAManager.currentJWTKeySlot.isActive)
	require.Equal(t, "jwt-b", test.fakeCAManager.nextJWTKeySlot.keyID)
	require.True(t, test.fakeCAManager.nextJWTKeySlot.IsEmpty())

	// Move after preparation mark
	test.clock.Add(30 * time.Second)

	test.fakeCAManager.waitJWTKeyUpdate(ctx, t)

	require.Equal(t, "jwt-a", test.fakeCAManager.currentJWTKeySlot.keyID)
	require.True(t, test.fakeCAManager.currentJWTKeySlot.isActive)
	require.Equal(t, "jwt-b", test.fakeCAManager.nextJWTKeySlot.keyID)
	require.False(t, test.fakeCAManager.nextJWTKeySlot.IsEmpty())

	// Move to activation mark, nothing should change
	test.clock.Add(30 * time.Second)

	require.Equal(t, "jwt-a", test.fakeCAManager.currentJWTKeySlot.keyID)
	require.True(t, test.fakeCAManager.currentJWTKeySlot.isActive)
	require.Equal(t, "jwt-b", test.fakeCAManager.nextJWTKeySlot.keyID)
	require.False(t, test.fakeCAManager.nextJWTKeySlot.IsEmpty())

	// Move after activation mark, next move to current
	test.clock.Add(30 * time.Second)

	test.fakeCAManager.waitJWTKeyUpdate(ctx, t)

	require.Equal(t, "jwt-b", test.fakeCAManager.currentJWTKeySlot.keyID)
	require.True(t, test.fakeCAManager.currentJWTKeySlot.isActive)
	require.Equal(t, "jwt-a", test.fakeCAManager.nextJWTKeySlot.keyID)
	require.True(t, test.fakeCAManager.nextJWTKeySlot.IsEmpty())
}

func TestRunX509CARotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	test := setupTest(t)

	go func() {
		err := test.rotator.Run(ctx)
		assert.NoError(t, err)
	}()
	test.clock.WaitForTickerMulti(time.Minute, 3, "waiting for the Run() ticker")

	require.Equal(t, "x509-a", test.fakeCAManager.currentX509CASlot.keyID)
	require.True(t, test.fakeCAManager.currentX509CASlot.isActive)
	// No next prepared
	require.True(t, test.fakeCAManager.nextX509CASlot.IsEmpty())

	// Move to preparation mark nothing should change
	test.clock.Add(time.Minute)

	require.Equal(t, "x509-a", test.fakeCAManager.currentX509CASlot.keyID)
	require.True(t, test.fakeCAManager.currentX509CASlot.isActive)
	require.Equal(t, "x509-b", test.fakeCAManager.nextX509CASlot.keyID)
	require.True(t, test.fakeCAManager.nextX509CASlot.IsEmpty())

	// Move after preparation mark
	test.clock.Add(30 * time.Second)

	test.fakeCAManager.waitX509CAUpdate(ctx, t)

	require.Equal(t, "x509-a", test.fakeCAManager.currentX509CASlot.keyID)
	require.True(t, test.fakeCAManager.currentX509CASlot.isActive)
	require.Equal(t, "x509-b", test.fakeCAManager.nextX509CASlot.keyID)
	require.False(t, test.fakeCAManager.nextX509CASlot.IsEmpty())

	// Move to activation mark, nothing should change
	test.clock.Add(30 * time.Second)

	require.Equal(t, "x509-a", test.fakeCAManager.currentX509CASlot.keyID)
	require.True(t, test.fakeCAManager.currentX509CASlot.isActive)
	require.Equal(t, "x509-b", test.fakeCAManager.nextX509CASlot.keyID)
	require.False(t, test.fakeCAManager.nextX509CASlot.IsEmpty())

	// Move after activation mark, next move to current
	test.clock.Add(30 * time.Second)

	test.fakeCAManager.waitX509CAUpdate(ctx, t)

	require.Equal(t, "x509-b", test.fakeCAManager.currentX509CASlot.keyID)
	require.True(t, test.fakeCAManager.currentX509CASlot.isActive)
	require.Equal(t, "x509-a", test.fakeCAManager.nextX509CASlot.keyID)
	require.True(t, test.fakeCAManager.nextX509CASlot.IsEmpty())
}

func TestRotateX509CARenewalFloor(t *testing.T) {
	test := setupTest(t)
	now := test.clock.Now()
	current := test.fakeCAManager.currentX509CASlot
	next := test.fakeCAManager.nextX509CASlot

	current.activationTime = now.Add(-time.Second)
	current.notAfter = now.Add(time.Minute)
	next.hasValue = true
	next.notAfter = current.notAfter
	test.fakeCAManager.prepareX509CANotAfter = current.notAfter

	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Equal(t, 1, test.fakeCAManager.prepareX509CACount)
	require.Equal(t, 0, test.fakeCAManager.rotateX509CACount)

	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Equal(t, 1, test.fakeCAManager.prepareX509CACount)
	require.Equal(t, 0, test.fakeCAManager.rotateX509CACount)

	test.clock.Add(29 * time.Second)
	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Equal(t, 1, test.fakeCAManager.prepareX509CACount)

	test.clock.Add(2 * time.Second)
	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Equal(t, 2, test.fakeCAManager.prepareX509CACount)
	require.Equal(t, 0, test.fakeCAManager.rotateX509CACount)

	// Remaining lifetime is 29s, so next retry is scheduled after 14.5s (at t=45.5s).
	test.clock.Add(14 * time.Second)
	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Equal(t, 2, test.fakeCAManager.prepareX509CACount)

	test.clock.Add(time.Second)
	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Equal(t, 3, test.fakeCAManager.prepareX509CACount)
	require.Equal(t, 0, test.fakeCAManager.rotateX509CACount)

	// Remaining lifetime is 14s, so half (7s) is clamped to rotateInterval (10s).
	test.clock.Add(9 * time.Second)
	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Equal(t, 3, test.fakeCAManager.prepareX509CACount)

	test.clock.Add(time.Second)
	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Equal(t, 4, test.fakeCAManager.prepareX509CACount)
	require.Equal(t, 0, test.fakeCAManager.rotateX509CACount)
}

func TestRotateX509CAActivatesExtendingRenewal(t *testing.T) {
	test := setupTest(t)
	now := test.clock.Now()
	current := test.fakeCAManager.currentX509CASlot
	next := test.fakeCAManager.nextX509CASlot

	current.activationTime = now.Add(-time.Second)
	current.notAfter = now.Add(time.Minute)
	next.hasValue = true
	next.notAfter = current.notAfter
	test.fakeCAManager.prepareX509CANotAfter = now.Add(time.Hour)

	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Equal(t, 1, test.fakeCAManager.prepareX509CACount)
	require.Equal(t, 1, test.fakeCAManager.rotateX509CACount)
	require.Equal(t, now.Add(time.Hour), current.notAfter)
}

func TestRotateX509CANonExtendingDefersUntilActivationDeadline(t *testing.T) {
	test := setupTest(t)
	now := test.clock.Now()
	current := test.fakeCAManager.currentX509CASlot
	next := test.fakeCAManager.nextX509CASlot
	current.activationTime = now.Add(3 * time.Hour)
	current.notAfter = now.Add(6 * time.Hour)
	next.hasValue = true
	next.issuedAt = now.Add(-2 * time.Hour)
	next.notAfter = now.Add(4 * time.Hour)
	test.fakeCAManager.caActivationDelay = time.Hour
	test.fakeCAManager.prepareX509CANotAfter = now.Add(10 * time.Hour)

	// Even though ca_activation_delay has elapsed, the prepared CA does not extend
	// currentX509CA, so we should not repeatedly re-prepare before the deadline.
	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Zero(t, test.fakeCAManager.prepareX509CACount)
	require.Zero(t, test.fakeCAManager.rotateX509CACount)

	test.clock.Add(2 * time.Hour)
	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Zero(t, test.fakeCAManager.prepareX509CACount)
	require.Zero(t, test.fakeCAManager.rotateX509CACount)

	// Once the original activation deadline passes, fall back to re-preparing and rotating.
	test.clock.Add(time.Hour + time.Second)
	require.NoError(t, test.rotator.rotateX509CA(context.Background()))
	require.Equal(t, 1, test.fakeCAManager.prepareX509CACount)
	require.Equal(t, 1, test.fakeCAManager.rotateX509CACount)
	require.Equal(t, now.Add(10*time.Hour), current.notAfter)
}

func TestRotateWithCAActivationDelay(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewMock(t)
	log, _ := test.NewNullLogger()
	metrics := fakemetrics.New()
	healthChecker := fakehealthchecker.New()
	td := spiffeid.RequireTrustDomainFromString("example.org")

	cat := fakeservercatalog.New()
	cat.SetDataStore(fakedatastore.New(t))
	cat.SetKeyManager(fakeserverkeymanager.New(t))

	credBuilder, err := credtemplate.NewBuilder(credtemplate.Config{
		TrustDomain:   td,
		X509CASubject: pkix.Name{CommonName: "SPIRE"},
		Clock:         clk,
		X509CATTL:     6 * time.Hour,
	})
	require.NoError(t, err)

	credValidator, err := credvalidator.New(credvalidator.Config{
		TrustDomain: td,
		Clock:       clk,
	})
	require.NoError(t, err)

	serverCA := ca.NewCA(ca.Config{
		Log:           log,
		Clock:         clk,
		Metrics:       metrics,
		TrustDomain:   td,
		CredBuilder:   credBuilder,
		CredValidator: credValidator,
		HealthChecker: healthChecker,
	})

	caManager, err := manager.NewManager(ctx, manager.Config{
		CA:                serverCA,
		Catalog:           cat,
		TrustDomain:       td,
		X509CAKeyType:     keymanager.ECP256,
		JWTKeyType:        keymanager.ECP256,
		WITKeyType:        keymanager.ECP256,
		CredBuilder:       credBuilder,
		CredValidator:     credValidator,
		Log:               log,
		Metrics:           metrics,
		Clock:             clk,
		CAActivationDelay: time.Hour,
	})
	require.NoError(t, err)
	defer caManager.Close()

	rotator := NewRotator(Config{
		Manager:       caManager,
		Log:           log,
		Clock:         clk,
		HealthChecker: healthChecker,
	})

	// Initial startup prepares and activates authorities immediately.
	require.NoError(t, rotator.Initialize(ctx))
	initialX509ID := caManager.GetCurrentX509CASlot().AuthorityID()
	initialJWTID := caManager.GetCurrentJWTKeySlot().AuthorityID()
	initialWITID := caManager.GetCurrentWITKeySlot().AuthorityID()
	require.NotEmpty(t, initialX509ID)
	require.NotEmpty(t, initialJWTID)
	require.NotEmpty(t, initialWITID)
	require.True(t, caManager.GetNextX509CASlot().IsEmpty())
	require.True(t, caManager.GetNextJWTKeySlot().IsEmpty())
	require.True(t, caManager.GetNextWITKeySlot().IsEmpty())

	// Advance past the preparation threshold (3h of a 6h TTL); the normal
	// lifetime-based activation deadline is at 5h.
	clk.Add(3*time.Hour + time.Second)
	require.NoError(t, rotator.rotate(ctx))

	preparedX509ID := caManager.GetNextX509CASlot().AuthorityID()
	preparedJWTID := caManager.GetNextJWTKeySlot().AuthorityID()
	preparedWITID := caManager.GetNextWITKeySlot().AuthorityID()
	require.NotEmpty(t, preparedX509ID)
	require.NotEmpty(t, preparedJWTID)
	require.NotEmpty(t, preparedWITID)
	require.Equal(t, initialX509ID, caManager.GetCurrentX509CASlot().AuthorityID())
	require.Equal(t, initialJWTID, caManager.GetCurrentJWTKeySlot().AuthorityID())
	require.Equal(t, initialWITID, caManager.GetCurrentWITKeySlot().AuthorityID())

	// Advance to just before ca_activation_delay (1h); rotation must not trigger.
	clk.Add(time.Hour - time.Second)
	require.NoError(t, rotator.rotate(ctx))
	require.Equal(t, initialX509ID, caManager.GetCurrentX509CASlot().AuthorityID())
	require.Equal(t, initialJWTID, caManager.GetCurrentJWTKeySlot().AuthorityID())
	require.Equal(t, initialWITID, caManager.GetCurrentWITKeySlot().AuthorityID())
	require.False(t, caManager.GetNextX509CASlot().IsEmpty())
	require.False(t, caManager.GetNextJWTKeySlot().IsEmpty())
	require.False(t, caManager.GetNextWITKeySlot().IsEmpty())

	// At the exact delay boundary, rotation still must not trigger.
	clk.Add(time.Second)
	require.NoError(t, rotator.rotate(ctx))
	require.Equal(t, initialX509ID, caManager.GetCurrentX509CASlot().AuthorityID())
	require.Equal(t, initialJWTID, caManager.GetCurrentJWTKeySlot().AuthorityID())
	require.Equal(t, initialWITID, caManager.GetCurrentWITKeySlot().AuthorityID())

	// Advance just past ca_activation_delay (still well before the 5h expiry
	// deadline); rotation must trigger because of the delay.
	clk.Add(time.Second)
	require.False(t, caManager.GetCurrentX509CASlot().ShouldActivateNext(clk.Now()))
	require.False(t, caManager.GetCurrentJWTKeySlot().ShouldActivateNext(clk.Now()))
	require.False(t, caManager.GetCurrentWITKeySlot().ShouldActivateNext(clk.Now()))
	require.NoError(t, rotator.rotate(ctx))
	require.Equal(t, preparedX509ID, caManager.GetCurrentX509CASlot().AuthorityID())
	require.Equal(t, preparedJWTID, caManager.GetCurrentJWTKeySlot().AuthorityID())
	require.Equal(t, preparedWITID, caManager.GetCurrentWITKeySlot().AuthorityID())
	require.True(t, caManager.GetNextX509CASlot().IsEmpty())
	require.True(t, caManager.GetNextJWTKeySlot().IsEmpty())
	require.True(t, caManager.GetNextWITKeySlot().IsEmpty())
}

func TestRunWITKeyRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	test := setupTest(t)

	go func() {
		err := test.rotator.Run(ctx)
		assert.NoError(t, err)
	}()
	test.clock.WaitForTickerMulti(time.Minute, 3, "waiting for the Run() ticker")

	require.Equal(t, "wit-a", test.fakeCAManager.currentWITKeySlot.keyID)
	require.True(t, test.fakeCAManager.currentWITKeySlot.isActive)
	// No next prepared
	require.True(t, test.fakeCAManager.nextWITKeySlot.IsEmpty())

	// Move to preparation mark nothing should change
	test.clock.Add(time.Minute)

	require.Equal(t, "wit-a", test.fakeCAManager.currentWITKeySlot.keyID)
	require.True(t, test.fakeCAManager.currentWITKeySlot.isActive)
	require.Equal(t, "wit-b", test.fakeCAManager.nextWITKeySlot.keyID)
	require.True(t, test.fakeCAManager.nextWITKeySlot.IsEmpty())

	// Move after preparation mark
	test.clock.Add(30 * time.Second)

	test.fakeCAManager.waitWITKeyUpdate(ctx, t)

	require.Equal(t, "wit-a", test.fakeCAManager.currentWITKeySlot.keyID)
	require.True(t, test.fakeCAManager.currentWITKeySlot.isActive)
	require.Equal(t, "wit-b", test.fakeCAManager.nextWITKeySlot.keyID)
	require.False(t, test.fakeCAManager.nextWITKeySlot.IsEmpty())

	// Move to activation mark, nothing should change
	test.clock.Add(30 * time.Second)

	require.Equal(t, "wit-a", test.fakeCAManager.currentWITKeySlot.keyID)
	require.True(t, test.fakeCAManager.currentWITKeySlot.isActive)
	require.Equal(t, "wit-b", test.fakeCAManager.nextWITKeySlot.keyID)
	require.False(t, test.fakeCAManager.nextWITKeySlot.IsEmpty())

	// Move after activation mark, next move to current
	test.clock.Add(30 * time.Second)

	test.fakeCAManager.waitWITKeyUpdate(ctx, t)

	require.Equal(t, "wit-b", test.fakeCAManager.currentWITKeySlot.keyID)
	require.True(t, test.fakeCAManager.currentWITKeySlot.isActive)
	require.Equal(t, "wit-a", test.fakeCAManager.nextWITKeySlot.keyID)
	require.True(t, test.fakeCAManager.nextWITKeySlot.IsEmpty())
}

func TestPruneBundle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	test := setupTest(t)

	go func() {
		err := test.rotator.Run(ctx)
		assert.NoError(t, err)
	}()
	test.clock.WaitForTickerMulti(time.Minute, 3, "waiting for the Run() ticker")

	test.clock.Add(time.Minute + time.Second)
	require.False(t, test.fakeCAManager.pruneBundleWasCalled)

	currentJWTKey := test.fakeCAManager.GetCurrentJWTKeySlot()
	require.Equal(t, "jwt-a", currentJWTKey.KmKeyID())
	require.False(t, currentJWTKey.IsEmpty())

	nextJWTKey := test.fakeCAManager.GetNextJWTKeySlot()
	require.Equal(t, "jwt-b", nextJWTKey.KmKeyID())
	require.True(t, nextJWTKey.IsEmpty())

	currentX509CA := test.fakeCAManager.GetCurrentX509CASlot()
	require.Equal(t, "x509-a", currentX509CA.KmKeyID())
	require.False(t, currentX509CA.IsEmpty())

	nextX509CA := test.fakeCAManager.GetNextX509CASlot()
	require.Equal(t, "x509-b", nextX509CA.KmKeyID())
	require.True(t, nextX509CA.IsEmpty())

	// Prune bundle was called successfully
	test.clock.Add(pruneBundleInterval)
	test.fakeCAManager.waitPruneBundleCalled(ctx, t)

	require.True(t, test.fakeCAManager.pruneBundleWasCalled)
}

func TestPruneCAJournals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	test := setupTest(t)

	go func() {
		err := test.rotator.Run(ctx)
		assert.NoError(t, err)
	}()
	test.clock.WaitForTickerMulti(time.Minute, 3, "waiting for the Run() ticker")

	test.clock.Add(time.Minute + time.Second)
	require.False(t, test.fakeCAManager.pruneCAJournalsWasCalled)

	// Prune CA journals was called successfully
	test.clock.Add(pruneCAJournalsInterval)
	test.fakeCAManager.waitPruneCAJournalsCalled(ctx, t)

	require.True(t, test.fakeCAManager.pruneCAJournalsWasCalled)
}

type rotationTest struct {
	rotator *Rotator

	clock         *clock.Mock
	logHook       *test.Hook
	fakeCAManager *fakeCAManager
	healthChecker *fakehealthchecker.Checker
}

func setupTest(tb testing.TB) *rotationTest {
	log, logHook := test.NewNullLogger()
	clock := clock.NewMock(tb)
	fManager := &fakeCAManager{
		clk: clock,

		x509CACh:          make(chan struct{}, 1),
		jwtKeyCh:          make(chan struct{}, 1),
		witKeyCh:          make(chan struct{}, 1),
		pruneBundleCh:     make(chan struct{}, 1),
		pruneCAJournalsCh: make(chan struct{}, 1),
	}
	fakeHealthChecker := fakehealthchecker.New()

	now := clock.Now()
	fManager.currentJWTKeySlot = createSlot("jwt-a", now, true)
	fManager.currentX509CASlot = createSlot("x509-a", now, true)
	fManager.currentWITKeySlot = createSlot("wit-a", now, true)
	fManager.nextJWTKeySlot = createSlot("jwt-b", now, false)
	fManager.nextX509CASlot = createSlot("x509-b", now, false)
	fManager.nextWITKeySlot = createSlot("wit-b", now, false)

	rotator := NewRotator(Config{
		Manager:       fManager,
		Log:           log,
		Clock:         clock,
		HealthChecker: fakeHealthChecker,
	})
	return &rotationTest{
		rotator: rotator,

		clock:         clock,
		logHook:       logHook,
		fakeCAManager: fManager,
		healthChecker: fakeHealthChecker,
	}
}

type fakeCAManager struct {
	clk clock.Clock

	notifyBundleLoadedErr error

	currentX509CASlot     *fakeSlot
	nextX509CASlot        *fakeSlot
	prepareX509CAErr      error
	prepareX509CANotAfter time.Time
	prepareX509CACount    int
	rotateX509CACount     int
	caActivationDelay     time.Duration

	disableJWTSVIDs   bool
	currentJWTKeySlot *fakeSlot
	nextJWTKeySlot    *fakeSlot
	prepareJWTKeyErr  error

	currentWITKeySlot *fakeSlot
	nextWITKeySlot    *fakeSlot
	prepareWITKeyErr  error

	x509CACh chan struct{}
	jwtKeyCh chan struct{}
	witKeyCh chan struct{}

	pruneBundleWasCalled     bool
	pruneBundleCh            chan struct{}
	pruneCAJournalsCh        chan struct{}
	pruneCAJournalsWasCalled bool
}

func (f *fakeCAManager) NotifyBundleLoaded(context.Context) error {
	if f.notifyBundleLoadedErr != nil {
		return f.notifyBundleLoadedErr
	}
	return nil
}

func (f *fakeCAManager) ProcessBundleUpdates(context.Context) {
}

func (f *fakeCAManager) GetCurrentX509CASlot() manager.Slot {
	return f.currentX509CASlot
}

func (f *fakeCAManager) GetNextX509CASlot() manager.Slot {
	return f.nextX509CASlot
}

func (f *fakeCAManager) ShouldActivateNextX509CA(now time.Time) bool {
	return f.currentX509CASlot.ShouldActivateNext(now) ||
		(f.caActivationDelay > 0 && !f.nextX509CASlot.IsEmpty() && now.After(f.nextX509CASlot.issuedAt.Add(f.caActivationDelay)))
}

func (f *fakeCAManager) PrepareX509CA(context.Context) error {
	f.cleanX509CACh()
	f.prepareX509CACount++

	if f.prepareX509CAErr != nil {
		return f.prepareX509CAErr
	}

	slot := f.nextX509CASlot
	if !f.currentX509CASlot.hasValue {
		slot = f.currentX509CASlot
	}

	slot.hasValue = true
	slot.issuedAt = f.clk.Now()
	slot.preparationTime = f.clk.Now().Add(time.Minute)
	slot.activationTime = f.clk.Now().Add(2 * time.Minute)
	if f.prepareX509CANotAfter.IsZero() {
		slot.notAfter = f.clk.Now().Add(3 * time.Minute)
	} else {
		slot.notAfter = f.prepareX509CANotAfter
	}

	f.x509CACh <- struct{}{}

	return nil
}

func (f *fakeCAManager) ActivateX509CA(context.Context) {
	f.cleanX509CACh()
	f.currentX509CASlot.isActive = true
	f.x509CACh <- struct{}{}
}

func (f *fakeCAManager) RotateX509CA(context.Context) error {
	f.cleanX509CACh()
	f.rotateX509CACount++
	currentID := f.currentX509CASlot.keyID
	currentNotAfter := f.currentX509CASlot.notAfter

	f.currentX509CASlot.keyID = f.nextX509CASlot.keyID
	f.currentX509CASlot.notAfter = f.nextX509CASlot.notAfter
	f.currentX509CASlot.isActive = true
	f.nextX509CASlot.keyID = currentID
	f.nextX509CASlot.notAfter = currentNotAfter
	f.nextX509CASlot.hasValue = false

	f.x509CACh <- struct{}{}
	return nil
}

func (f *fakeCAManager) GetCurrentJWTKeySlot() manager.Slot {
	return f.currentJWTKeySlot
}

func (f *fakeCAManager) GetNextJWTKeySlot() manager.Slot {
	return f.nextJWTKeySlot
}

func (f *fakeCAManager) ShouldActivateNextJWTKey(now time.Time) bool {
	return f.currentJWTKeySlot.ShouldActivateNext(now)
}

func (f *fakeCAManager) PrepareJWTKey(context.Context) error {
	f.cleanJWTKeyCh()
	if f.prepareJWTKeyErr != nil {
		return f.prepareJWTKeyErr
	}

	slot := f.nextJWTKeySlot
	if !f.currentJWTKeySlot.hasValue {
		slot = f.currentJWTKeySlot
	}

	slot.hasValue = true
	slot.preparationTime = f.clk.Now().Add(time.Minute)
	slot.activationTime = f.clk.Now().Add(2 * time.Minute)
	f.jwtKeyCh <- struct{}{}
	return nil
}

func (f *fakeCAManager) ActivateJWTKey(context.Context) {
	f.cleanJWTKeyCh()
	f.currentJWTKeySlot.isActive = true
	f.jwtKeyCh <- struct{}{}
}

func (f *fakeCAManager) RotateJWTKey(context.Context) {
	f.cleanJWTKeyCh()
	currentID := f.currentJWTKeySlot.keyID

	f.currentJWTKeySlot.keyID = f.nextJWTKeySlot.keyID
	f.currentJWTKeySlot.isActive = true
	f.nextJWTKeySlot.keyID = currentID
	f.nextJWTKeySlot.hasValue = false
	f.jwtKeyCh <- struct{}{}
}

func (f *fakeCAManager) GetCurrentWITKeySlot() manager.Slot {
	return f.currentWITKeySlot
}

func (f *fakeCAManager) GetNextWITKeySlot() manager.Slot {
	return f.nextWITKeySlot
}

func (f *fakeCAManager) ShouldActivateNextWITKey(now time.Time) bool {
	return f.currentWITKeySlot.ShouldActivateNext(now)
}

func (f *fakeCAManager) PrepareWITKey(context.Context) error {
	f.cleanWITKeyCh()
	if f.prepareWITKeyErr != nil {
		return f.prepareWITKeyErr
	}

	slot := f.nextWITKeySlot
	if !f.currentWITKeySlot.hasValue {
		slot = f.currentWITKeySlot
	}

	slot.hasValue = true
	slot.preparationTime = f.clk.Now().Add(time.Minute)
	slot.activationTime = f.clk.Now().Add(2 * time.Minute)
	f.witKeyCh <- struct{}{}
	return nil
}

func (f *fakeCAManager) ActivateWITKey(context.Context) {
	f.cleanWITKeyCh()
	f.currentWITKeySlot.isActive = true
	f.witKeyCh <- struct{}{}
}

func (f *fakeCAManager) RotateWITKey(context.Context) {
	f.cleanWITKeyCh()
	currentID := f.currentWITKeySlot.keyID

	f.currentWITKeySlot.keyID = f.nextWITKeySlot.keyID
	f.currentWITKeySlot.isActive = true
	f.nextWITKeySlot.keyID = currentID
	f.nextWITKeySlot.hasValue = false
	f.witKeyCh <- struct{}{}
}

func (f *fakeCAManager) SubscribeToLocalBundle(ctx context.Context) error {
	return nil
}

func (f *fakeCAManager) PruneBundle(context.Context) error {
	defer func() {
		f.pruneBundleCh <- struct{}{}
	}()
	f.pruneBundleWasCalled = true

	return nil
}

func (f *fakeCAManager) PruneCAJournals(context.Context) error {
	defer func() {
		f.pruneCAJournalsCh <- struct{}{}
	}()
	f.pruneCAJournalsWasCalled = true

	return nil
}

func (f *fakeCAManager) cleanX509CACh() {
	select {
	case <-f.x509CACh:
	default:
	}
}

func (f *fakeCAManager) cleanJWTKeyCh() {
	select {
	case <-f.jwtKeyCh:
	default:
	}
}

func (f *fakeCAManager) cleanWITKeyCh() {
	select {
	case <-f.witKeyCh:
	default:
	}
}

func (f *fakeCAManager) waitX509CAUpdate(ctx context.Context, t *testing.T) {
	select {
	case <-ctx.Done():
		assert.Fail(t, "context finished")
	case <-f.x509CACh:
	}
}

func (f *fakeCAManager) waitJWTKeyUpdate(ctx context.Context, t *testing.T) {
	select {
	case <-ctx.Done():
		assert.Fail(t, "context finished")
	case <-f.jwtKeyCh:
	}
}

func (f *fakeCAManager) waitWITKeyUpdate(ctx context.Context, t *testing.T) {
	select {
	case <-ctx.Done():
		assert.Fail(t, "context finished")
	case <-f.witKeyCh:
	}
}

func (f *fakeCAManager) waitPruneBundleCalled(ctx context.Context, t *testing.T) {
	select {
	case <-ctx.Done():
		assert.Fail(t, "context finished")
	case <-f.pruneBundleCh:
	}
}

func (f *fakeCAManager) waitPruneCAJournalsCalled(ctx context.Context, t *testing.T) {
	select {
	case <-ctx.Done():
		assert.Fail(t, "context finished")
	case <-f.pruneCAJournalsCh:
	}
}

func (f *fakeCAManager) IsJWTSVIDsDisabled() bool {
	return f.disableJWTSVIDs
}

type fakeSlot struct {
	manager.Slot

	keyID           string
	preparationTime time.Time
	activationTime  time.Time
	issuedAt        time.Time
	hasValue        bool
	isActive        bool
	status          journal.Status
	notAfter        time.Time
}

func (s *fakeSlot) KmKeyID() string {
	return s.keyID
}

func (s *fakeSlot) IsEmpty() bool {
	return !s.hasValue || s.status == journal.Status_OLD
}

func (s *fakeSlot) Reset() {
	s.hasValue = false
	s.isActive = false
	s.status = journal.Status_OLD
}

func (s *fakeSlot) ShouldPrepareNext(now time.Time) bool {
	return !s.hasValue || now.After(s.preparationTime)
}

func (s *fakeSlot) ShouldActivateNext(now time.Time) bool {
	return !s.hasValue || now.After(s.activationTime)
}

func (s *fakeSlot) Status() journal.Status {
	return s.status
}

func (s *fakeSlot) NotAfter() time.Time {
	return s.notAfter
}

func createSlot(id string, now time.Time, hasValue bool) *fakeSlot {
	return &fakeSlot{
		keyID:           id,
		preparationTime: now.Add(time.Minute),
		activationTime:  now.Add(2 * time.Minute),
		hasValue:        hasValue,
		isActive:        hasValue,
		notAfter:        now.Add(3 * time.Minute),
	}
}
