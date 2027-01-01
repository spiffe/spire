package svid

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire/pkg/agent/client"
	"github.com/spiffe/spire/pkg/agent/manager/cache"
	"github.com/spiffe/spire/pkg/agent/plugin/keymanager"
	"github.com/spiffe/spire/pkg/common/idutil"
	"github.com/spiffe/spire/pkg/common/observer"
	"github.com/spiffe/spire/pkg/common/rotationutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/test/clock"
	"github.com/spiffe/spire/test/fakes/fakeagentkeymanager"
	"github.com/spiffe/spire/test/fakes/fakeagentnodeattestor"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/spiffe/spire/test/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

var (
	trustDomain    = spiffeid.RequireTrustDomainFromString("example.org")
	badTrustDomain = spiffeid.RequireTrustDomainFromString("badexample.org")
	bundleError    = "bundle not found"
	testTimeout    = time.Minute
)

func TestRotator(t *testing.T) {
	caCert, caKey := testca.CreateCACertificate(t, nil, nil)
	serverCert, serverKey := testca.CreateX509Certificate(t, caCert, caKey, testca.WithID(idutil.RequireServerID(trustDomain)))

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{serverCert.Raw},
				PrivateKey:  serverKey,
			},
		},
		MinVersion: tls.VersionTLS12,
	}

	for _, tt := range []struct {
		name          string
		notAfter      time.Duration
		shouldRotate  bool
		reattest      bool
		forceRotation bool
	}{
		{
			name:         "not expired at startup",
			notAfter:     time.Minute,
			shouldRotate: false,
		},
		{
			name:         "renew expired at startup",
			notAfter:     0,
			shouldRotate: true,
		},
		{
			name:         "renew expires after startup",
			notAfter:     2 * time.Minute,
			shouldRotate: true,
		},
		{
			name:         "reattest expired at startup",
			notAfter:     0,
			shouldRotate: true,
			reattest:     true,
		},
		{
			name:         "reattest expires after startup",
			notAfter:     2 * time.Minute,
			shouldRotate: true,
			reattest:     true,
		},
		{
			name:          "reattest when requested",
			notAfter:      time.Minute,
			shouldRotate:  false,
			reattest:      true,
			forceRotation: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svidKM := keymanager.ForSVID(fakeagentkeymanager.New(t, ""))
			clk := clock.NewMock(t)
			log, hook := test.NewNullLogger()
			mockClient := &fakeClient{
				clk:    clk,
				caCert: caCert,
				caKey:  caKey,
			}

			// Create the bundle
			bundle := make(map[spiffeid.TrustDomain]*spiffebundle.Bundle)
			bundle[trustDomain] = spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{caCert})

			// Create the starting SVID
			svidKey, err := svidKM.GenerateKey(context.Background(), nil)
			require.NoError(t, err)

			svid, err := createTestSVID(svidKey.Public(), caCert, caKey, clk.Now(), clk.Now().Add(tt.notAfter))

			require.NoError(t, err)

			// Advance the clock by one second so SVID will always be expired
			// at startup for the "expired at startup" tests
			clk.Add(time.Second)

			// Create the attestor
			attestor := fakeagentnodeattestor.New(t, fakeagentnodeattestor.Config{})

			// Create the server
			mockAgentService := &fakeAgentService{
				clk:     clk,
				svidKM:  svidKM,
				svidKey: svidKey,
				caCert:  caCert,
				caKey:   caKey,
			}
			listener := createTestListener(t, mockAgentService, tlsConfig)

			// Initialize the rotator
			rotator, _ := newRotator(&RotatorConfig{
				SVIDKeyManager:   svidKM,
				Log:              log,
				Metrics:          telemetry.Blackhole{},
				TrustDomain:      trustDomain,
				BundleStream:     cache.NewBundleStream(observer.NewProperty(bundle).Observe()),
				Clk:              clk,
				SVID:             svid,
				SVIDKey:          svidKey,
				Reattestable:     tt.reattest,
				NodeAttestor:     attestor,
				ServerAddr:       listener.Addr().String(),
				RotationStrategy: rotationutil.NewRotationStrategy(0),
			})
			rotator.client = mockClient
			rotator.hooks.runRotatorSignal = make(chan struct{})

			// Hook the rotation loop so we can determine when the rotator
			// has finished a rotation evaluation (does not imply anything
			// was actually rotated, just that the rotator evaluated the
			// SVID expiration and attempted rotation if needed).
			rotationDone := make(chan struct{}, 1)
			rotator.SetRotationFinishedHook(func() {
				select {
				case rotationDone <- struct{}{}:
				default:
				}
			})

			// Subscribe to SVID changes and run the rotator
			stream := rotator.Subscribe()
			ctx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() {
				errCh <- rotator.Run(ctx)
			}()

			// Make sure that the rotator is running
			<-rotator.hooks.runRotatorSignal

			// All tests should get through one rotation loop or error
			interval := waitForRotationLoop(t, clk, errCh, hook)

			if tt.shouldRotate {
				// Advance the clock one rotation interval at a time until the
				// SVID is rotated. The rotator is already waiting on the clock
				// whenever an interval is received, so it never evaluates the
				// SVID while the clock is still moving.
				for !rotationFinished(rotationDone) {
					require.False(t, clk.Now().After(svid[0].NotAfter), "SVID expired without being rotated")
					clk.Add(interval)
					interval = waitForRotationLoop(t, clk, errCh, hook)
				}
			} else if tt.forceRotation {
				err := rotator.Reattest(context.Background())
				require.NoError(t, err)
			}

			// Shut down the rotator
			cancel()
			select {
			case err = <-errCh:
				require.ErrorIs(t, err, context.Canceled, "expected %v, not %v", context.Canceled, err)
			case <-time.After(testTimeout):
				t.Fatal("timed out waiting for the rotator to shut down")
			}

			// If rotation was supposed to happen, wait for the SVID changes
			// on the state stream.
			if tt.shouldRotate || tt.forceRotation {
				require.True(t, stream.HasNext(), "SVID stream should have changes")
				stream.Next()
			} else {
				require.False(t, stream.HasNext(), "SVID stream should not have changes")
			}

			// Assert that rotation happened and that the client was released
			// the appropriate number of times.
			state := stream.Value().(State)
			require.Len(t, state.SVID, 1)
			if tt.shouldRotate || tt.forceRotation {
				assert.NotEqual(t, svid, state.SVID)
				assert.NotEqual(t, svidKey, state.Key)
				assert.Equal(t, 2, mockClient.releaseCount, "client might not released after rotation")
			} else {
				assert.Equal(t, svid, state.SVID)
				assert.Equal(t, svidKey, state.Key)
				assert.Equal(t, 1, mockClient.releaseCount)
			}

			assert.Equal(t, tt.reattest, mockAgentService.attested)
		})
	}
}

// waitForRotationLoop waits for the rotator to finish a rotation loop and
// returns the interval it will wait on the clock before starting the next one.
func waitForRotationLoop(t *testing.T, clk *clock.Mock, errCh <-chan error, hook *test.Hook) time.Duration {
	t.Helper()

	select {
	case interval := <-clk.WaitForAfterCh():
		return interval
	case err := <-errCh:
		t.Fatalf("unexpected error during rotation loop: %v", err)
	case <-time.After(testTimeout):
		if hook.LastEntry() != nil && hook.LastEntry().Level == logrus.ErrorLevel {
			t.Fatalf("timed out waiting for rotation loop to finish: %s", hook.LastEntry().Message)
		}
		t.Fatal("timed out waiting for rotation loop to finish")
	}
	return 0
}

// rotationFinished reports whether the rotation finished hook has been called
// since the last time it was checked.
func rotationFinished(rotationDone <-chan struct{}) bool {
	select {
	case <-rotationDone:
		return true
	default:
		return false
	}
}

func TestRotationFails(t *testing.T) {
	caCert, caKey := testca.CreateCACertificate(t, nil, nil)
	serverCert, serverKey := testca.CreateX509Certificate(t, caCert, caKey, testca.WithID(idutil.RequireServerID(trustDomain)))

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{serverCert.Raw},
				PrivateKey:  serverKey,
			},
		},
		MinVersion: tls.VersionTLS12,
	}

	expiredStatus := status.New(codes.PermissionDenied, "agent is not active")
	expiredStatus, err := expiredStatus.WithDetails(&types.PermissionDeniedDetails{
		Reason: types.PermissionDeniedDetails_AGENT_NOT_ACTIVE,
	})
	require.NoError(t, err)

	bannedStatus := status.New(codes.PermissionDenied, "agent is banned")
	bannedStatus, err = bannedStatus.WithDetails(&types.PermissionDeniedDetails{
		Reason: types.PermissionDeniedDetails_AGENT_BANNED,
	})
	require.NoError(t, err)

	for _, tt := range []struct {
		name              string
		reattest          bool
		err               error
		expectErr         string
		expiration        time.Duration
		bundleTrustDomain spiffeid.TrustDomain
		expectLogs        []spiretest.LogEntry
	}{
		{
			name:              "renew svid is expired",
			expiration:        -time.Second,
			bundleTrustDomain: trustDomain,
			err:               errors.New("oh no"),
			expectErr:         "current SVID has already expired and rotate agent SVID failed: oh no",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Could not rotate agent SVID",
					Data: logrus.Fields{
						logrus.ErrorKey:          "oh no",
						telemetry.Alert:          "true",
						telemetry.AlertType:      telemetry.AgentIdentityAlertType,
						telemetry.AlertCondition: telemetry.SVIDExpiredAlertCondition,
					},
				},
			},
		},
		{
			name:              "expired agent",
			bundleTrustDomain: trustDomain,
			err:               fmt.Errorf("client fails: %w", expiredStatus.Err()),
			expectErr:         "client fails: rpc error: code = PermissionDenied desc = agent is not active",
			// The manager handles this case and marks its own record.
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Could not rotate agent SVID",
					Data: logrus.Fields{
						logrus.ErrorKey: "client fails: rpc error: code = PermissionDenied desc = agent is not active",
					},
				},
			},
		},
		{
			name:              "banned agent",
			bundleTrustDomain: trustDomain,
			err:               fmt.Errorf("client fails: %w", bannedStatus.Err()),
			expectErr:         "client fails: rpc error: code = PermissionDenied desc = agent is banned",
			// The manager handles this case and marks its own record.
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Could not rotate agent SVID",
					Data: logrus.Fields{
						logrus.ErrorKey: "client fails: rpc error: code = PermissionDenied desc = agent is banned",
					},
				},
			},
		},
		{
			name:              "renew svid is expired and agent must re-attest",
			expiration:        -time.Second,
			bundleTrustDomain: trustDomain,
			err:               fmt.Errorf("client fails: %w", expiredStatus.Err()),
			expectErr:         "current SVID has already expired and rotate agent SVID failed: client fails: rpc error: code = PermissionDenied desc = agent is not active",
			// The manager re-attests and alerts if that fails, so this
			// record isn't marked.
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Could not rotate agent SVID",
					Data: logrus.Fields{
						logrus.ErrorKey: "client fails: rpc error: code = PermissionDenied desc = agent is not active",
					},
				},
			},
		},
		{
			name:              "renew svid is expired and agent is banned",
			expiration:        -time.Second,
			bundleTrustDomain: trustDomain,
			err:               fmt.Errorf("client fails: %w", bannedStatus.Err()),
			expectErr:         "current SVID has already expired and rotate agent SVID failed: client fails: rpc error: code = PermissionDenied desc = agent is banned",
			// The manager marks its own agent_banned record.
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Could not rotate agent SVID",
					Data: logrus.Fields{
						logrus.ErrorKey: "client fails: rpc error: code = PermissionDenied desc = agent is banned",
					},
				},
			},
		},
		{
			name:              "reattest svid is expired",
			expiration:        -time.Second,
			reattest:          true,
			bundleTrustDomain: trustDomain,
			err:               errors.New("reattestation failed by test"),
			expectErr: "current SVID has already expired and reattest agent failed: failed to receive attestation response: " +
				"rpc error: code = Unknown desc = reattestation failed by test",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Could not reattest agent",
					Data: logrus.Fields{
						logrus.ErrorKey:          "failed to receive attestation response: rpc error: code = Unknown desc = reattestation failed by test",
						telemetry.Alert:          "true",
						telemetry.AlertType:      telemetry.AgentIdentityAlertType,
						telemetry.AlertCondition: telemetry.SVIDExpiredAlertCondition,
					},
				},
			},
		},
		{
			name:              "reattest bad bundle",
			expiration:        -time.Second,
			reattest:          true,
			bundleTrustDomain: badTrustDomain,
			err:               errors.New(bundleError),
			expectErr:         "current SVID has already expired and reattest agent failed: bundle not found",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Could not reattest agent",
					Data: logrus.Fields{
						logrus.ErrorKey:          "bundle not found",
						telemetry.Alert:          "true",
						telemetry.AlertType:      telemetry.AgentIdentityAlertType,
						telemetry.AlertCondition: telemetry.SVIDExpiredAlertCondition,
					},
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svidKM := keymanager.ForSVID(fakeagentkeymanager.New(t, ""))
			clk := clock.NewMock(t)
			log, hook := test.NewNullLogger()
			mockClient := &fakeClient{
				clk:      clk,
				caCert:   caCert,
				caKey:    caKey,
				renewErr: tt.err,
			}

			// Create the bundle
			bundle := make(map[spiffeid.TrustDomain]*spiffebundle.Bundle)
			bundle[tt.bundleTrustDomain] = spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{caCert})

			// Create the starting SVID
			svidKey, err := svidKM.GenerateKey(context.Background(), nil)
			require.NoError(t, err)
			svid, err := createTestSVID(svidKey.Public(), caCert, caKey, clk.Now(), clk.Now().Add(tt.expiration))
			require.NoError(t, err)

			// Create the attestor
			attestor := fakeagentnodeattestor.New(t, fakeagentnodeattestor.Config{})

			// Create the server
			mockAgentService := &fakeAgentService{
				clk:         clk,
				svidKM:      svidKM,
				svidKey:     svidKey,
				caCert:      caCert,
				caKey:       caKey,
				reattestErr: tt.err,
			}
			listener := createTestListener(t, mockAgentService, tlsConfig)

			// Initialize the rotator
			rotator, _ := newRotator(&RotatorConfig{
				SVIDKeyManager:   svidKM,
				Log:              log,
				Metrics:          telemetry.Blackhole{},
				TrustDomain:      trustDomain,
				BundleStream:     cache.NewBundleStream(observer.NewProperty(bundle).Observe()),
				Clk:              clk,
				Reattestable:     tt.reattest,
				SVID:             svid,
				SVIDKey:          svidKey,
				NodeAttestor:     attestor,
				ServerAddr:       listener.Addr().String(),
				RotationStrategy: rotationutil.NewRotationStrategy(0),
			})
			rotator.client = mockClient

			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			err = rotator.Run(ctx)
			spiretest.RequireErrorPrefix(t, err, tt.expectErr)

			spiretest.AssertLogsContainEntries(t, hook.AllEntries(), tt.expectLogs)
		})
	}
}

func TestRotationFailsBeforeExpiration(t *testing.T) {
	caCert, caKey := testca.CreateCACertificate(t, nil, nil)
	svidKM := keymanager.ForSVID(fakeagentkeymanager.New(t, ""))
	clk := clock.NewMock(t)
	log, hook := test.NewNullLogger()

	bundle := map[spiffeid.TrustDomain]*spiffebundle.Bundle{
		trustDomain: spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{caCert}),
	}

	// The SVID is past its rotation point but has not expired yet.
	svidKey, err := svidKM.GenerateKey(context.Background(), nil)
	require.NoError(t, err)
	notAfter := clk.Now().Add(time.Minute)
	svid, err := createTestSVID(svidKey.Public(), caCert, caKey, clk.Now().Add(-time.Hour), notAfter)
	require.NoError(t, err)

	rotator, _ := newRotator(&RotatorConfig{
		SVIDKeyManager:   svidKM,
		Log:              log,
		Metrics:          telemetry.Blackhole{},
		TrustDomain:      trustDomain,
		BundleStream:     cache.NewBundleStream(observer.NewProperty(bundle).Observe()),
		Clk:              clk,
		SVID:             svid,
		SVIDKey:          svidKey,
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	})
	rotator.client = &fakeClient{
		clk:      clk,
		caCert:   caCert,
		caKey:    caKey,
		renewErr: errors.New("oh no"),
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- rotator.Run(ctx)
	}()

	// The rotator keeps running and waits for the next attempt.
	clk.WaitForAfter(time.Minute, "waiting for the rotation backoff")
	cancel()
	require.ErrorIs(t, <-errCh, context.Canceled)

	spiretest.AssertLogsContainEntries(t, hook.AllEntries(), []spiretest.LogEntry{
		{
			Level:   logrus.ErrorLevel,
			Message: "Could not rotate agent SVID",
			Data: logrus.Fields{
				logrus.ErrorKey:          "oh no",
				telemetry.Alert:          "true",
				telemetry.AlertType:      telemetry.AgentIdentityAlertType,
				telemetry.AlertCondition: telemetry.SVIDExpiringAlertCondition,
				telemetry.Expiration:     notAfter.UTC().Format(time.RFC3339),
			},
		},
	})
}

func TestNotifyTaintedAuthority(t *testing.T) {
	caCert, caKey := testca.CreateCACertificate(t, nil, nil)
	anotherCert, _ := testca.CreateCACertificate(t, nil, nil)

	svidKM := keymanager.ForSVID(fakeagentkeymanager.New(t, ""))
	clk := clock.NewMock(t)
	log, logHook := test.NewNullLogger()
	log.Level = logrus.DebugLevel

	mockClient := &fakeClient{
		clk:    clk,
		caCert: caCert,
		caKey:  caKey,
	}

	// Create the bundle
	bundle := make(map[spiffeid.TrustDomain]*spiffebundle.Bundle)
	bundle[trustDomain] = spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{caCert})

	// Create the starting SVID
	svidKey, err := svidKM.GenerateKey(context.Background(), nil)
	require.NoError(t, err)

	svid, err := createTestSVID(svidKey.Public(), caCert, caKey, clk.Now(), clk.Now().Add(time.Minute))
	require.NoError(t, err)

	// Initialize the rotator
	rotator, _ := newRotator(&RotatorConfig{
		SVIDKeyManager:   svidKM,
		Log:              log,
		Metrics:          telemetry.Blackhole{},
		TrustDomain:      trustDomain,
		BundleStream:     cache.NewBundleStream(observer.NewProperty(bundle).Observe()),
		Clk:              clk,
		SVID:             svid,
		SVIDKey:          svidKey,
		NodeAttestor:     fakeagentnodeattestor.New(t, fakeagentnodeattestor.Config{}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	})
	rotator.client = mockClient

	// Ensure cert is not tainted initially
	require.False(t, rotator.IsTainted())

	for _, tt := range []struct {
		name        string
		authorities []*x509.Certificate

		expectTainted bool
		expectLogs    []spiretest.LogEntry
	}{
		{
			name:          "no tainted",
			authorities:   []*x509.Certificate{anotherCert},
			expectTainted: false,
		},
		{
			name:          "taint successfully",
			authorities:   []*x509.Certificate{caCert},
			expectTainted: true,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "Agent SVID is tainted by a root authority, forcing rotation",
				},
			},
		},
		{
			name:          "already tainted",
			authorities:   []*x509.Certificate{caCert},
			expectTainted: true,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.DebugLevel,
					Message: "Agent SVID already tainted",
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logHook.Reset()

			err := rotator.NotifyTaintedAuthorities(tt.authorities)
			require.NoError(t, err)

			assert.Equal(t, tt.expectTainted, rotator.IsTainted())
			spiretest.AssertLogs(t, logHook.AllEntries(), tt.expectLogs)
		})
	}
}

func TestTaintedSVIDIsRotated(t *testing.T) {
	caCert, caKey := testca.CreateCACertificate(t, nil, nil)

	svidKM := keymanager.ForSVID(fakeagentkeymanager.New(t, ""))
	clk := clock.NewMock(t)
	log, _ := test.NewNullLogger()

	mockClient := &fakeClient{
		clk:    clk,
		caCert: caCert,
		caKey:  caKey,
	}

	// Create the bundle
	bundle := make(map[spiffeid.TrustDomain]*spiffebundle.Bundle)
	bundle[trustDomain] = spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{caCert})

	// Create the starting SVID
	svidKey, err := svidKM.GenerateKey(context.Background(), nil)
	require.NoError(t, err)

	svid, err := createTestSVID(svidKey.Public(), caCert, caKey, clk.Now(), clk.Now().Add(time.Minute))
	require.NoError(t, err)

	// Initialize the rotator
	rotator, _ := newRotator(&RotatorConfig{
		SVIDKeyManager:   svidKM,
		Log:              log,
		Metrics:          telemetry.Blackhole{},
		TrustDomain:      trustDomain,
		BundleStream:     cache.NewBundleStream(observer.NewProperty(bundle).Observe()),
		Clk:              clk,
		SVID:             svid,
		SVIDKey:          svidKey,
		NodeAttestor:     fakeagentnodeattestor.New(t, fakeagentnodeattestor.Config{}),
		RotationStrategy: rotationutil.NewRotationStrategy(0),
	})
	rotator.client = mockClient
	rotationFinishedCh := make(chan struct{}, 1)
	rotator.hooks.rotationFinishedHook = func() {
		close(rotationFinishedCh)
	}

	// Mark SVID as tainted
	rotator.tainted = true

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	errCh := make(chan error)
	go func() {
		errCh <- rotator.Run(ctx)
	}()

	select {
	case err = <-errCh:
		t.Fatalf("unexpected error during first rotation loop: %v", err)
	case <-rotationFinishedCh:
		// Rotation expected
	case <-ctx.Done():
		t.Fatal("expected rotation to finish before timeout")
	}

	require.False(t, rotator.IsTainted(), "SVID must not be tainted after rotation")
}

type fakeClient struct {
	clk          clock.Clock
	caCert       *x509.Certificate
	caKey        crypto.Signer
	releaseCount int
	renewErr     error
}

func (c *fakeClient) RenewSVID(_ context.Context, csrBytes []byte) (*client.X509SVID, error) {
	if c.renewErr != nil {
		return nil, c.renewErr
	}

	csr, err := x509.ParseCertificateRequest(csrBytes)
	if err != nil {
		return nil, err
	}

	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}

	notAfter := c.clk.Now().Add(time.Hour)
	svidBytes, err := createTestSVIDBytes(csr.PublicKey, c.caCert, c.caKey, c.clk.Now(), notAfter)
	if err != nil {
		return nil, err
	}

	return &client.X509SVID{
		CertChain: svidBytes,
		ExpiresAt: notAfter.Unix(),
	}, nil
}

func (c *fakeClient) Release() {
	c.releaseCount++
}

type fakeAgentService struct {
	agentv1.AgentServer

	clk         clock.Clock
	attested    bool
	svidKM      keymanager.SVIDKeyManager
	svidKey     keymanager.Key
	caCert      *x509.Certificate
	caKey       crypto.Signer
	reattestErr error
}

func (n *fakeAgentService) AttestAgent(stream agentv1.Agent_AttestAgentServer) error {
	_, err := stream.Recv()
	if err != nil {
		return err
	}

	if n.reattestErr != nil {
		return n.reattestErr
	}

	key, err := n.svidKM.GenerateKey(context.Background(), n.svidKey)
	if err != nil {
		return err
	}

	svidBytes, err := createTestSVIDBytes(key.Public(), n.caCert, n.caKey, n.clk.Now(), n.clk.Now().Add(time.Hour))
	if err != nil {
		return err
	}

	n.attested = true

	return stream.Send(&agentv1.AttestAgentResponse{
		Step: &agentv1.AttestAgentResponse_Result_{
			Result: &agentv1.AttestAgentResponse_Result{
				Svid: &types.X509SVID{
					CertChain: [][]byte{svidBytes},
				},
			},
		},
	})
}

func createTestListener(t *testing.T, agentService agentv1.AgentServer, tlsConfig *tls.Config) net.Listener {
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsConfig)))
	agentv1.RegisterAgentServer(server, agentService)

	listener, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	spiretest.ServeGRPCServerOnListener(t, server, listener)

	return listener
}

func createTestSVID(svidKey crypto.PublicKey, ca *x509.Certificate, caKey crypto.Signer, notBefore, notAfter time.Time) ([]*x509.Certificate, error) {
	svidBytes, err := createTestSVIDBytes(svidKey, ca, caKey, notBefore, notAfter)
	if err != nil {
		return nil, err
	}
	svidParsed, err := x509.ParseCertificate(svidBytes)
	if err != nil {
		return nil, err
	}

	return []*x509.Certificate{svidParsed}, nil
}

func createTestSVIDBytes(svidKey crypto.PublicKey, ca *x509.Certificate, caKey crypto.Signer, notBefore, notAfter time.Time) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		URIs:         []*url.URL{{Scheme: "spiffe", Host: trustDomain.Name(), Path: "/spire/agent/test"}},
	}

	return x509.CreateCertificate(rand.Reader, tmpl, ca, svidKey, caKey)
}
