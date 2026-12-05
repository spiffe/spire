package manager

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	plugintypes "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/types"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/coretypes/x509certificate"
	telemetry_server "github.com/spiffe/spire/pkg/common/telemetry/server"
	"github.com/spiffe/spire/pkg/common/x509util"
	"github.com/spiffe/spire/pkg/server/ca"
	"github.com/spiffe/spire/pkg/server/credtemplate"
	"github.com/spiffe/spire/pkg/server/credvalidator"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/spiffe/spire/pkg/server/plugin/credentialcomposer"
	"github.com/spiffe/spire/pkg/server/plugin/keymanager"
	"github.com/spiffe/spire/pkg/server/plugin/notifier"
	"github.com/spiffe/spire/pkg/server/plugin/upstreamauthority"
	"github.com/spiffe/spire/proto/private/server/journal"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/spiffe/spire/test/clock"
	"github.com/spiffe/spire/test/fakes/fakedatastore"
	"github.com/spiffe/spire/test/fakes/fakemetrics"
	"github.com/spiffe/spire/test/fakes/fakenotifier"
	"github.com/spiffe/spire/test/fakes/fakeservercatalog"
	"github.com/spiffe/spire/test/fakes/fakeserverkeymanager"
	"github.com/spiffe/spire/test/fakes/fakeupstreamauthority"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/spiffe/spire/test/testca"
	"github.com/spiffe/spire/test/testkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	testCATTL     = time.Hour
	activateAfter = testCATTL - (testCATTL / 6)
	prepareAfter  = testCATTL - (testCATTL / 2)
)

var (
	testTrustDomain = spiffeid.RequireTrustDomainFromString("domain.test")
)

func TestGetCurrentJWTKeySlot(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.initSelfSignedManager()
	require.False(t, test.m.IsUpstreamAuthority())

	t.Run("no authority created", func(t *testing.T) {
		currentSlot := test.m.GetCurrentJWTKeySlot()

		slot := currentSlot.(*jwtKeySlot)

		require.True(t, slot.IsEmpty())
		require.Empty(t, slot.issuedAt)
		require.Empty(t, slot.authorityID)
		require.Empty(t, slot.notAfter)
	})

	t.Run("slot returned", func(t *testing.T) {
		expectIssuedAt := test.clock.Now()
		expectNotAfter := expectIssuedAt.Add(test.m.caTTL)

		require.NoError(t, test.m.PrepareJWTKey(ctx))

		currentSlot := test.m.GetCurrentJWTKeySlot()
		slot := currentSlot.(*jwtKeySlot)
		require.NotNil(t, slot.jwtKey)
		require.NotEmpty(t, slot.authorityID)
		require.Equal(t, expectIssuedAt, slot.issuedAt)
		require.Equal(t, expectNotAfter, slot.notAfter)
	})
}

func TestGetNextJWTKeySlot(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.initAndActivateSelfSignedManager(ctx)

	t.Run("no next created", func(t *testing.T) {
		nextSlot := test.m.GetNextJWTKeySlot()
		slot := nextSlot.(*jwtKeySlot)

		require.Nil(t, slot.jwtKey)
		require.Empty(t, slot.issuedAt)
		require.Empty(t, slot.authorityID)
		require.Empty(t, slot.notAfter)
	})

	t.Run("next returned", func(t *testing.T) {
		expectIssuedAt := test.clock.Now()
		expectNotAfter := expectIssuedAt.Add(test.m.caTTL)

		require.NoError(t, test.m.PrepareJWTKey(ctx))

		nextSlot := test.m.GetNextJWTKeySlot()
		slot := nextSlot.(*jwtKeySlot)
		require.NotNil(t, slot.jwtKey)
		require.NotEmpty(t, slot.authorityID)
		require.Equal(t, expectIssuedAt, slot.issuedAt)
		require.Equal(t, expectNotAfter, slot.notAfter)
	})
}

func TestGetCurrentWITKeySlot(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.initSelfSignedManager()
	require.False(t, test.m.IsUpstreamAuthority())

	t.Run("no authority created", func(t *testing.T) {
		currentSlot := test.m.GetCurrentWITKeySlot()

		slot := currentSlot.(*witKeySlot)

		require.True(t, slot.IsEmpty())
		require.Empty(t, slot.issuedAt)
		require.Empty(t, slot.authorityID)
		require.Empty(t, slot.notAfter)
	})

	t.Run("slot returned", func(t *testing.T) {
		expectIssuedAt := test.clock.Now()
		expectNotAfter := expectIssuedAt.Add(test.m.caTTL)

		require.NoError(t, test.m.PrepareWITKey(ctx))

		currentSlot := test.m.GetCurrentWITKeySlot()
		slot := currentSlot.(*witKeySlot)
		require.NotNil(t, slot.witKey)
		require.NotEmpty(t, slot.authorityID)
		require.Equal(t, expectIssuedAt, slot.issuedAt)
		require.Equal(t, expectNotAfter, slot.notAfter)
	})
}

func TestGetCurrentWAGKeySlot(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.initSelfSignedManager()
	require.False(t, test.m.IsUpstreamAuthority())

	t.Run("no authority created", func(t *testing.T) {
		currentSlot := test.m.GetCurrentWAGKeySlot()

		slot := currentSlot.(*wagKeySlot)

		require.True(t, slot.IsEmpty())
		require.Empty(t, slot.issuedAt)
		require.Empty(t, slot.authorityID)
		require.Empty(t, slot.notAfter)
	})

	t.Run("slot returned", func(t *testing.T) {
		expectIssuedAt := test.clock.Now()
		expectNotAfter := expectIssuedAt.Add(test.m.caTTL)

		require.NoError(t, test.m.PrepareWAGKey(ctx))

		currentSlot := test.m.GetCurrentWAGKeySlot()
		slot := currentSlot.(*wagKeySlot)
		require.NotNil(t, slot.wagKey)
		require.NotEmpty(t, slot.authorityID)
		require.Equal(t, expectIssuedAt, slot.issuedAt)
		require.Equal(t, expectNotAfter, slot.notAfter)
	})
}

func TestGetNextWITKeySlot(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.initAndActivateSelfSignedManager(ctx)

	t.Run("no next created", func(t *testing.T) {
		nextSlot := test.m.GetNextWITKeySlot()
		slot := nextSlot.(*witKeySlot)

		require.Nil(t, slot.witKey)
		require.Empty(t, slot.issuedAt)
		require.Empty(t, slot.authorityID)
		require.Empty(t, slot.notAfter)
	})

	t.Run("next returned", func(t *testing.T) {
		expectIssuedAt := test.clock.Now()
		expectNotAfter := expectIssuedAt.Add(test.m.caTTL)

		require.NoError(t, test.m.PrepareWITKey(ctx))

		nextSlot := test.m.GetNextWITKeySlot()
		slot := nextSlot.(*witKeySlot)
		require.NotNil(t, slot.witKey)
		require.NotEmpty(t, slot.authorityID)
		require.Equal(t, expectIssuedAt, slot.issuedAt)
		require.Equal(t, expectNotAfter, slot.notAfter)
	})
}

func TestGetNextWAGKeySlot(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.initAndActivateSelfSignedManager(ctx)
	require.NoError(t, test.m.PrepareWAGKey(ctx))
	test.m.ActivateWAGKey(ctx)

	t.Run("no next created", func(t *testing.T) {
		nextSlot := test.m.GetNextWAGKeySlot()
		slot := nextSlot.(*wagKeySlot)

		require.Nil(t, slot.wagKey)
		require.Empty(t, slot.issuedAt)
		require.Empty(t, slot.authorityID)
		require.Empty(t, slot.notAfter)
	})

	t.Run("next returned", func(t *testing.T) {
		expectIssuedAt := test.clock.Now()
		expectNotAfter := expectIssuedAt.Add(test.m.caTTL)

		require.NoError(t, test.m.PrepareWAGKey(ctx))

		nextSlot := test.m.GetNextWAGKeySlot()
		slot := nextSlot.(*wagKeySlot)
		require.NotNil(t, slot.wagKey)
		require.NotEmpty(t, slot.authorityID)
		require.Equal(t, expectIssuedAt, slot.issuedAt)
		require.Equal(t, expectNotAfter, slot.notAfter)
	})
}

func TestGetCurrentX509CASlot(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.initSelfSignedManager()

	t.Run("no authority created", func(t *testing.T) {
		currentSlot := test.m.GetCurrentX509CASlot()

		slot := currentSlot.(*x509CASlot)
		require.Nil(t, slot.x509CA)
		require.Empty(t, slot.authorityID)
		require.Empty(t, slot.upstreamAuthorityID)
		require.Empty(t, slot.issuedAt)
		require.Empty(t, slot.publicKey)
		require.Empty(t, slot.notAfter)
	})

	t.Run("slot returned", func(t *testing.T) {
		expectIssuedAt := test.clock.Now()
		expectNotAfter := expectIssuedAt.Add(test.m.caTTL).UTC()

		require.NoError(t, test.m.PrepareX509CA(ctx))

		currentSlot := test.m.GetCurrentX509CASlot()
		slot := currentSlot.(*x509CASlot)
		require.NotNil(t, slot.x509CA)
		require.NotEmpty(t, slot.authorityID)
		require.Empty(t, slot.upstreamAuthorityID)
		require.NotNil(t, slot.publicKey)
		require.Equal(t, expectIssuedAt, slot.issuedAt)
		require.Equal(t, expectNotAfter, slot.notAfter)
	})
}

func TestCAPolicyIdentifiers(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.initSelfSignedManager()
	policy, err := x509.ParseOID("1.2.3.4")
	require.NoError(t, err)
	test.cc.policies = append(test.cc.policies, policy)

	t.Run("contains policy identifiers", func(t *testing.T) {
		require.NoError(t, test.m.PrepareX509CA(ctx))

		currentSlot := test.m.GetCurrentX509CASlot()
		slot := currentSlot.(*x509CASlot)
		require.NotNil(t, slot.x509CA)
		require.Equal(t, slot.x509CA.Certificate.Policies, test.cc.policies)
	})
}

func TestGetNextX509CASlot(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.initAndActivateSelfSignedManager(ctx)

	t.Run("no next created", func(t *testing.T) {
		nextSlot := test.m.GetNextX509CASlot()
		slot := nextSlot.(*x509CASlot)

		require.Nil(t, slot.x509CA)
		require.Empty(t, slot.authorityID)
		require.Empty(t, slot.upstreamAuthorityID)
		require.Empty(t, slot.issuedAt)
		require.Empty(t, slot.publicKey)
		require.Empty(t, slot.notAfter)
	})

	t.Run("next returned", func(t *testing.T) {
		expectIssuedAt := test.clock.Now()
		expectNotAfter := expectIssuedAt.Add(test.m.caTTL).UTC()

		require.NoError(t, test.m.PrepareX509CA(ctx))

		nextSlot := test.m.GetNextX509CASlot()
		slot := nextSlot.(*x509CASlot)
		require.NotNil(t, slot.x509CA)
		require.NotEmpty(t, slot.authorityID)
		require.Empty(t, slot.upstreamAuthorityID)
		require.NotNil(t, slot.publicKey)
		require.Equal(t, expectIssuedAt, slot.issuedAt)
		require.Equal(t, expectNotAfter, slot.notAfter)
	})
}

func TestPersistence(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)

	// No entries on journal
	test.initSelfSignedManager()
	require.Nil(t, test.currentJWTKey())
	require.Nil(t, test.currentX509CA())
	require.Nil(t, test.currentWITKey())

	// Prepare authority and activate authority
	require.NoError(t, test.m.PrepareJWTKey(ctx))
	test.m.ActivateJWTKey(ctx)
	require.NoError(t, test.m.PrepareX509CA(ctx))
	test.m.ActivateX509CA(ctx)
	require.NoError(t, test.m.PrepareWITKey(ctx))
	test.m.ActivateWITKey(ctx)

	firstX509CA, firstJWTKey, firstWITKey := test.currentX509CA(), test.currentJWTKey(), test.currentWITKey()

	// reinitialize against the same storage
	test.initSelfSignedManager()

	test.requireX509CAEqual(t, firstX509CA, test.currentX509CA())
	test.requireJWTKeyEqual(t, firstJWTKey, test.currentJWTKey())
	test.requireWITKeyEqual(t, firstWITKey, test.currentWITKey())

	require.Nil(t, test.nextX509CA())
	require.Nil(t, test.nextJWTKey())
	require.Nil(t, test.nextWITKey())

	// prepare the next and reinitialize, move time
	test.clock.Add(prepareAfter + time.Minute)
	require.NoError(t, test.m.PrepareJWTKey(ctx))
	require.NoError(t, test.m.PrepareX509CA(ctx))
	require.NoError(t, test.m.PrepareWITKey(ctx))

	secondX509CA, secondJWTKey, secondWITKey := test.nextX509CA(), test.nextJWTKey(), test.nextWITKey()
	test.initSelfSignedManager()
	test.requireX509CAEqual(t, firstX509CA, test.currentX509CA())
	test.requireJWTKeyEqual(t, firstJWTKey, test.currentJWTKey())
	test.requireWITKeyEqual(t, firstWITKey, test.currentWITKey())
	test.requireX509CAEqual(t, secondX509CA, test.nextX509CA())
	test.requireJWTKeyEqual(t, secondJWTKey, test.nextJWTKey())
	test.requireWITKeyEqual(t, secondWITKey, test.nextWITKey())
}

func TestSlotLoadedWhenJournalIsLost(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.initAndActivateSelfSignedManager(ctx)
	x509CA, jwtKey, witKey := test.currentX509CA(), test.currentJWTKey(), test.currentWITKey()

	// After reinitialize keep current still there
	test.initSelfSignedManager()
	test.requireX509CAEqual(t, x509CA, test.currentX509CA())
	test.requireJWTKeyEqual(t, jwtKey, test.currentJWTKey())
	test.requireWITKeyEqual(t, witKey, test.currentWITKey())

	// wipe the journal, reinitialize, and make sure the keys differ. this
	// simulates the key manager having dangling keys.
	test.wipeJournal(t)
	test.initSelfSignedManager()
	// After journal is lost no slot is found
	require.True(t, test.m.GetCurrentJWTKeySlot().IsEmpty())
	require.True(t, test.m.GetCurrentX509CASlot().IsEmpty())
	require.True(t, test.m.GetCurrentWITKeySlot().IsEmpty())
}

func TestNotifyTaintedX509Authority(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)
	test.initSelfSignedManager()

	// Create a test CA
	ca := testca.New(t, testTrustDomain)
	cert := ca.X509Authorities()[0]
	bundle, err := test.ds.CreateBundle(ctx, &common.Bundle{
		TrustDomainId: testTrustDomain.IDString(),
		RootCas: []*common.Certificate{
			{
				DerBytes:   cert.Raw,
				TaintedKey: true,
			},
		},
	})
	require.NoError(t, err)

	t.Run("notify tainted authority", func(t *testing.T) {
		err = test.m.NotifyTaintedX509Authority(ctx, ca.GetSubjectKeyID())
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()

		expectedTaintedAuthorities := []*x509.Certificate{cert}
		select {
		case taintedAuthorities := <-test.ca.taintedAuthoritiesCh:
			require.Equal(t, expectedTaintedAuthorities, taintedAuthorities)
		case <-ctx.Done():
			assert.Fail(t, "no notification received")
		}
	})

	// Untaint authority
	bundle.RootCas[0].TaintedKey = false
	bundle, err = test.ds.UpdateBundle(ctx, bundle, nil)
	require.NoError(t, err)

	t.Run("no tainted authority", func(t *testing.T) {
		err := test.m.NotifyTaintedX509Authority(ctx, ca.GetSubjectKeyID())

		expectedErr := fmt.Sprintf("no tainted root CA found with authority ID: %q", ca.GetSubjectKeyID())
		require.EqualError(t, err, expectedErr)
	})

	bundle.RootCas = append(bundle.RootCas, &common.Certificate{
		DerBytes:   []byte("foh"),
		TaintedKey: true,
	})
	_, err = test.ds.UpdateBundle(ctx, bundle, nil)
	require.NoError(t, err)

	t.Run("malformed root CA", func(t *testing.T) {
		err := test.m.NotifyTaintedX509Authority(ctx, ca.GetSubjectKeyID())
		require.EqualError(t, err, "failed to parse RootCA: x509: malformed certificate")
	})
}

func TestSelfSigning(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)
	test.initAndActivateSelfSignedManager(ctx)

	x509CA := test.currentX509CA()
	require.NotNil(t, x509CA.Signer)
	if assert.NotNil(t, x509CA.Certificate) {
		require.Equal(t, x509CA.Certificate.Subject, x509CA.Certificate.Issuer)
	}
	assert.Empty(t, x509CA.UpstreamChain)
	require.Equal(t, 1, x509CA.Certificate.SerialNumber.Cmp(big.NewInt(0)))
	require.Equal(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, x509CA.Certificate.KeyUsage)

	// Assert that the self-signed X.509 CA produces a valid certificate chain
	test.validateSelfSignedX509CA(x509CA.Certificate, x509CA.Signer)
}

func TestUpstreamSigned(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)

	upstreamAuthority, fakeUA := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:           testTrustDomain,
		DisallowPublishJWTKey: true,
	})

	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)
	require.True(t, test.m.IsUpstreamAuthority())

	// X509 CA should be set up to be an intermediate but only have itself
	// in the chain since it was signed directly by the upstream root.
	x509CA := test.currentX509CA()
	assert.NotNil(t, x509CA.Signer)
	if assert.NotNil(t, x509CA.Certificate) {
		assert.Equal(t, fakeUA.X509Root().Certificate.Subject, x509CA.Certificate.Issuer)
	}
	if assert.Len(t, x509CA.UpstreamChain, 1) {
		assert.Equal(t, x509CA.Certificate, x509CA.UpstreamChain[0])
	}

	// The trust bundle should contain the upstream root
	test.requireBundleRootCAs(ctx, t, fakeUA.X509Root())

	// We expect this warning because the UpstreamAuthority doesn't implement PublishJWTKey
	assert.Equal(t,
		1,
		test.countLogEntries(logrus.WarnLevel, "UpstreamAuthority plugin does not support JWT-SVIDs. Workloads managed "+
			"by this server may have trouble communicating with workloads outside "+
			"this cluster when using JWT-SVIDs."),
	)

	// Taint first root
	err := fakeUA.TaintAuthority(0)
	require.NoError(t, err)

	// Get the roots again and verify that the first X.509 authority is tainted
	x509Roots := fakeUA.X509Roots()
	require.True(t, x509Roots[0].Tainted)

	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	select {
	case taintedAuthorities := <-test.m.taintedUpstreamAuthoritiesCh:
		expectedTaintedAuthorities := []*x509.Certificate{x509Roots[0].Certificate}
		require.Equal(t, expectedTaintedAuthorities, taintedAuthorities)
	case <-ctx.Done():
		assert.Fail(t, "no notification received")
	}
}

func TestUpstreamProcessTaintedAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)

	upstreamAuthority, fakeUA := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:           testTrustDomain,
		DisallowPublishJWTKey: true,
	})

	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)
	require.True(t, test.m.IsUpstreamAuthority())

	go test.m.ProcessBundleUpdates(ctx)

	// Taint first root
	err := fakeUA.TaintAuthority(0)
	require.NoError(t, err)

	// Get the roots again and verify that the first X.509 authority is tainted
	x509Roots := fakeUA.X509Roots()
	require.True(t, x509Roots[0].Tainted)

	expectedTaintedAuthorities := []*x509.Certificate{x509Roots[0].Certificate}
	select {
	case received := <-test.ca.taintedAuthoritiesCh:
		require.Equal(t, expectedTaintedAuthorities, received)
	case <-ctx.Done():
		assert.Fail(t, "deadline reached")
	}

	bundle := test.fetchBundle(ctx)
	expectRootCas := x509certificate.RequireToCommonProtos(x509Roots)
	spiretest.AssertProtoListEqual(t, expectRootCas, bundle.RootCas)
}

func TestUpstreamProcessTaintedAuthorityBackoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)

	upstreamAuthority, fakeUA := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:           testTrustDomain,
		DisallowPublishJWTKey: true,
	})

	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)
	require.True(t, test.m.IsUpstreamAuthority())

	test.m.triggerBackOffCh = make(chan error, 1)

	// Prepared must be tainted too
	go test.m.ProcessBundleUpdates(ctx)

	// Set an invalid key type to make prepare fails
	test.m.c.X509CAKeyType = 123
	err := test.m.PrepareX509CA(ctx)
	require.Error(t, err)

	// Taint first root
	err = fakeUA.TaintAuthority(0)
	require.NoError(t, err)

	// Get the roots again and verify that the first X.509 authority is tainted
	x509Roots := fakeUA.X509Roots()
	require.True(t, x509Roots[0].Tainted)

	expectBackoffErr := func(t *testing.T) {
		select {
		case receivedErr := <-test.m.triggerBackOffCh:
			require.EqualError(t, receivedErr, "failed to prepare x509 authority: rpc error: code = Internal desc = keymanager(fake): facade does not support key type \"UNKNOWN(123)\"")
		case <-ctx.Done():
			assert.Fail(t, "deadline reached")
		}
	}

	test.clock.WaitForAfter(time.Second, "waiting for the retry to wait for next duration")
	// Must fail due to the invalid key type
	expectBackoffErr(t)

	// Try again; expect to fail
	test.clock.Add(6 * time.Second)

	test.clock.WaitForAfter(time.Second, "waiting for the retry to wait for next duration")
	expectBackoffErr(t)

	// Restore to a valid key type, and advance time again
	test.m.c.X509CAKeyType = keymanager.ECP256
	test.clock.Add(10 * time.Second)

	expectedTaintedAuthorities := []*x509.Certificate{x509Roots[0].Certificate}
	select {
	case received := <-test.ca.taintedAuthoritiesCh:
		require.Equal(t, expectedTaintedAuthorities, received)
	case <-ctx.Done():
		assert.Fail(t, "deadline reached")
	}

	bundle := test.fetchBundle(ctx)
	expectRootCas := x509certificate.RequireToCommonProtos(x509Roots)
	spiretest.AssertProtoListEqual(t, expectRootCas, bundle.RootCas)
}

func TestProcessBundleUpdatesContinuesAfterTaintFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)

	notifier, notifyCh := fakenotifier.NotifyBundleUpdatedWaiter(t)
	test.setNotifier(notifier)
	test.initAndActivateSelfSignedManager(ctx)
	test.m.dropBundleUpdated()
	test.m.triggerBackOffCh = make(chan error, 1)

	done := make(chan struct{})
	go func() {
		defer close(done)
		test.m.ProcessBundleUpdates(ctx)
	}()

	// Without an upstream authority, processing tainted authorities always fails.
	test.m.notifyUpstreamAuthoritiesTainted([]*x509.Certificate{test.currentX509CA().Certificate})
	gaveUp := func() bool {
		for _, entry := range test.logHook.AllEntries() {
			if entry.Message == "Failed to force intermediate bundle rotation" {
				return true
			}
		}
		return false
	}

	// Advance past the max elapsed time until processing gives up.
	for !gaveUp() {
		select {
		case err := <-test.m.triggerBackOffCh:
			require.EqualError(t, err, "processing of tainted upstream authorities must not be reached when not using an upstream authority; please report this bug")
			test.clock.WaitForAfter(time.Second, "waiting for the retry to wait for next duration")
			test.clock.Add(taintBackoffMaxElapsedTime)
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			require.Fail(t, "deadline reached")
		}
	}

	// Bundle updates are still processed.
	test.m.bundleUpdated()
	select {
	case <-notifyCh:
	case <-ctx.Done():
		require.Fail(t, "deadline reached")
	}

	cancel()
	<-done
}

func TestGetCurrentX509CASlotUpstreamSigned(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)

	upstreamAuthority, ua := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:           testTrustDomain,
		DisallowPublishJWTKey: true,
	})

	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)

	expectIssuedAt := test.clock.Now()
	expectNotAfter := expectIssuedAt.Add(test.m.caTTL).UTC()
	expectUpstreamAuthorityID := x509util.SubjectKeyIDToString(ua.X509Root().Certificate.SubjectKeyId)

	require.NoError(t, test.m.PrepareX509CA(ctx))

	currentSlot := test.m.GetCurrentX509CASlot()
	slot := currentSlot.(*x509CASlot)
	require.NotNil(t, slot.x509CA)
	require.NotEmpty(t, slot.authorityID)
	require.Equal(t, expectUpstreamAuthorityID, slot.upstreamAuthorityID)
	require.NotNil(t, slot.publicKey)
	require.Equal(t, expectIssuedAt, slot.issuedAt)
	require.Equal(t, expectNotAfter, slot.notAfter)
}

func TestGetNextX509CASlotUpstreamSigned(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	upstreamAuthority, ua := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:           testTrustDomain,
		DisallowPublishJWTKey: true,
	})

	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)

	expectIssuedAt := test.clock.Now()
	expectNotAfter := expectIssuedAt.Add(test.m.caTTL).UTC()
	expectUpstreamAuthorityID := x509util.SubjectKeyIDToString(ua.X509Root().Certificate.SubjectKeyId)

	require.NoError(t, test.m.PrepareX509CA(ctx))

	nextSlot := test.m.GetNextX509CASlot()
	slot := nextSlot.(*x509CASlot)
	require.NotNil(t, slot.x509CA)
	require.NotEmpty(t, slot.authorityID)
	require.Equal(t, expectUpstreamAuthorityID, slot.upstreamAuthorityID)
	require.NotNil(t, slot.publicKey)
	require.Equal(t, expectIssuedAt, slot.issuedAt)
	require.Equal(t, expectNotAfter, slot.notAfter)
}

func TestPrepareX509CALifetimeWarning(t *testing.T) {
	for _, tt := range []struct {
		name           string
		loss           time.Duration
		parentLifetime time.Duration
		warn           bool
	}{
		{name: "full lifetime", parentLifetime: 2 * time.Hour},
		{name: "timestamp rounding", loss: 500 * time.Millisecond, parentLifetime: 2 * time.Hour},
		{name: "short certificate", loss: 20 * time.Minute, parentLifetime: 2 * time.Hour, warn: true},
		{name: "short parent chain", parentLifetime: 40 * time.Minute, warn: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			test := setupTest(t)
			now := test.clock.Now().Truncate(time.Second)
			test.clock.Set(now)
			root, rootKey := testca.CreateCACertificate(t, nil, nil,
				testca.WithLifetime(now.Add(-time.Minute), now.Add(tt.parentLifetime)),
				testca.WithKeyUsage(x509.KeyUsageCertSign|x509.KeyUsageCRLSign),
			)
			upstreamAuthority, _ := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
				TrustDomain: testTrustDomain,
				MutateMintX509CAResponse: func(resp *upstreamauthorityv1.MintX509CAResponse) {
					minted := x509certificate.RequireFromPluginProtos(resp.X509CaChain)[0].Certificate
					template := *minted
					template.NotAfter = now.Add(testCATTL - tt.loss)
					template.AuthorityKeyId = root.SubjectKeyId
					replacement := testca.CreateCertificate(t, &template, root, minted.PublicKey, rootKey)
					resp.X509CaChain = x509certificate.RequireToPluginFromCertificates([]*x509.Certificate{replacement})
					resp.UpstreamX509Roots = x509certificate.RequireToPluginProtos([]*x509certificate.X509Authority{{Certificate: root}})
				},
			})
			test.initUpstreamSignedManager(upstreamAuthority)
			t.Cleanup(test.m.Close)
			require.NoError(t, test.m.PrepareX509CA(context.Background()))
			count := test.countLogEntries(logrus.WarnLevel, "Upstream authority issued an X509 CA with a shorter usable lifetime than requested")
			if tt.warn {
				require.Equal(t, 1, count)
			} else {
				require.Zero(t, count)
			}
		})
	}
}

func TestActivateX509CALifetimeWarning(t *testing.T) {
	for _, tt := range []struct {
		name      string
		remaining time.Duration
		agentTTL  time.Duration
		warn      bool
	}{
		{name: "full lifetime", remaining: time.Hour},
		{name: "timestamp rounding", remaining: time.Hour - 500*time.Millisecond},
		{name: "insufficient workload lifetime", remaining: 40 * time.Minute, warn: true},
		{name: "insufficient agent lifetime", remaining: time.Hour, agentTTL: 2 * time.Hour, warn: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			test := setupTest(t)
			test.initSelfSignedManager()
			if tt.agentTTL != 0 {
				config := test.m.c.CredBuilder.Config()
				config.AgentSVIDTTL = tt.agentTTL
				builder, err := credtemplate.NewBuilder(config)
				require.NoError(t, err)
				test.m.c.CredBuilder = builder
			}
			require.NoError(t, test.m.PrepareX509CA(context.Background()))
			test.clock.Set(test.m.currentX509CA.NotAfter().Add(-tt.remaining))
			test.m.ActivateX509CA(context.Background())
			require.NotNil(t, test.ca.X509CA())
			count := test.countLogEntries(logrus.WarnLevel, "Activating X509 CA with insufficient remaining lifetime for configured workload or agent SVID TTLs; shorter lifetimes may be issued")
			if tt.warn {
				require.Equal(t, 1, count)
			} else {
				require.Zero(t, count)
			}
		})
	}
}

func TestPrepareX509CAUsesEffectiveUpstreamExpiry(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)
	now := test.clock.Now()

	root, rootKey := testca.CreateCACertificate(t, nil, nil,
		testca.WithLifetime(now.Add(-time.Minute), now.Add(40*time.Minute)),
		testca.WithKeyUsage(x509.KeyUsageCertSign|x509.KeyUsageCRLSign),
	)
	upstreamAuthority, _ := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain: testTrustDomain,
		MutateMintX509CAResponse: func(resp *upstreamauthorityv1.MintX509CAResponse) {
			minted := x509certificate.RequireFromPluginProtos(resp.X509CaChain)[0].Certificate
			template := *minted
			template.NotAfter = now.Add(time.Hour)
			template.AuthorityKeyId = root.SubjectKeyId
			replacement := testca.CreateCertificate(t, &template, root, minted.PublicKey, rootKey)
			resp.X509CaChain = x509certificate.RequireToPluginFromCertificates([]*x509.Certificate{replacement})
			resp.UpstreamX509Roots = x509certificate.RequireToPluginProtos([]*x509certificate.X509Authority{{Certificate: root}})
		},
	})

	test.cat.SetUpstreamAuthority(upstreamAuthority)
	config := test.selfSignedConfig()
	manager, err := NewManager(ctx, config)
	require.NoError(t, err)
	test.m = manager

	require.NoError(t, manager.PrepareX509CA(ctx))
	require.Equal(t, root.NotAfter, manager.GetCurrentX509CASlot().NotAfter())
	require.True(t, manager.GetCurrentX509CASlot().ShouldPrepareNext(now.Add(20*time.Minute+time.Second)))
	manager.ActivateX509CA(ctx)
	manager.Close()

	reloaded, err := NewManager(ctx, config)
	require.NoError(t, err)
	require.True(t, root.NotAfter.Equal(reloaded.GetCurrentX509CASlot().NotAfter()))
	require.NotNil(t, test.ca.X509CA())
	reloaded.Close()

	test.ca.SetX509CA(nil)
	test.clock.Set(root.NotAfter.Add(-5 * time.Minute))
	reloaded, err = NewManager(ctx, config)
	require.NoError(t, err)
	defer reloaded.Close()
	require.Nil(t, test.ca.X509CA())
	require.True(t, reloaded.GetCurrentX509CASlot().ShouldActivateNext(test.clock.Now()))
}

func TestUpstreamSignedProducesInvalidChain(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)
	upstreamAuthority, _ := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain: testTrustDomain,
		// The verification code relies on go-spiffe, which for compat reasons,
		// does not currently validate SPIFFE conformance beyond the leaf
		// certificate. The manager relies on other layers to produce a valid
		// leaf SVID, making it difficult to influence the leaf to produce an
		// invalid chain without some refactoring. For now, to produce an
		// invalid chain, we'll set a key usage on the intermediate CA that is
		// not allowed by RFC 5280 for signing certificates. This will cause
		// the go x509 stack to reject the signature on the leaf when the
		// manager does the validation.
		//
		// We want to ensure that the manager is verifying the chain via
		// go-spiffe, and the error message produced has go-spiffe specific
		// markers in it. This is probably good enough.
		KeyUsage: x509.KeyUsageDigitalSignature,
	})

	test.cat.SetUpstreamAuthority(upstreamAuthority)

	manager, err := NewManager(ctx, test.selfSignedConfig())
	require.NoError(t, err)
	require.NotNil(t, manager)

	err = manager.PrepareX509CA(ctx)
	spiretest.RequireGRPCStatus(t, err, codes.InvalidArgument, `X509 CA minted by upstream authority is invalid: X509 CA produced an invalid X509-SVID chain: x509svid: could not verify leaf certificate: x509: certificate signed by unknown authority (possibly because of "x509: invalid signature: parent certificate cannot sign this kind of certificate" while trying to verify candidate authority certificate "FAKEUPSTREAMAUTHORITY-ROOT")`)
}

func TestUpstreamIntermediateSigned(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)
	upstreamAuthority, fakeUA := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:           testTrustDomain,
		DisallowPublishJWTKey: true,
		UseIntermediate:       true,
	})
	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)

	// X509 CA should be set up to be an intermediate and have two certs in
	// its chain: itself and the upstream intermediate that signed it.
	x509CA := test.currentX509CA()
	assert.NotNil(t, x509CA.Signer)
	if assert.NotNil(t, x509CA.Certificate) {
		assert.Equal(t, fakeUA.X509Intermediate().Subject, x509CA.Certificate.Issuer)
	}
	if assert.Len(t, x509CA.UpstreamChain, 2) {
		assert.Equal(t, x509CA.Certificate, x509CA.UpstreamChain[0])
		assert.Equal(t, fakeUA.X509Intermediate(), x509CA.UpstreamChain[1])
	}

	// The trust bundle should contain the upstream root
	test.requireBundleRootCAs(ctx, t, fakeUA.X509Root())

	// We expect this warning because the UpstreamAuthority doesn't implement PublishJWTKey
	assert.Equal(t,
		1,
		test.countLogEntries(logrus.WarnLevel, "UpstreamAuthority plugin does not support JWT-SVIDs. Workloads managed "+
			"by this server may have trouble communicating with workloads outside "+
			"this cluster when using JWT-SVIDs."),
	)
}

func TestUpstreamAuthorityWithPublishJWTKeyImplemented(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)
	bundle := test.createBundle(ctx)
	require.Empty(t, bundle.JwtSigningKeys)

	upstreamAuthority, ua := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain: testTrustDomain,
	})
	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)

	spiretest.AssertProtoListEqual(t, ua.JWTKeys(), test.fetchBundle(ctx).JwtSigningKeys)
	assert.Equal(t,
		0,
		test.countLogEntries(logrus.WarnLevel, "UpstreamAuthority plugin does not support JWT-SVIDs. Workloads managed "+
			"by this server may have trouble communicating with workloads outside "+
			"this cluster when using JWT-SVIDs."),
	)
}

func TestUpstreamAuthorityWithPublishWITKeyImplemented(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)
	bundle := test.createBundle(ctx)
	require.Empty(t, bundle.WitSigningKeys)

	upstreamAuthority, ua := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain: testTrustDomain,
	})
	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)

	require.Len(t, ua.WITKeys(), 1)
	require.Equal(t, test.currentWITKey().Kid, ua.WITKeys()[0].Kid)
	spiretest.AssertProtoListEqual(t, ua.WITKeys(), test.fetchBundle(ctx).WitSigningKeys)
	assert.Equal(t,
		0,
		test.countLogEntries(logrus.WarnLevel, "UpstreamAuthority plugin does not support WIT-SVIDs. Workloads managed "+
			"by this server may have trouble communicating with workloads outside "+
			"this cluster when using WIT-SVIDs."),
	)
}

func TestUpstreamAuthorityWithPublishWITKeyNotImplemented(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)

	upstreamAuthority, ua := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:           testTrustDomain,
		DisallowPublishWITKey: true,
	})
	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)

	// The WIT key falls back to the local bundle
	require.Empty(t, ua.WITKeys())
	witSigningKeys := test.fetchBundle(ctx).WitSigningKeys
	require.Len(t, witSigningKeys, 1)
	require.Equal(t, test.currentWITKey().Kid, witSigningKeys[0].Kid)
	assert.Equal(t,
		1,
		test.countLogEntries(logrus.WarnLevel, "UpstreamAuthority plugin does not support WIT-SVIDs. Workloads managed "+
			"by this server may have trouble communicating with workloads outside "+
			"this cluster when using WIT-SVIDs."),
	)
}

func TestUpstreamAuthorityWithPublishWITKeyError(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)

	upstreamAuthority, ua := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:      testTrustDomain,
		PublishWITKeyErr: status.Error(codes.Internal, "oh no"),
	})
	test.initUpstreamSignedManager(upstreamAuthority)
	require.NoError(t, test.m.PrepareJWTKey(ctx))
	test.m.ActivateJWTKey(ctx)
	require.NoError(t, test.m.PrepareX509CA(ctx))
	test.m.ActivateX509CA(ctx)

	err := test.m.PrepareWITKey(ctx)
	spiretest.RequireGRPCStatus(t, err, codes.Internal, "upstreamauthority(fake): oh no")

	// No WIT key is stored anywhere
	require.True(t, test.m.currentWITKey.IsEmpty())
	require.True(t, test.m.nextWITKey.IsEmpty())
	require.Empty(t, test.m.journal.getEntries().WitKeys)
	require.Empty(t, ua.WITKeys())
	require.Empty(t, test.fetchBundle(ctx).WitSigningKeys)
	assert.Equal(t,
		0,
		test.countLogEntries(logrus.WarnLevel, "UpstreamAuthority plugin does not support WIT-SVIDs. Workloads managed "+
			"by this server may have trouble communicating with workloads outside "+
			"this cluster when using WIT-SVIDs."),
	)
}

func TestUpstreamAuthorityWithSubscribeToBundleUpdate(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)
	upstreamAuthority, ua := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:               testTrustDomain,
		UseSubscribeToLocalBundle: true,
		UseIntermediate:           true,
	})
	bundle := test.createBundle(ctx)
	require.Empty(t, bundle.JwtSigningKeys)

	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)

	// X509 CA should be set up to be an intermediate and have two certs in
	// its chain: itself and the upstream intermediate that signed it.
	x509CA := test.currentX509CA()
	assert.NotNil(t, x509CA.Signer)
	if assert.NotNil(t, x509CA.Certificate) {
		assert.Equal(t, ua.X509Intermediate().Subject, x509CA.Certificate.Issuer)
	}
	if assert.Len(t, x509CA.UpstreamChain, 2) {
		assert.Equal(t, x509CA.Certificate, x509CA.UpstreamChain[0])
		assert.Equal(t, ua.X509Intermediate(), x509CA.UpstreamChain[1])
	}

	// The trust bundle should contain the upstream root
	test.requireBundleRootCAs(ctx, t, ua.X509Root())

	spiretest.AssertProtoListEqual(t, ua.JWTKeys(), test.fetchBundle(ctx).JwtSigningKeys)
	spiretest.AssertProtoListEqual(t, ua.WITKeys(), test.fetchBundle(ctx).WitSigningKeys)
}

func TestUpstreamAuthorityWithBadWITKeyUpdate(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)

	var sendBadWITKey atomic.Bool
	upstreamAuthority, ua := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:               testTrustDomain,
		UseSubscribeToLocalBundle: true,
		MutateSubscribeToLocalBundleResponse: func(resp *upstreamauthorityv1.SubscribeToLocalBundleResponse) {
			if sendBadWITKey.Load() {
				// Missing key ID
				resp.UpstreamWitKeys = []*plugintypes.WITKey{{PublicKey: []byte("bad")}}
			}
		},
	})
	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)
	require.NoError(t, test.m.upstreamClient.SubscribeToLocalBundle(ctx))

	witSigningKeys := test.fetchBundle(ctx).WitSigningKeys
	require.Len(t, witSigningKeys, 1)
	spiretest.AssertProtoListEqual(t, ua.WITKeys(), witSigningKeys)

	// Trigger a bad update. The JWT key it carries shows the update was processed.
	sendBadWITKey.Store(true)
	pkixBytes, err := x509.MarshalPKIXPublicKey(testkey.NewEC256(t).Public())
	require.NoError(t, err)
	jwtKey := &common.PublicKey{Kid: "new-jwt-key", PkixBytes: pkixBytes}
	ua.AppendJWTKey(jwtKey)
	require.Eventually(t, func() bool {
		for _, key := range test.fetchBundle(ctx).JwtSigningKeys {
			if key.Kid == jwtKey.Kid {
				return true
			}
		}
		return false
	}, time.Minute, 10*time.Millisecond)

	spiretest.AssertProtoListEqual(t, witSigningKeys, test.fetchBundle(ctx).WitSigningKeys)
}

func TestSubscribeToLocalBundleRetriesOnUpstreamFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)

	// Fail the first two subscription responses, as would happen while the
	// upstream server is unreachable, and let the third one through.
	var attempts atomic.Int32
	upstreamAuthority, _ := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
		TrustDomain:               testTrustDomain,
		UseSubscribeToLocalBundle: true,
		MutateSubscribeToLocalBundleResponse: func(resp *upstreamauthorityv1.SubscribeToLocalBundleResponse) {
			if attempts.Add(1) <= 2 {
				// Unparsable root certificate, rejected by the upstream client
				resp.UpstreamX509Roots = []*plugintypes.X509Certificate{{Asn1: []byte("OHNO")}}
			}
		},
	})
	test.initAndActivateUpstreamSignedManager(ctx, upstreamAuthority)
	require.True(t, test.m.IsUpstreamAuthority())
	require.Zero(t, attempts.Load())

	errCh := make(chan error, 1)
	go func() {
		errCh <- test.m.SubscribeToLocalBundle(ctx)
	}()

	// Advance the mock clock through every backoff wait. Returning the
	// subscription error would end the CA rotator task and take the whole
	// server down, so it must be retried until it succeeds.
	for {
		select {
		case err := <-errCh:
			require.NoError(t, err)
			require.GreaterOrEqual(t, attempts.Load(), int32(3), "subscription was not retried")
			return
		case wait := <-test.clock.WaitForAfterCh():
			test.clock.Add(wait)
		case <-ctx.Done():
			t.Fatal("deadline reached waiting for the local bundle subscription to be retried")
		}
	}
}

func TestX509CARotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)

	notifier, notifyCh := fakenotifier.NotifyBundleUpdatedWaiter(t)
	test.setNotifier(notifier)
	test.initAndActivateSelfSignedManager(ctx)

	// Clean updates

	// kick off a goroutine to service bundle update notifications. This is
	// typically handled by Run() but using it would complicate the test.
	test.m.dropBundleUpdated()
	go test.m.ProcessBundleUpdates(ctx)

	// after initialization, we should have a current X509CA but no next.
	first := test.currentX509CA()
	require.Equal(t, journal.Status_ACTIVE, test.currentX509CAStatus())
	assert.Nil(t, test.nextX509CA(), "second X509CA should not be prepared yet")
	require.Equal(t, journal.Status_UNKNOWN, test.nextX509CAStatus())
	test.requireIntermediateRootCA(ctx, t, first.Certificate)

	// Prepare new X509CA. the current X509CA should stay
	// the same but the next X509CA should have been prepared and added to
	// the trust bundle.
	require.NoError(t, test.m.PrepareX509CA(ctx))
	test.requireX509CAEqual(t, first, test.currentX509CA())
	require.Equal(t, journal.Status_ACTIVE, test.currentX509CAStatus())

	second := test.nextX509CA()
	assert.NotNil(t, second, "second X509CA should have been prepared")
	require.Equal(t, journal.Status_PREPARED, test.nextX509CAStatus())
	test.requireIntermediateRootCA(ctx, t, first.Certificate, second.Certificate)

	// we should now have a bundle update notification due to the preparation
	test.waitForBundleUpdatedNotification(ctx, notifyCh)

	// Rotate "next" should become "current" and
	// "next" should be reset.
	require.NoError(t, test.m.RotateX509CA(ctx))
	test.requireX509CAEqual(t, second, test.currentX509CA())
	require.Equal(t, journal.Status_ACTIVE, test.currentX509CAStatus())
	assert.Nil(t, test.nextX509CA())
	require.Equal(t, journal.Status_OLD, test.nextX509CAStatus())

	// Prepare new X509CA. the current X509CA should stay
	// the same but the next X509CA should have been prepared and added to
	// the trust bundle.
	require.NoError(t, test.m.PrepareX509CA(ctx))
	test.requireX509CAEqual(t, second, test.currentX509CA())
	require.Equal(t, journal.Status_ACTIVE, test.currentX509CAStatus())
	third := test.nextX509CA()
	assert.NotNil(t, third, "third X509CA should have been prepared")
	require.Equal(t, journal.Status_PREPARED, test.nextX509CAStatus())
	test.requireIntermediateRootCA(ctx, t, first.Certificate, second.Certificate, third.Certificate)

	// we should now have another bundle update notification due to the preparation
	test.waitForBundleUpdatedNotification(ctx, notifyCh)

	// Rotate again, "next" should become "current" and
	// "next" should be reset.
	require.NoError(t, test.m.RotateX509CA(ctx))
	test.requireX509CAEqual(t, third, test.currentX509CA())
	require.Equal(t, journal.Status_ACTIVE, test.currentX509CAStatus())
	assert.Nil(t, test.nextX509CA())
	require.Equal(t, journal.Status_OLD, test.nextX509CAStatus())
}

func TestX509CARotationRejectsExpiredPreparedCA(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)
	test.initAndActivateSelfSignedManager(ctx)
	current := test.currentX509CA()

	require.NoError(t, test.m.PrepareX509CA(ctx))
	expired := test.nextX509CA()
	require.NotNil(t, expired)
	test.clock.Set(expired.NotAfter)

	require.EqualError(t, test.m.RotateX509CA(ctx), "prepared X509 CA has expired")
	test.requireX509CAEqual(t, current, test.currentX509CA())
	require.Nil(t, test.nextX509CA())
	require.Equal(t, journal.Status_OLD, test.nextX509CAStatus())

	require.NoError(t, test.m.PrepareX509CA(ctx))
	replacement := test.nextX509CA()
	require.NotNil(t, replacement)
	require.True(t, replacement.NotAfter.After(test.clock.Now()))
	require.NotEqual(t, expired.Certificate.SubjectKeyId, replacement.Certificate.SubjectKeyId)
}

func TestX509CARotationMetric(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)

	test.initAndActivateSelfSignedManager(ctx)

	// prepare next
	require.NoError(t, test.m.PrepareX509CA(ctx))

	// reset the metrics rotate CA to activate mark
	test.metrics.Reset()
	require.NoError(t, test.m.RotateX509CA(ctx))

	// create expected metrics with ttl from certificate
	expected := fakemetrics.New()
	telemetry_server.IncrActivateX509CAManagerCounter(expected)
	telemetry_server.SetX509CARotateGauge(expected, test.m.c.TrustDomain.Name(), test.currentX509CA().Certificate.NotAfter, test.clock.Now())
	telemetry_server.SetX509CARotateMaxExpirationGauge(expected, test.m.c.TrustDomain.Name(), test.currentX509CA().Certificate.NotAfter)
	telemetry_server.SetX509CARotateMaxTTLGauge(expected, test.m.c.TrustDomain.Name(), test.currentX509CA().Certificate.NotAfter, test.clock.Now())

	require.Equal(t, expected.AllMetrics(), test.metrics.AllMetrics())
}

func TestX509CARotationMaxTTLGaugeIncludesPreparedCA(t *testing.T) {
	ctx := context.Background()
	test := setupTest(t)
	test.initAndActivateSelfSignedManager(ctx)

	test.clock.Set(test.clock.Now().Add(10 * time.Minute))
	test.metrics.Reset()
	require.NoError(t, test.m.PrepareX509CA(ctx))

	expected := fakemetrics.New()
	telemetry_server.SetX509CARotateMaxExpirationGauge(expected, test.m.c.TrustDomain.Name(), test.nextX509CA().NotAfter)
	telemetry_server.SetX509CARotateMaxTTLGauge(expected, test.m.c.TrustDomain.Name(), test.nextX509CA().NotAfter, test.clock.Now())
	for _, metric := range expected.AllMetrics() {
		require.Contains(t, test.metrics.AllMetrics(), metric)
	}
}

func TestJWTKeyRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)

	notifier, notifyCh := fakenotifier.NotifyBundleUpdatedWaiter(t)
	test.setNotifier(notifier)
	test.initAndActivateSelfSignedManager(ctx)

	// kick off a goroutine to service bundle update notifications. This is
	// typically handled by Run() but using it would complicate the test.
	test.m.dropBundleUpdated() // drop bundle update message produce by initialization
	go test.m.ProcessBundleUpdates(ctx)

	// after initialization, we should have a current JWTKey but no next.
	first := test.currentJWTKey()
	require.Equal(t, journal.Status_ACTIVE, test.currentJWTKeyStatus())
	assert.Nil(t, test.nextJWTKey(), "second JWTKey should not be prepared yet")
	require.Equal(t, journal.Status_UNKNOWN, test.nextJWTKeyStatus())
	test.requireBundleJWTKeys(ctx, t, first)

	// prepare next. the current JWTKey should stay
	// the same but the next JWTKey should have been prepared and added to
	// the trust bundle.
	require.NoError(t, test.m.PrepareJWTKey(ctx))
	test.requireJWTKeyEqual(t, first, test.currentJWTKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentJWTKeyStatus())
	second := test.nextJWTKey()
	require.Equal(t, journal.Status_PREPARED, test.nextJWTKeyStatus())
	assert.NotNil(t, second, "second JWTKey should have been prepared")
	test.requireBundleJWTKeys(ctx, t, first, second)

	// we should now have a bundle update notification due to the preparation
	test.waitForBundleUpdatedNotification(ctx, notifyCh)

	// rotate, "next" should become "current" and
	// "next" should be reset.
	test.m.RotateJWTKey(ctx)
	test.requireJWTKeyEqual(t, second, test.currentJWTKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentJWTKeyStatus())
	assert.Nil(t, test.nextJWTKey())
	require.Equal(t, journal.Status_OLD, test.nextJWTKeyStatus())

	// Prepare next, the current JWTKey should stay
	// the same but the next JWTKey should have been prepared and added to
	// the trust bundle.
	require.NoError(t, test.m.PrepareJWTKey(ctx))
	test.requireJWTKeyEqual(t, second, test.currentJWTKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentJWTKeyStatus())
	third := test.nextJWTKey()
	assert.NotNil(t, second, "third JWTKey should have been prepared")
	require.Equal(t, journal.Status_PREPARED, test.nextJWTKeyStatus())
	test.requireBundleJWTKeys(ctx, t, first, second, third)

	// we should now have a bundle update notification due to the preparation
	test.waitForBundleUpdatedNotification(ctx, notifyCh)

	// rotate again. "next" should become "current" and
	// "next" should be reset.
	test.m.RotateJWTKey(ctx)
	test.requireJWTKeyEqual(t, third, test.currentJWTKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentJWTKeyStatus())
	assert.Nil(t, test.nextJWTKey())
	require.Equal(t, journal.Status_OLD, test.nextJWTKeyStatus())
}

func TestWITKeyRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)

	notifier, notifyCh := fakenotifier.NotifyBundleUpdatedWaiter(t)
	test.setNotifier(notifier)
	test.initAndActivateSelfSignedManager(ctx)

	// kick off a goroutine to service bundle update notifications. This is
	// typically handled by Run() but using it would complicate the test.
	test.m.dropBundleUpdated() // drop bundle update message produce by initialization
	go test.m.ProcessBundleUpdates(ctx)

	// after initialization, we should have a current WITKey but no next.
	first := test.currentWITKey()
	require.Equal(t, journal.Status_ACTIVE, test.currentWITKeyStatus())
	assert.Nil(t, test.nextWITKey(), "second WITKey should not be prepared yet")
	require.Equal(t, journal.Status_UNKNOWN, test.nextWITKeyStatus())
	test.requireBundleWITKeys(ctx, t, first)

	// prepare next. the current WITKey should stay
	// the same but the next WITKey should have been prepared and added to
	// the trust bundle.
	require.NoError(t, test.m.PrepareWITKey(ctx))
	test.requireWITKeyEqual(t, first, test.currentWITKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentWITKeyStatus())
	second := test.nextWITKey()
	require.Equal(t, journal.Status_PREPARED, test.nextWITKeyStatus())
	assert.NotNil(t, second, "second WITKey should have been prepared")
	test.requireBundleWITKeys(ctx, t, first, second)

	// we should now have a bundle update notification due to the preparation
	test.waitForBundleUpdatedNotification(ctx, notifyCh)

	// rotate, "next" should become "current" and
	// "next" should be reset.
	test.m.RotateWITKey(ctx)
	test.requireWITKeyEqual(t, second, test.currentWITKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentWITKeyStatus())
	assert.Nil(t, test.nextWITKey())
	require.Equal(t, journal.Status_OLD, test.nextWITKeyStatus())

	// Prepare next, the current WITKey should stay
	// the same but the next WITKey should have been prepared and added to
	// the trust bundle.
	require.NoError(t, test.m.PrepareWITKey(ctx))
	test.requireWITKeyEqual(t, second, test.currentWITKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentWITKeyStatus())
	third := test.nextWITKey()
	assert.NotNil(t, second, "third WITKey should have been prepared")
	require.Equal(t, journal.Status_PREPARED, test.nextWITKeyStatus())
	test.requireBundleWITKeys(ctx, t, first, second, third)

	// we should now have a bundle update notification due to the preparation
	test.waitForBundleUpdatedNotification(ctx, notifyCh)

	// rotate again. "next" should become "current" and
	// "next" should be reset.
	test.m.RotateWITKey(ctx)
	test.requireWITKeyEqual(t, third, test.currentWITKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentWITKeyStatus())
	assert.Nil(t, test.nextWITKey())
	require.Equal(t, journal.Status_OLD, test.nextWITKeyStatus())
}

func TestWAGKeyRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)

	notifier, notifyCh := fakenotifier.NotifyBundleUpdatedWaiter(t)
	test.setNotifier(notifier)
	test.initAndActivateSelfSignedManager(ctx)
	require.NoError(t, test.m.PrepareWAGKey(ctx))
	test.m.ActivateWAGKey(ctx)

	// kick off a goroutine to service bundle update notifications. This is
	// typically handled by Run() but using it would complicate the test.
	test.m.dropBundleUpdated() // drop bundle update message produce by initialization
	go test.m.ProcessBundleUpdates(ctx)

	// after initialization, we should have a current WAGKey but no next.
	first := test.currentWAGKey()
	require.Equal(t, journal.Status_ACTIVE, test.currentWAGKeyStatus())
	assert.Nil(t, test.nextWAGKey(), "second WAGKey should not be prepared yet")
	require.Equal(t, journal.Status_UNKNOWN, test.nextWAGKeyStatus())
	test.requireBundleWAGKeys(ctx, t, first)

	// prepare next. the current WAGKey should stay
	// the same but the next WAGKey should have been prepared and added to
	// the trust bundle.
	require.NoError(t, test.m.PrepareWAGKey(ctx))
	test.requireWAGKeyEqual(t, first, test.currentWAGKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentWAGKeyStatus())
	second := test.nextWAGKey()
	require.Equal(t, journal.Status_PREPARED, test.nextWAGKeyStatus())
	assert.NotNil(t, second, "second WAGKey should have been prepared")
	test.requireBundleWAGKeys(ctx, t, first, second)

	// we should now have a bundle update notification due to the preparation
	test.waitForBundleUpdatedNotificationWithoutWAGKeys(ctx, notifyCh)

	// rotate, "next" should become "current" and
	// "next" should be reset.
	test.m.RotateWAGKey(ctx)
	test.requireWAGKeyEqual(t, second, test.currentWAGKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentWAGKeyStatus())
	assert.Nil(t, test.nextWAGKey())
	require.Equal(t, journal.Status_OLD, test.nextWAGKeyStatus())

	// Prepare next, the current WAGKey should stay
	// the same but the next WAGKey should have been prepared and added to
	// the trust bundle.
	require.NoError(t, test.m.PrepareWAGKey(ctx))
	test.requireWAGKeyEqual(t, second, test.currentWAGKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentWAGKeyStatus())
	third := test.nextWAGKey()
	assert.NotNil(t, second, "third WAGKey should have been prepared")
	require.Equal(t, journal.Status_PREPARED, test.nextWAGKeyStatus())
	test.requireBundleWAGKeys(ctx, t, first, second, third)

	// we should now have a bundle update notification due to the preparation
	test.waitForBundleUpdatedNotificationWithoutWAGKeys(ctx, notifyCh)

	// rotate again. "next" should become "current" and
	// "next" should be reset.
	test.m.RotateWAGKey(ctx)
	test.requireWAGKeyEqual(t, third, test.currentWAGKey())
	require.Equal(t, journal.Status_ACTIVE, test.currentWAGKeyStatus())
	assert.Nil(t, test.nextWAGKey())
	require.Equal(t, journal.Status_OLD, test.nextWAGKeyStatus())
}

func TestPruneBundle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)

	notifier, notifyCh := fakenotifier.NotifyBundleUpdatedWaiter(t)
	test.setNotifier(notifier)
	test.initAndActivateSelfSignedManager(ctx)

	initTime := test.clock.Now()
	prepareSecondTime := initTime.Add(prepareAfter)
	firstExpiresTime := initTime.Add(testCATTL)
	secondExpiresTime := prepareSecondTime.Add(testCATTL)

	// set to change certificate times
	test.clock.Set(prepareSecondTime.Add(time.Minute))

	// prepare to have two bundles
	require.NoError(t, test.m.PrepareJWTKey(ctx))
	require.NoError(t, test.m.PrepareX509CA(ctx))
	require.NoError(t, test.m.PrepareWITKey(ctx))

	firstX509CA := test.currentX509CA()
	firstJWTKey := test.currentJWTKey()
	firstWITKey := test.currentWITKey()
	secondX509CA := test.nextX509CA()
	secondJWTKey := test.nextJWTKey()
	secondWITKey := test.nextWITKey()
	test.requireIntermediateRootCA(ctx, t, firstX509CA.Certificate, secondX509CA.Certificate)
	test.requireBundleJWTKeys(ctx, t, firstJWTKey, secondJWTKey)
	test.requireBundleWITKeys(ctx, t, firstWITKey, secondWITKey)

	// kick off a goroutine to service bundle update notifications. This is
	// typically handled by Run() but using it would complicate the test.
	test.m.dropBundleUpdated() // drop bundle update message produce by initialization
	go test.m.ProcessBundleUpdates(ctx)

	// advance just past the expiration time of the first and prune. nothing
	// should change.
	test.setTimeAndPrune(firstExpiresTime.Add(time.Minute))
	test.requireIntermediateRootCA(ctx, t, firstX509CA.Certificate, secondX509CA.Certificate)
	test.requireBundleJWTKeys(ctx, t, firstJWTKey, secondJWTKey)
	test.requireBundleWITKeys(ctx, t, firstWITKey, secondWITKey)

	// advance beyond the safety threshold of the first, prune, and assert that
	// the first has been pruned
	test.addTimeAndPrune(safetyThresholdBundle)
	test.requireIntermediateRootCA(ctx, t, secondX509CA.Certificate)
	test.requireBundleJWTKeys(ctx, t, secondJWTKey)
	test.requireBundleWITKeys(ctx, t, secondWITKey)

	// we should now have a bundle update notification due to the pruning
	test.waitForBundleUpdatedNotification(ctx, notifyCh)

	// advance beyond the second expiration time, prune, and assert nothing
	// changes because we can't prune out the whole bundle.
	test.clock.Set(secondExpiresTime.Add(time.Minute + safetyThresholdBundle))
	require.EqualError(t, test.m.PruneBundle(context.Background()), "unable to prune bundle: rpc error: code = Unknown desc = prune failed: would prune all certificates")
	test.requireIntermediateRootCA(ctx, t, secondX509CA.Certificate)
	test.requireBundleJWTKeys(ctx, t, secondJWTKey)
	test.requireBundleWITKeys(ctx, t, secondWITKey)
}

func TestPruneCAJournals(t *testing.T) {
	test := setupTest(t)
	test.initSelfSignedManager()

	type testJournal struct {
		Journal
		shouldBePruned bool
	}

	timeNow := test.clock.Now()
	now := timeNow.Unix()
	tomorrow := timeNow.Add(time.Hour * 24).Unix()
	beforeThreshold := timeNow.Add(-safetyThresholdCAJournals).Add(-time.Minute).Unix()

	jc := &journalConfig{
		cat: test.cat,
		log: test.log,
	}
	testCases := []struct {
		name         string
		entries      *journal.Entries
		testJournals []*testJournal
	}{
		{
			name: "no journals with CAs expired before the threshold - no journals to be pruned",
			testJournals: []*testJournal{
				{
					config: jc,
					entries: &journal.Entries{
						X509CAs: []*journal.X509CAEntry{{NotAfter: now}, {NotAfter: tomorrow}},
						JwtKeys: []*journal.JWTKeyEntry{{NotAfter: now}, {NotAfter: tomorrow}},
						WitKeys: []*journal.WITKeyEntry{{NotAfter: now}, {NotAfter: tomorrow}},
					},
				},
				{
					config: jc,
					entries: &journal.Entries{
						X509CAs: []*journal.X509CAEntry{{NotAfter: now}, {NotAfter: tomorrow}},
						JwtKeys: []*journal.JWTKeyEntry{{NotAfter: now}, {NotAfter: tomorrow}},
						WitKeys: []*journal.WITKeyEntry{{NotAfter: now}, {NotAfter: tomorrow}},
					},
				},
			},
		},
		{
			name: "some journals with CAs expired before the threshold, but not all - no journals to be pruned",
			testJournals: []*testJournal{
				{
					config: jc,
					entries: &journal.Entries{
						X509CAs: []*journal.X509CAEntry{{NotAfter: tomorrow}, {NotAfter: beforeThreshold}},
						JwtKeys: []*journal.JWTKeyEntry{{NotAfter: beforeThreshold}, {NotAfter: tomorrow}},
						WitKeys: []*journal.WITKeyEntry{{NotAfter: beforeThreshold}, {NotAfter: tomorrow}},
					},
				},
				{
					config: jc,
					entries: &journal.Entries{
						X509CAs: []*journal.X509CAEntry{{NotAfter: tomorrow}, {NotAfter: beforeThreshold}},
						JwtKeys: []*journal.JWTKeyEntry{{NotAfter: beforeThreshold}, {NotAfter: tomorrow}},
						WitKeys: []*journal.WITKeyEntry{{NotAfter: beforeThreshold}, {NotAfter: tomorrow}},
					},
				},
			},
		},
		{
			name: "all CAs expired before the threshold in a journal - one journal to be pruned",
			testJournals: []*testJournal{
				{
					shouldBePruned: true,
					config:         jc,
					entries: &journal.Entries{
						X509CAs: []*journal.X509CAEntry{{NotAfter: beforeThreshold}, {NotAfter: beforeThreshold}},
						JwtKeys: []*journal.JWTKeyEntry{{NotAfter: beforeThreshold}, {NotAfter: beforeThreshold}},
						WitKeys: []*journal.WITKeyEntry{{NotAfter: beforeThreshold}, {NotAfter: tomorrow}},
					},
				},
				{
					config: jc,
					entries: &journal.Entries{
						X509CAs: []*journal.X509CAEntry{{NotAfter: tomorrow}, {NotAfter: beforeThreshold}},
						JwtKeys: []*journal.JWTKeyEntry{{NotAfter: beforeThreshold}, {NotAfter: tomorrow}},
						WitKeys: []*journal.WITKeyEntry{{NotAfter: beforeThreshold}, {NotAfter: tomorrow}},
					},
				},
			},
		},
	}

	var expectedCAJournals []*datastore.CAJournal
	for _, testCase := range testCases {
		expectedCAJournals = []*datastore.CAJournal{}
		t.Run(testCase.name, func(t *testing.T) {
			// Have a fresh data store in each test case
			test.ds = fakedatastore.New(t)
			test.m.c.Catalog.(*fakeservercatalog.Catalog).SetDataStore(test.ds)

			for _, j := range testCase.testJournals {
				entriesBytes, err := proto.Marshal(j.entries)
				require.NoError(t, err)
				caJournal, err := test.ds.SetCAJournal(ctx, &datastore.CAJournal{
					ActiveX509AuthorityID: "",
					Data:                  entriesBytes,
				})
				require.NoError(t, err)

				if !j.shouldBePruned {
					expectedCAJournals = append(expectedCAJournals, caJournal)
				}
			}

			require.NoError(t, test.m.PruneCAJournals(ctx))
			caJournals, err := test.ds.ListCAJournalsForTesting(ctx)
			require.NoError(t, err)
			require.ElementsMatch(t, expectedCAJournals, caJournals)
		})
	}
}

func TestRunNotifiesBundleLoaded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)
	test.initAndActivateSelfSignedManager(ctx)

	var actual *common.Bundle
	test.setNotifier(fakenotifier.New(t, fakenotifier.Config{
		OnNotifyAndAdviseBundleLoaded: func(bundle *common.Bundle) error {
			actual = bundle
			return nil
		},
	}))

	err := test.m.NotifyBundleLoaded(ctx)
	require.NoError(t, err)

	// make sure the event contained the bundle
	expected := test.fetchBundle(ctx)
	spiretest.RequireProtoEqual(t, expected, actual)
}

func TestRunFailsIfNotifierFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	test := setupTest(t)
	test.initAndActivateSelfSignedManager(ctx)
	test.setNotifier(fakenotifier.New(t, fakenotifier.Config{
		OnNotifyAndAdviseBundleLoaded: func(bundle *common.Bundle) error {
			return errors.New("ohno")
		},
	}))

	err := test.m.NotifyBundleLoaded(ctx)
	require.EqualError(t, err, "one or more notifiers returned an error: rpc error: code = Unknown desc = notifier(fake): ohno")

	entry := test.logHook.LastEntry()
	assert.Equal(t, "fake", entry.Data["notifier"])
	assert.Equal(t, "bundle loaded", entry.Data["event"])
	assert.Equal(t, "rpc error: code = Unknown desc = notifier(fake): ohno", fmt.Sprintf("%v", entry.Data["error"]))
	assert.Equal(t, "Notifier failed to handle event", entry.Message)
}

func TestPreparationThresholdCap(t *testing.T) {
	issuedAt := time.Now()
	notAfter := issuedAt.Add(365 * 24 * time.Hour)

	// Expect the preparation threshold to get capped since 1/2 of the lifetime
	// exceeds the thirty day cap.
	threshold := preparationThreshold(issuedAt, notAfter)
	require.Equal(t, thirtyDays, notAfter.Sub(threshold))
}

func TestActivationThresholdCap(t *testing.T) {
	issuedAt := time.Now()
	notAfter := issuedAt.Add(365 * 24 * time.Hour)

	// Expect the activation threshold to get capped since 1/6 of the lifetime
	// exceeds the seven day cap.
	threshold := keyActivationThreshold(issuedAt, notAfter)
	require.Equal(t, 7*24*time.Hour, notAfter.Sub(threshold))
}

func TestDisableJWTSVIDs(t *testing.T) {
	test := setupTest(t)

	manager, err := NewManager(ctx, test.selfSignedConfig())
	require.NoError(t, err)
	require.NotNil(t, manager)
	assert.False(t, manager.IsJWTSVIDsDisabled())

	config := test.selfSignedConfig()
	config.DisableJWTSVIDs = true

	manager, err = NewManager(ctx, config)
	require.NoError(t, err)
	require.NotNil(t, manager)
	assert.True(t, manager.IsJWTSVIDsDisabled())

	ctx := context.Background()
	require.NoError(t, manager.PrepareJWTKey(ctx))

	manager.ActivateJWTKey(ctx)
	slot := manager.GetCurrentJWTKeySlot()
	require.True(t, slot.IsEmpty())

	manager.RotateJWTKey(ctx)
	slot = manager.GetCurrentJWTKeySlot()
	require.True(t, slot.IsEmpty())
}

func TestDisableWITSVIDs(t *testing.T) {
	test := setupTest(t)

	manager, err := NewManager(ctx, test.selfSignedConfig())
	require.NoError(t, err)
	require.NotNil(t, manager)
	assert.False(t, manager.IsWITSVIDsDisabled())

	config := test.selfSignedConfig()
	config.DisableWITSVIDs = true

	manager, err = NewManager(ctx, config)
	require.NoError(t, err)
	require.NotNil(t, manager)
	assert.True(t, manager.IsWITSVIDsDisabled())

	ctx := context.Background()
	require.NoError(t, manager.PrepareWITKey(ctx))

	manager.ActivateWITKey(ctx)
	slot := manager.GetCurrentWITKeySlot()
	require.True(t, slot.IsEmpty())

	manager.RotateWITKey(ctx)
	slot = manager.GetCurrentWITKeySlot()
	require.True(t, slot.IsEmpty())
}

func TestDisableWAGs(t *testing.T) {
	ctx := context.Background()

	t.Run("enabled by default", func(t *testing.T) {
		test := setupTest(t)
		manager, err := NewManager(ctx, test.selfSignedConfig())
		require.NoError(t, err)
		assert.False(t, manager.IsWAGsDisabled())
	})

	t.Run("disabled does not create keys", func(t *testing.T) {
		test := setupTest(t)
		config := test.selfSignedConfig()
		config.DisableWAGs = true

		manager, err := NewManager(ctx, config)
		require.NoError(t, err)
		require.NotNil(t, manager)
		assert.True(t, manager.IsWAGsDisabled())

		require.NoError(t, manager.PrepareX509CA(ctx))
		manager.ActivateX509CA(ctx)

		require.NoError(t, manager.PrepareWAGKey(ctx))
		manager.ActivateWAGKey(ctx)
		require.True(t, manager.GetCurrentWAGKeySlot().IsEmpty())

		manager.RotateWAGKey(ctx)
		require.True(t, manager.GetCurrentWAGKeySlot().IsEmpty())
		require.True(t, manager.GetNextWAGKeySlot().IsEmpty())

		// No key manager keys are generated and nothing is published
		km := test.cat.GetKeyManager()
		for _, id := range []string{"A", "B"} {
			_, err := km.GetKey(ctx, wagKeyKmKeyID(id))
			require.Equal(t, codes.NotFound, status.Code(err))
		}
		require.Empty(t, test.fetchBundle(ctx).WagSigningKeys)
		require.Nil(t, test.ca.WAGKey())
	})

	t.Run("disabled does not activate journaled key on startup", func(t *testing.T) {
		test := setupTest(t)
		test.initAndActivateSelfSignedManager(ctx)
		require.NoError(t, test.m.PrepareWAGKey(ctx))
		test.m.ActivateWAGKey(ctx)
		require.NotNil(t, test.ca.WAGKey())

		// Restart with WAGs disabled
		test.ca.SetWAGKey(nil)
		config := test.selfSignedConfig()
		config.DisableWAGs = true
		manager, err := NewManager(ctx, config)
		require.NoError(t, err)

		// The journaled key is loaded but not activated
		require.False(t, manager.GetCurrentWAGKeySlot().IsEmpty())
		require.Nil(t, test.ca.WAGKey())
	})
}

func TestAlternateKeyTypes(t *testing.T) {
	expectRSA := func(t *testing.T, signer crypto.Signer, keySize int) {
		publicKey, ok := signer.Public().(*rsa.PublicKey)
		t.Logf("PUBLIC KEY TYPE: %T", signer.Public())
		if assert.True(t, ok, "Signer is not RSA") {
			assert.Equal(t, keySize, publicKey.Size(), "Incorrect key size")
		}
	}

	expectRSA2048 := func(t *testing.T, signer crypto.Signer) {
		expectRSA(t, signer, 256)
	}

	expectRSA4096 := func(t *testing.T, signer crypto.Signer) {
		expectRSA(t, signer, 512)
	}

	expectEC := func(t *testing.T, signer crypto.Signer, keySize int) {
		publicKey, ok := signer.Public().(*ecdsa.PublicKey)
		t.Logf("PUBLIC KEY TYPE: %T", signer.Public())
		if assert.True(t, ok, "Signer is not ECDSA") {
			assert.Equal(t, keySize, publicKey.Params().BitSize, "Incorrect key bit size")
		}
	}

	expectEC256 := func(t *testing.T, signer crypto.Signer) {
		expectEC(t, signer, 256)
	}

	expectEC384 := func(t *testing.T, signer crypto.Signer) {
		expectEC(t, signer, 384)
	}

	expectMLDSA := func(params mldsa.Parameters) func(*testing.T, crypto.Signer) {
		return func(t *testing.T, signer crypto.Signer) {
			publicKey, ok := signer.Public().(*mldsa.PublicKey)
			if assert.True(t, ok, "Signer is not ML-DSA") {
				assert.Equal(t, params, publicKey.Parameters(), "Incorrect ML-DSA parameters")
			}
		}
	}

	testCases := []struct {
		name              string
		upstreamAuthority bool
		x509CAKeyType     keymanager.KeyType
		jwtKeyType        keymanager.KeyType
		witKeyType        keymanager.KeyType
		checkX509CA       func(*testing.T, crypto.Signer)
		checkJWTKey       func(*testing.T, crypto.Signer)
		checkWITKey       func(*testing.T, crypto.Signer)
	}{
		{
			name:          "self-signed with RSA 2048",
			x509CAKeyType: keymanager.RSA2048,
			jwtKeyType:    keymanager.RSA2048,
			witKeyType:    keymanager.RSA2048,
			checkX509CA:   expectRSA2048,
			checkJWTKey:   expectRSA2048,
			checkWITKey:   expectRSA2048,
		},
		{
			name:          "self-signed with RSA 4096",
			x509CAKeyType: keymanager.RSA4096,
			jwtKeyType:    keymanager.RSA4096,
			witKeyType:    keymanager.RSA4096,
			checkX509CA:   expectRSA4096,
			checkJWTKey:   expectRSA4096,
			checkWITKey:   expectRSA4096,
		},
		{
			name:          "self-signed with EC P256",
			x509CAKeyType: keymanager.ECP256,
			jwtKeyType:    keymanager.ECP256,
			witKeyType:    keymanager.ECP256,
			checkX509CA:   expectEC256,
			checkJWTKey:   expectEC256,
			checkWITKey:   expectEC256,
		},
		{
			name:          "self-signed with EC P384",
			x509CAKeyType: keymanager.ECP384,
			jwtKeyType:    keymanager.ECP384,
			witKeyType:    keymanager.ECP384,
			checkX509CA:   expectEC384,
			checkJWTKey:   expectEC384,
			checkWITKey:   expectEC384,
		},
		{
			name:          "self-signed with ML-DSA-44",
			x509CAKeyType: keymanager.MLDSA44,
			jwtKeyType:    keymanager.MLDSA44,
			witKeyType:    keymanager.MLDSA44,
			checkX509CA:   expectMLDSA(mldsa.MLDSA44()),
			checkJWTKey:   expectMLDSA(mldsa.MLDSA44()),
			checkWITKey:   expectMLDSA(mldsa.MLDSA44()),
		},
		{
			name:          "self-signed with ML-DSA-65",
			x509CAKeyType: keymanager.MLDSA65,
			jwtKeyType:    keymanager.MLDSA65,
			witKeyType:    keymanager.MLDSA65,
			checkX509CA:   expectMLDSA(mldsa.MLDSA65()),
			checkJWTKey:   expectMLDSA(mldsa.MLDSA65()),
			checkWITKey:   expectMLDSA(mldsa.MLDSA65()),
		},
		{
			name:          "self-signed with ML-DSA-87",
			x509CAKeyType: keymanager.MLDSA87,
			jwtKeyType:    keymanager.MLDSA87,
			witKeyType:    keymanager.MLDSA87,
			checkX509CA:   expectMLDSA(mldsa.MLDSA87()),
			checkJWTKey:   expectMLDSA(mldsa.MLDSA87()),
			checkWITKey:   expectMLDSA(mldsa.MLDSA87()),
		},
		{
			name:          "self-signed JWT with RSA 2048, X509 with EC P384, and WIT with RSA 4096",
			x509CAKeyType: keymanager.ECP384,
			jwtKeyType:    keymanager.RSA2048,
			witKeyType:    keymanager.RSA4096,
			checkX509CA:   expectEC384,
			checkJWTKey:   expectRSA2048,
			checkWITKey:   expectRSA4096,
		},
		{
			name:              "upstream-signed with RSA 2048",
			upstreamAuthority: true,
			x509CAKeyType:     keymanager.RSA2048,
			jwtKeyType:        keymanager.RSA2048,
			witKeyType:        keymanager.RSA2048,
			checkX509CA:       expectRSA2048,
			checkJWTKey:       expectRSA2048,
			checkWITKey:       expectRSA2048,
		},
		{
			name:              "upstream-signed with RSA 4096",
			upstreamAuthority: true,
			x509CAKeyType:     keymanager.RSA4096,
			jwtKeyType:        keymanager.RSA4096,
			witKeyType:        keymanager.RSA4096,
			checkX509CA:       expectRSA4096,
			checkJWTKey:       expectRSA4096,
			checkWITKey:       expectRSA4096,
		},
		{
			name:              "upstream-signed with EC P256",
			upstreamAuthority: true,
			x509CAKeyType:     keymanager.ECP256,
			jwtKeyType:        keymanager.ECP256,
			witKeyType:        keymanager.ECP256,
			checkX509CA:       expectEC256,
			checkJWTKey:       expectEC256,
			checkWITKey:       expectEC256,
		},
		{
			name:              "upstream-signed with EC P384",
			upstreamAuthority: true,
			x509CAKeyType:     keymanager.ECP384,
			jwtKeyType:        keymanager.ECP384,
			witKeyType:        keymanager.ECP384,
			checkX509CA:       expectEC384,
			checkJWTKey:       expectEC384,
			checkWITKey:       expectEC384,
		},
		{
			name:              "upstream-signed with ML-DSA-65",
			upstreamAuthority: true,
			x509CAKeyType:     keymanager.MLDSA65,
			jwtKeyType:        keymanager.MLDSA65,
			witKeyType:        keymanager.MLDSA65,
			checkX509CA:       expectMLDSA(mldsa.MLDSA65()),
			checkJWTKey:       expectMLDSA(mldsa.MLDSA65()),
			checkWITKey:       expectMLDSA(mldsa.MLDSA65()),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			ctx := context.Background()

			test := setupTest(t)

			c := test.selfSignedConfig()
			c.X509CAKeyType = testCase.x509CAKeyType
			c.JWTKeyType = testCase.jwtKeyType
			c.WITKeyType = testCase.witKeyType

			// Reset the key manager for each test case to ensure a fresh
			// rotation.
			test.cat.SetKeyManager(fakeserverkeymanager.New(t))

			// Optionally provide an upstream authority
			if testCase.upstreamAuthority {
				upstreamAuthority, _ := test.newFakeUpstreamAuthority(t, fakeupstreamauthority.Config{
					TrustDomain: testTrustDomain,
				})
				test.cat.SetUpstreamAuthority(upstreamAuthority)
			}

			manager, err := NewManager(ctx, c)
			require.NoError(t, err)
			test.m = manager

			// Prepare and activate a bundle
			require.NoError(t, test.m.PrepareJWTKey(ctx))
			test.m.ActivateJWTKey(ctx)
			require.NoError(t, test.m.PrepareX509CA(ctx))
			test.m.activateX509CA(ctx)
			require.NoError(t, test.m.PrepareWITKey(ctx))
			test.m.activateWITKey(ctx)

			testCase.checkX509CA(t, test.currentX509CA().Signer)
			testCase.checkJWTKey(t, test.currentJWTKey().Signer)
			testCase.checkWITKey(t, test.currentWITKey().Signer)
		})
	}
}

type x509CAInfo struct {
	Signer        signerInfo
	Certificate   *x509.Certificate
	UpstreamChain []*x509.Certificate
}

type jwtKeyInfo struct {
	Signer   signerInfo
	Kid      string
	NotAfter time.Time
}

type witKeyInfo struct {
	Signer   signerInfo
	Kid      string
	NotAfter time.Time
}

type wagKeyInfo struct {
	Signer   signerInfo
	Kid      string
	NotAfter time.Time
}

type signerInfo struct {
	KeyID     string
	PublicKey []byte
}

type managerTest struct {
	t       *testing.T
	clock   *clock.Mock
	ca      *fakeCA
	log     logrus.FieldLogger
	logHook *test.Hook
	metrics *fakemetrics.FakeMetrics
	dir     string
	km      keymanager.KeyManager
	ds      *fakedatastore.DataStore
	cat     *fakeservercatalog.Catalog
	cc      fakeCC

	m *Manager
}

func setupTest(t *testing.T) *managerTest {
	clock := clock.NewMock(t)
	ca := &fakeCA{
		taintedAuthoritiesCh: make(chan []*x509.Certificate, 1),
	}

	log, logHook := test.NewNullLogger()
	metrics := fakemetrics.New()
	km := fakeserverkeymanager.New(t)
	ds := fakedatastore.New(t)

	cat := fakeservercatalog.New()
	cat.SetKeyManager(km)
	cat.SetDataStore(ds)

	dir := t.TempDir()

	return &managerTest{
		t:       t,
		clock:   clock,
		ca:      ca,
		log:     log,
		logHook: logHook,
		metrics: metrics,
		ds:      ds,
		cat:     cat,
		dir:     dir,
		km:      km,
	}
}

func (m *managerTest) newFakeUpstreamAuthority(t *testing.T, config fakeupstreamauthority.Config) (upstreamauthority.UpstreamAuthority, *fakeupstreamauthority.UpstreamAuthority) {
	config.Clock = m.clock
	return fakeupstreamauthority.Load(t, config)
}

func (m *managerTest) initSelfSignedManager() {
	m.cat.SetUpstreamAuthority(nil)
	manager, err := NewManager(context.Background(), m.selfSignedConfig())
	require.NoError(m.t, err)
	m.m = manager
}

func (m *managerTest) initAndActivateSelfSignedManager(ctx context.Context) {
	m.cat.SetUpstreamAuthority(nil)
	manager, err := NewManager(context.Background(), m.selfSignedConfig())
	require.NoError(m.t, err)

	require.NoError(m.t, manager.PrepareJWTKey(ctx))
	manager.ActivateJWTKey(ctx)
	require.NoError(m.t, manager.PrepareX509CA(ctx))
	manager.ActivateX509CA(ctx)
	require.NoError(m.t, manager.PrepareWITKey(ctx))
	manager.ActivateWITKey(ctx)

	m.m = manager
}

func (m *managerTest) setNotifier(notifier notifier.Notifier) {
	m.cat.AddNotifier(notifier)
}

func (m *managerTest) initUpstreamSignedManager(upstreamAuthority upstreamauthority.UpstreamAuthority) {
	m.cat.SetUpstreamAuthority(upstreamAuthority)

	c := m.selfSignedConfig()
	manager, err := NewManager(context.Background(), c)
	require.NoError(m.t, err)

	m.m = manager
}

func (m *managerTest) initAndActivateUpstreamSignedManager(ctx context.Context, upstreamAuthority upstreamauthority.UpstreamAuthority) {
	m.initUpstreamSignedManager(upstreamAuthority)

	require.NoError(m.t, m.m.PrepareJWTKey(ctx))
	m.m.ActivateJWTKey(ctx)
	require.NoError(m.t, m.m.PrepareX509CA(ctx))
	m.m.ActivateX509CA(ctx)
	require.NoError(m.t, m.m.PrepareWITKey(ctx))
	m.m.ActivateWITKey(ctx)
}

func (m *managerTest) selfSignedConfig() Config {
	return m.selfSignedConfigWithKeyTypes(keymanager.ECP256, keymanager.ECP256, keymanager.ECP256)
}

func (m *managerTest) selfSignedConfigWithKeyTypes(x509CAKeyType, jwtKeyType keymanager.KeyType, witKeyType keymanager.KeyType) Config {
	credBuilder, err := credtemplate.NewBuilder(credtemplate.Config{
		TrustDomain:         testTrustDomain,
		X509CASubject:       pkix.Name{CommonName: "SPIRE"},
		Clock:               m.clock,
		X509CATTL:           testCATTL,
		CredentialComposers: []credentialcomposer.CredentialComposer{&m.cc},
	})
	require.NoError(m.t, err)

	credValidator, err := credvalidator.New(credvalidator.Config{
		TrustDomain: testTrustDomain,
		Clock:       m.clock,
	})
	require.NoError(m.t, err)

	return Config{
		CA:            m.ca,
		Catalog:       m.cat,
		TrustDomain:   testTrustDomain,
		X509CAKeyType: x509CAKeyType,
		JWTKeyType:    jwtKeyType,
		WITKeyType:    witKeyType,
		WAGKeyType:    keymanager.ECP256,
		Metrics:       m.metrics,
		Log:           m.log,
		Clock:         m.clock,
		CredBuilder:   credBuilder,
		CredValidator: credValidator,
	}
}

func (m *managerTest) requireX509CAEqual(t *testing.T, expected, actual *ca.X509CA, msgAndArgs ...any) {
	require.Equal(t, m.getX509CAInfo(expected), m.getX509CAInfo(actual), msgAndArgs...)
}

func (m *managerTest) requireJWTKeyEqual(t *testing.T, expected, actual *ca.JWTKey, msgAndArgs ...any) {
	require.Equal(t, m.getJWTKeyInfo(expected), m.getJWTKeyInfo(actual), msgAndArgs...)
}

func (m *managerTest) requireWITKeyEqual(t *testing.T, expected, actual *ca.WITKey, msgAndArgs ...any) {
	require.Equal(t, m.getWITKeyInfo(expected), m.getWITKeyInfo(actual), msgAndArgs...)
}

func (m *managerTest) requireWAGKeyEqual(t *testing.T, expected, actual *ca.WAGKey, msgAndArgs ...any) {
	require.Equal(t, m.getWAGKeyInfo(expected), m.getWAGKeyInfo(actual), msgAndArgs...)
}

func (m *managerTest) getX509CAInfo(x509CA *ca.X509CA) x509CAInfo {
	if x509CA == nil {
		return x509CAInfo{}
	}
	return x509CAInfo{
		Signer:        m.getSignerInfo(x509CA.Signer),
		Certificate:   x509CA.Certificate,
		UpstreamChain: x509CA.UpstreamChain,
	}
}

func (m *managerTest) getJWTKeyInfo(jwtKey *ca.JWTKey) jwtKeyInfo {
	if jwtKey == nil {
		return jwtKeyInfo{}
	}
	return jwtKeyInfo{
		Signer:   m.getSignerInfo(jwtKey.Signer),
		Kid:      jwtKey.Kid,
		NotAfter: jwtKey.NotAfter,
	}
}

func (m *managerTest) getWITKeyInfo(witKey *ca.WITKey) witKeyInfo {
	if witKey == nil {
		return witKeyInfo{}
	}
	return witKeyInfo{
		Signer:   m.getSignerInfo(witKey.Signer),
		Kid:      witKey.Kid,
		NotAfter: witKey.NotAfter,
	}
}

func (m *managerTest) getWAGKeyInfo(wagKey *ca.WAGKey) wagKeyInfo {
	if wagKey == nil {
		return wagKeyInfo{}
	}
	return wagKeyInfo{
		Signer:   m.getSignerInfo(wagKey.Signer),
		Kid:      wagKey.Kid,
		NotAfter: wagKey.NotAfter,
	}
}

func (m *managerTest) getSignerInfo(signer crypto.Signer) signerInfo {
	ks, ok := signer.(interface{ ID() string })
	require.True(m.t, ok, "signer is not a Key Manager")

	publicKey, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(m.t, err)
	return signerInfo{
		KeyID:     ks.ID(),
		PublicKey: publicKey,
	}
}

func (m *managerTest) requireIntermediateRootCA(ctx context.Context, t *testing.T, rootCAs ...*x509.Certificate) {
	expected := &common.Bundle{}
	for _, rootCA := range rootCAs {
		expected.RootCas = append(expected.RootCas, &common.Certificate{
			DerBytes: rootCA.Raw,
		})
	}

	bundle := m.fetchBundle(ctx)
	spiretest.RequireProtoEqual(t, expected, &common.Bundle{
		RootCas: bundle.RootCas,
	})
}

func (m *managerTest) requireBundleRootCAs(ctx context.Context, t *testing.T, rootCAs ...*x509certificate.X509Authority) {
	expected := &common.Bundle{}
	for _, rootCA := range rootCAs {
		expected.RootCas = append(expected.RootCas, &common.Certificate{
			DerBytes:   rootCA.Certificate.Raw,
			TaintedKey: rootCA.Tainted,
		})
	}

	bundle := m.fetchBundle(ctx)
	spiretest.RequireProtoEqual(t, expected, &common.Bundle{
		RootCas: bundle.RootCas,
	})
}

func (m *managerTest) requireBundleJWTKeys(ctx context.Context, t *testing.T, jwtKeys ...*ca.JWTKey) {
	expected := &common.Bundle{}
	for _, jwtKey := range jwtKeys {
		publicKey, err := publicKeyFromJWTKey(jwtKey)
		require.NoError(m.t, err)
		expected.JwtSigningKeys = append(expected.JwtSigningKeys, publicKey)
	}

	bundle := m.fetchBundle(ctx)
	spiretest.RequireProtoEqual(t, expected, &common.Bundle{
		JwtSigningKeys: bundle.JwtSigningKeys,
	})
}

func (m *managerTest) requireBundleWITKeys(ctx context.Context, t *testing.T, witKeys ...*ca.WITKey) {
	expected := &common.Bundle{}
	for _, witKey := range witKeys {
		publicKey, err := publicKeyFromWITKey(witKey)
		require.NoError(m.t, err)
		expected.WitSigningKeys = append(expected.WitSigningKeys, publicKey)
	}

	bundle := m.fetchBundle(ctx)
	spiretest.RequireProtoEqual(t, expected, &common.Bundle{
		WitSigningKeys: bundle.WitSigningKeys,
	})
}

func (m *managerTest) requireBundleWAGKeys(ctx context.Context, t *testing.T, wagKeys ...*ca.WAGKey) {
	expected := &common.Bundle{}
	for _, wagKey := range wagKeys {
		publicKey, err := publicKeyFromWAGKey(wagKey)
		require.NoError(m.t, err)
		expected.WagSigningKeys = append(expected.WagSigningKeys, publicKey)
	}

	bundle := m.fetchBundle(ctx)
	spiretest.RequireProtoEqual(t, expected, &common.Bundle{
		WagSigningKeys: bundle.WagSigningKeys,
	})
}

func (m *managerTest) createBundle(ctx context.Context) *common.Bundle {
	bundle, err := m.ds.CreateBundle(ctx, &common.Bundle{
		TrustDomainId: testTrustDomain.IDString(),
	})
	require.NoError(m.t, err)
	return bundle
}

func (m *managerTest) fetchBundle(ctx context.Context) *common.Bundle {
	return m.fetchBundleForTrustDomain(ctx, testTrustDomain)
}

func (m *managerTest) fetchBundleForTrustDomain(ctx context.Context, trustDomain spiffeid.TrustDomain) *common.Bundle {
	bundle, err := m.ds.FetchBundle(ctx, trustDomain.IDString())
	require.NoError(m.t, err)
	require.NotNil(m.t, bundle, "missing bundle for trust domain %q", trustDomain.IDString())
	return bundle
}

func (m *managerTest) currentX509CA() *ca.X509CA {
	// ensure that the "active" one matches the current before returning
	m.requireX509CAEqual(m.t, m.m.currentX509CA.x509CA, m.ca.X509CA(), "current X509CA is not active")
	return m.m.currentX509CA.x509CA
}

func (m *managerTest) currentX509CAStatus() journal.Status {
	return m.m.currentX509CA.status
}

func (m *managerTest) currentJWTKey() *ca.JWTKey {
	m.requireJWTKeyEqual(m.t, m.m.currentJWTKey.jwtKey, m.ca.JWTKey(), "current JWTKey is not active")
	return m.m.currentJWTKey.jwtKey
}

func (m *managerTest) currentJWTKeyStatus() journal.Status {
	return m.m.currentJWTKey.status
}

func (m *managerTest) currentWITKey() *ca.WITKey {
	m.requireWITKeyEqual(m.t, m.m.currentWITKey.witKey, m.ca.WITKey(), "current WITKey is not active")
	return m.m.currentWITKey.witKey
}

func (m *managerTest) currentWAGKey() *ca.WAGKey {
	m.requireWAGKeyEqual(m.t, m.m.currentWAGKey.wagKey, m.ca.WAGKey(), "current WAGKey is not active")
	return m.m.currentWAGKey.wagKey
}

func (m *managerTest) currentWITKeyStatus() journal.Status {
	return m.m.currentWITKey.status
}

func (m *managerTest) currentWAGKeyStatus() journal.Status {
	return m.m.currentWAGKey.status
}

func (m *managerTest) nextX509CA() *ca.X509CA {
	return m.m.nextX509CA.x509CA
}

func (m *managerTest) nextX509CAStatus() journal.Status {
	return m.m.nextX509CA.status
}

func (m *managerTest) nextJWTKey() *ca.JWTKey {
	return m.m.nextJWTKey.jwtKey
}

func (m *managerTest) nextJWTKeyStatus() journal.Status {
	return m.m.nextJWTKey.status
}

func (m *managerTest) nextWITKey() *ca.WITKey {
	return m.m.nextWITKey.witKey
}

func (m *managerTest) nextWAGKey() *ca.WAGKey {
	return m.m.nextWAGKey.wagKey
}

func (m *managerTest) nextWITKeyStatus() journal.Status {
	return m.m.nextWITKey.status
}

func (m *managerTest) nextWAGKeyStatus() journal.Status {
	return m.m.nextWAGKey.status
}

func (m *managerTest) setTimeAndPrune(t time.Time) {
	m.clock.Set(t)
	require.NoError(m.t, m.m.PruneBundle(context.Background()))
}

func (m *managerTest) addTimeAndPrune(d time.Duration) {
	m.clock.Add(d)
	require.NoError(m.t, m.m.PruneBundle(context.Background()))
}

func (m *managerTest) wipeJournal(t *testing.T) {
	// Have a clean datastore.
	m.ds = fakedatastore.New(t)
	m.cat.SetDataStore(m.ds)
}

func (m *managerTest) waitForBundleUpdatedNotification(ctx context.Context, ch <-chan *common.Bundle) {
	select {
	case <-ctx.Done():
		assert.FailNow(m.t, "timed out waiting for bundle update notification")
	case actual := <-ch:
		expected := m.fetchBundle(ctx)
		spiretest.RequireProtoEqual(m.t, expected, actual)
	}
}

// waitForBundleUpdatedNotificationWithoutWAGKeys waits for a bundle update
// notification and asserts that WAG keys are not propagated to notifiers.
func (m *managerTest) waitForBundleUpdatedNotificationWithoutWAGKeys(ctx context.Context, ch <-chan *common.Bundle) {
	select {
	case <-ctx.Done():
		assert.FailNow(m.t, "timed out waiting for bundle update notification")
	case actual := <-ch:
		expected := m.fetchBundle(ctx)
		require.NotEmpty(m.t, expected.WagSigningKeys)
		expected.WagSigningKeys = nil
		spiretest.RequireProtoEqual(m.t, expected, actual)
	}
}

func (m *managerTest) countLogEntries(level logrus.Level, message string) int { //nolint:unparam
	count := 0
	for _, e := range m.logHook.AllEntries() {
		if e.Message == message && level == e.Level {
			count++
		}
	}
	return count
}

func (m *managerTest) validateSelfSignedX509CA(bundle *x509.Certificate, signer crypto.Signer) {
	credValidator, err := credvalidator.New(credvalidator.Config{
		TrustDomain: testTrustDomain,
		Clock:       m.clock,
	})
	require.NoError(m.t, err)

	validator := ca.X509CAValidator{
		TrustDomain:   testTrustDomain,
		CredValidator: credValidator,
		Signer:        signer,
	}
	require.NoError(m.t, validator.ValidateSelfSignedX509CA(bundle))
}

type fakeCA struct {
	mu     sync.Mutex
	x509CA *ca.X509CA
	jwtKey *ca.JWTKey
	witKey *ca.WITKey
	wagKey *ca.WAGKey

	taintedAuthoritiesCh chan []*x509.Certificate
}

func (s *fakeCA) X509CA() *ca.X509CA {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.x509CA
}

func (s *fakeCA) SetX509CA(x509CA *ca.X509CA) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.x509CA = x509CA
}

func (s *fakeCA) JWTKey() *ca.JWTKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jwtKey
}

func (s *fakeCA) SetJWTKey(jwtKey *ca.JWTKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jwtKey = jwtKey
}

func (s *fakeCA) WITKey() *ca.WITKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.witKey
}

func (s *fakeCA) SetWITKey(witKey *ca.WITKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.witKey = witKey
}

func (s *fakeCA) WAGKey() *ca.WAGKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wagKey
}

func (s *fakeCA) SetWAGKey(wagKey *ca.WAGKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wagKey = wagKey
}

func (s *fakeCA) NotifyTaintedX509Authorities(taintedAuthorities []*x509.Certificate) {
	s.taintedAuthoritiesCh <- taintedAuthorities
}

type fakeCC struct {
	catalog.PluginInfo

	policies []x509.OID
}

func (cc fakeCC) ComposeServerX509CA(_ context.Context, attributes credentialcomposer.X509CAAttributes) (credentialcomposer.X509CAAttributes, error) {
	attributes.Policies = append(attributes.Policies, cc.policies...)
	return attributes, nil
}

func (cc fakeCC) ComposeServerX509SVID(_ context.Context, attributes credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	return attributes, nil
}

func (cc fakeCC) ComposeAgentX509SVID(_ context.Context, _ spiffeid.ID, _ crypto.PublicKey, attributes credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	return attributes, nil
}

func (cc fakeCC) ComposeWorkloadX509SVID(_ context.Context, _ spiffeid.ID, _ crypto.PublicKey, attributes credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	return attributes, nil
}

func (cc fakeCC) ComposeWorkloadJWTSVID(_ context.Context, _ spiffeid.ID, attributes credentialcomposer.JWTSVIDAttributes) (credentialcomposer.JWTSVIDAttributes, error) {
	return attributes, nil
}
