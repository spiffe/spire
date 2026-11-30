package workloadx509

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	tpmclient "github.com/google/go-tpm-tools/client"
	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/legacy/tpm2"
	workloadx509v1 "github.com/spiffe/spire/proto/private/agent/workloadx509/v1"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const workloadID = "spiffe://example.org/workload"

func TestIssueX509SVID(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"first caller", "second caller"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key, csr := newCSR(t)
			selectors := []*common.Selector{{Type: "test", Value: name}}
			manager := &fakeManager{
				match: func(got []*common.Selector) []*common.RegistrationEntry {
					require.Equal(t, selectors, got)
					return []*common.RegistrationEntry{{EntryId: "entry", SpiffeId: workloadID}}
				},
				issue: func(entryID string, got []byte) ([]byte, int64, error) {
					require.Equal(t, "entry", entryID)
					require.Equal(t, csr, got)
					return issueCertificate(t, workloadID, key.Public())
				},
			}
			handler := New(fakeAttestor{selectors: selectors}, manager, allowRequests{})
			resp, err := handler.IssueX509SVID(t.Context(), request(csr))
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(resp.GetX509Svid())
			require.NoError(t, err)
			require.True(t, key.PublicKey.Equal(cert.PublicKey))
			require.Equal(t, workloadID, cert.URIs[0].String())
			require.Equal(t, cert.NotAfter.Unix(), resp.GetExpiresAt())
		})
	}
}

func TestIssueX509SVIDWithTPMKey(t *testing.T) {
	sim, err := simulator.Get()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sim.Close()) })

	template := tpmclient.AKTemplateECC()
	template.Attributes &^= tpm2.FlagRestricted
	key, err := tpmclient.NewKey(sim, tpm2.HandleOwner, template)
	require.NoError(t, err)
	t.Cleanup(key.Close)
	signer, err := key.GetSigner()
	require.NoError(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, signer)
	require.NoError(t, err)

	manager := &fakeManager{
		match: func([]*common.Selector) []*common.RegistrationEntry {
			return []*common.RegistrationEntry{{EntryId: "entry", SpiffeId: workloadID}}
		},
		issue: func(_ string, der []byte) ([]byte, int64, error) {
			request, err := x509.ParseCertificateRequest(der)
			require.NoError(t, err)
			require.NoError(t, request.CheckSignature())
			return issueCertificate(t, workloadID, request.PublicKey)
		},
	}
	handler := New(fakeAttestor{}, manager, allowRequests{})
	resp, err := handler.IssueX509SVID(t.Context(), request(csr))
	require.NoError(t, err)

	leaf, err := x509.ParseCertificate(resp.GetX509Svid())
	require.NoError(t, err)
	publicKey, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok)
	digest := sha256.Sum256([]byte("prove possession of the issued certificate key"))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	require.True(t, ecdsa.VerifyASN1(publicKey, digest[:], signature))
}

func TestIssueX509SVIDRejectsInvalidRequests(t *testing.T) {
	t.Parallel()
	_, csr := newCSR(t)
	badSignature := append([]byte(nil), csr...)
	badSignature[len(badSignature)-1] ^= 1
	authorized := []*common.RegistrationEntry{{EntryId: "entry", SpiffeId: workloadID}}
	tests := []struct {
		name      string
		request   *workloadx509v1.IssueX509SVIDRequest
		attestErr error
		limitErr  error
		entries   []*common.RegistrationEntry
		code      codes.Code
	}{
		{name: "missing ID", request: &workloadx509v1.IssueX509SVIDRequest{Csr: csr}, code: codes.InvalidArgument},
		{name: "missing CSR", request: request(nil), code: codes.InvalidArgument},
		{name: "oversized CSR", request: request(make([]byte, maxCSRSize+1)), code: codes.InvalidArgument},
		{name: "malformed CSR", request: request([]byte("bad")), entries: authorized, code: codes.InvalidArgument},
		{name: "invalid signature", request: request(badSignature), entries: authorized, code: codes.InvalidArgument},
		{name: "attestation failed", request: request(csr), attestErr: errors.New("failed"), code: codes.Unavailable},
		{
			name: "rate limited", request: request(csr),
			limitErr: status.Error(codes.ResourceExhausted, "limited"), code: codes.ResourceExhausted,
		},
		{
			name: "different identity", request: request(csr), code: codes.PermissionDenied,
			entries: []*common.RegistrationEntry{{EntryId: "entry", SpiffeId: "spiffe://example.org/other"}},
		},
		{
			name: "ambiguous identity", request: request(csr), code: codes.FailedPrecondition,
			entries: []*common.RegistrationEntry{
				{EntryId: "first", SpiffeId: workloadID},
				{EntryId: "second", SpiffeId: workloadID},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			manager := &fakeManager{
				match: func([]*common.Selector) []*common.RegistrationEntry { return tt.entries },
				issue: func(string, []byte) ([]byte, int64, error) {
					t.Fatal("invalid request reached the issuer")
					return nil, 0, nil
				},
			}
			handler := New(fakeAttestor{err: tt.attestErr}, manager, allowRequests{err: tt.limitErr})
			resp, err := handler.IssueX509SVID(t.Context(), tt.request)
			require.Equal(t, tt.code, status.Code(err))
			require.Nil(t, resp)
		})
	}
}

func TestIssueX509SVIDRejectsMismatchedCertificate(t *testing.T) {
	t.Parallel()
	key, csr := newCSR(t)
	otherKey, _ := newCSR(t)
	tests := []struct {
		name      string
		id        string
		publicKey crypto.PublicKey
	}{
		{name: "public key", id: workloadID, publicKey: otherKey.Public()},
		{name: "SPIFFE ID", id: "spiffe://example.org/other", publicKey: key.Public()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			manager := &fakeManager{
				match: func([]*common.Selector) []*common.RegistrationEntry {
					return []*common.RegistrationEntry{{EntryId: "entry", SpiffeId: workloadID}}
				},
				issue: func(string, []byte) ([]byte, int64, error) {
					return issueCertificate(t, tt.id, tt.publicKey)
				},
			}
			handler := New(fakeAttestor{}, manager, allowRequests{})
			resp, err := handler.IssueX509SVID(t.Context(), request(csr))
			require.Equal(t, codes.Internal, status.Code(err))
			require.Nil(t, resp)
		})
	}
}

type fakeAttestor struct {
	selectors []*common.Selector
	err       error
}

func (a fakeAttestor) Attest(context.Context) ([]*common.Selector, error) {
	return a.selectors, a.err
}

type fakeManager struct {
	match func([]*common.Selector) []*common.RegistrationEntry
	issue func(string, []byte) ([]byte, int64, error)
}

func (m *fakeManager) MatchingRegistrationEntries(selectors []*common.Selector) []*common.RegistrationEntry {
	return m.match(selectors)
}

func (m *fakeManager) IssueWorkloadX509SVID(_ context.Context, entryID string, csr []byte) ([]byte, int64, error) {
	return m.issue(entryID, csr)
}

type allowRequests struct{ err error }

func (l allowRequests) RateLimit(string, []*common.Selector) error { return l.err }

func request(csr []byte) *workloadx509v1.IssueX509SVIDRequest {
	return &workloadx509v1.IssueX509SVIDRequest{SpiffeId: workloadID, Csr: csr}
}

func newCSR(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	// The CSR's identity is not authoritative. The test issuer uses the registration entry.
	uri, err := url.Parse("spiffe://example.org/in-csr")
	require.NoError(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: []*url.URL{uri}}, key)
	require.NoError(t, err)
	return key, csr
}

func issueCertificate(t *testing.T, id string, publicKey crypto.PublicKey) ([]byte, int64, error) {
	t.Helper()
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	uri, err := url.Parse(id)
	require.NoError(t, err)
	now := time.Now().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		URIs:                  []*url.URL{uri},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	chain, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, issuer)
	return chain, template.NotAfter.Unix(), err
}
