package svid_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	svidv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/svid/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire/pkg/common/idutil"
	"github.com/spiffe/spire/pkg/common/jwtsvid"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/common/x509util"
	"github.com/spiffe/spire/pkg/server/api"
	"github.com/spiffe/spire/pkg/server/api/middleware"
	"github.com/spiffe/spire/pkg/server/api/rpccontext"
	svid "github.com/spiffe/spire/pkg/server/api/svid/v1"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/spiffe/spire/test/fakes/fakedatastore"
	"github.com/spiffe/spire/test/fakes/fakeserverca"
	"github.com/spiffe/spire/test/grpctest"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/spiffe/spire/test/testkey"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	testKey    = testkey.MustEC256()
	td         = spiffeid.RequireTrustDomainFromString("example.org")
	agentID    = spiffeid.RequireFromPath(td, "/agent")
	workloadID = spiffeid.RequireFromPath(td, "/workload1")
)

func TestServiceMintX509SVID(t *testing.T) {
	test := setupServiceTest(t)
	defer test.Cleanup()

	now := test.ca.Clock().Now().UTC()
	expiredAt := now.Add(test.ca.X509SVIDTTL())
	expiresAtStr := expiredAt.Format(time.RFC3339)
	customExpiresAt := now.Add(20 * time.Minute)
	expiresAtCustomStr := customExpiresAt.Format(time.RFC3339)

	for _, tt := range []struct {
		name        string
		code        codes.Code
		csrTemplate *x509.CertificateRequest
		dns         []string
		err         string
		expiredAt   time.Time
		subject     string
		ttl         time.Duration
		failMinting bool
		mutateCSR   func([]byte) []byte
		expectLogs  func([]byte) []spiretest.LogEntry
	}{
		{
			name: "success",
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{workloadID.URL()},
			},
			expiredAt: expiredAt,
			subject:   "O=SPIRE,C=US",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:    "success",
							telemetry.Type:      "audit",
							telemetry.SPIFFEID:  "spiffe://example.org/workload1",
							telemetry.Csr:       api.HashByte(csr),
							telemetry.TTL:       "0",
							telemetry.DNSName:   "",
							telemetry.Subject:   "",
							telemetry.ExpiresAt: expiresAtStr,
						},
					},
				}
			},
		},
		{
			name: "custom ttl with rotation warning",
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{workloadID.URL()},
			},
			expiredAt: customExpiresAt,
			subject:   "O=SPIRE,C=US",
			ttl:       20 * time.Minute,
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					lifetimeWarning(telemetry.X509SVIDTTL, "1200", logrus.Fields{
						telemetry.SPIFFEID: "spiffe://example.org/workload1",
						telemetry.DNSName:  "",
						telemetry.Subject:  "",
					}),
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:    "success",
							telemetry.Type:      "audit",
							telemetry.SPIFFEID:  "spiffe://example.org/workload1",
							telemetry.Csr:       api.HashByte(csr),
							telemetry.TTL:       "1200",
							telemetry.DNSName:   "",
							telemetry.Subject:   "",
							telemetry.ExpiresAt: expiresAtCustomStr,
						},
					},
				}
			},
		},
		{
			name: "custom dns",
			csrTemplate: &x509.CertificateRequest{
				URIs:     []*url.URL{workloadID.URL()},
				DNSNames: []string{"dns1", "dns2"},
			},
			dns:       []string{"dns1", "dns2"},
			expiredAt: expiredAt,
			subject:   "CN=dns1,O=SPIRE,C=US",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:    "success",
							telemetry.Type:      "audit",
							telemetry.SPIFFEID:  "spiffe://example.org/workload1",
							telemetry.Csr:       api.HashByte(csr),
							telemetry.TTL:       "0",
							telemetry.DNSName:   "dns1,dns2",
							telemetry.Subject:   "",
							telemetry.ExpiresAt: expiresAtStr,
						},
					},
				}
			},
		},
		{
			name: "custom subject",
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{workloadID.URL()},
				Subject: pkix.Name{
					Country:      []string{"US", "EN"},
					Organization: []string{"ORG"},
				},
			},
			expiredAt: expiredAt,
			subject:   "O=ORG,C=EN+C=US",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:    "success",
							telemetry.Type:      "audit",
							telemetry.SPIFFEID:  "spiffe://example.org/workload1",
							telemetry.Csr:       api.HashByte(csr),
							telemetry.TTL:       "0",
							telemetry.DNSName:   "",
							telemetry.Subject:   "O=ORG,C=EN+C=US",
							telemetry.ExpiresAt: expiresAtStr,
						},
					},
				}
			},
		},
		{
			name: "custom subject and dns",
			csrTemplate: &x509.CertificateRequest{
				URIs:     []*url.URL{workloadID.URL()},
				DNSNames: []string{"dns1", "dns2"},
				Subject: pkix.Name{
					Country:      []string{"US", "EN"},
					Organization: []string{"ORG"},
				},
			},
			dns:       []string{"dns1", "dns2"},
			expiredAt: expiredAt,
			subject:   "CN=dns1,O=ORG,C=EN+C=US",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:    "success",
							telemetry.Type:      "audit",
							telemetry.SPIFFEID:  "spiffe://example.org/workload1",
							telemetry.Csr:       api.HashByte(csr),
							telemetry.TTL:       "0",
							telemetry.DNSName:   "dns1,dns2",
							telemetry.Subject:   "O=ORG,C=EN+C=US",
							telemetry.ExpiresAt: expiresAtStr,
						},
					},
				}
			},
		},
		{
			name: "no CSR",
			code: codes.InvalidArgument,
			err:  "missing CSR",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: missing CSR",
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: "missing CSR",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TTL:           "0",
						},
					},
				}
			},
		},
		{
			name: "malformed CSR",
			code: codes.InvalidArgument,
			mutateCSR: func(csr []byte) []byte {
				return []byte{1, 2, 3}
			},
			err: "malformed CSR: asn1:",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				_, err := x509.ParseCertificateRequest(csr)

				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: malformed CSR",
						Data: logrus.Fields{
							logrus.ErrorKey: err.Error(),
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: fmt.Sprintf("malformed CSR: %v", err),
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TTL:           "0",
						},
					},
				}
			},
		},
		{
			name: "invalid signature",
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{workloadID.URL()},
			},
			mutateCSR: func(csr []byte) []byte {
				// 4 bytes from the end should be back far enough to be in the
				// signature bytes.
				csr[len(csr)-4]++
				return csr
			},
			code: codes.InvalidArgument,
			err:  "failed to verify CSR signature",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: failed to verify CSR signature",
						Data: logrus.Fields{
							logrus.ErrorKey: "x509: ECDSA verification failure",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: "failed to verify CSR signature: x509: ECDSA verification failure",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TTL:           "0",
						},
					},
				}
			},
		},
		{
			name: "no URIs",
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{},
			},
			code: codes.InvalidArgument,
			err:  "CSR URI SAN is required",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: CSR URI SAN is required",
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: "CSR URI SAN is required",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TTL:           "0",
						},
					},
				}
			},
		},
		{
			name: "multiple URIs",
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{
					workloadID.URL(),
					{Scheme: "spiffe", Host: "example.org", Path: "/workload2"},
				},
			},
			code: codes.InvalidArgument,
			err:  "only one URI SAN is expected",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: only one URI SAN is expected",
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: "only one URI SAN is expected",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TTL:           "0",
						},
					},
				}
			},
		},
		{
			name: "invalid SPIFFE ID",
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{
					{Scheme: "http", Host: "localhost"},
				},
			},
			code: codes.InvalidArgument,
			err:  "CSR URI SAN is invalid: scheme is missing or invalid",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: CSR URI SAN is invalid",
						Data: logrus.Fields{
							logrus.ErrorKey: "scheme is missing or invalid",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: "CSR URI SAN is invalid: scheme is missing or invalid",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TTL:           "0",
						},
					},
				}
			},
		},
		{
			name: "different trust domain",
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{{Scheme: "spiffe", Host: "another.org", Path: "/workload1"}},
			},
			code: codes.InvalidArgument,
			err:  `CSR URI SAN is invalid: "spiffe://another.org/workload1" is not a member of trust domain "example.org"`,
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: CSR URI SAN is invalid",
						Data: logrus.Fields{
							logrus.ErrorKey: `"spiffe://another.org/workload1" is not a member of trust domain "example.org"`,
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: `CSR URI SAN is invalid: "spiffe://another.org/workload1" is not a member of trust domain "example.org"`,
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TTL:           "0",
						},
					},
				}
			},
		},
		{
			name: "SPIFFE ID is not for a workload in the trust domain",
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{{Scheme: "spiffe", Host: "example.org"}},
			},
			code: codes.InvalidArgument,
			err:  `CSR URI SAN is invalid: "spiffe://example.org" is not a workload in trust domain "example.org"; path is empty`,
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: CSR URI SAN is invalid",
						Data: logrus.Fields{
							logrus.ErrorKey: `"spiffe://example.org" is not a workload in trust domain "example.org"; path is empty`,
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: `CSR URI SAN is invalid: "spiffe://example.org" is not a workload in trust domain "example.org"; path is empty`,
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TTL:           "0",
						},
					},
				}
			},
		},
		{
			name: "invalid DNS",
			csrTemplate: &x509.CertificateRequest{
				URIs:     []*url.URL{workloadID.URL()},
				DNSNames: []string{"abc-"},
			},
			code: codes.InvalidArgument,
			err:  "CSR DNS name is invalid: idna error",
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: CSR DNS name is invalid",
						Data: logrus.Fields{
							logrus.ErrorKey: "idna error\nidna: invalid label \"abc-\"",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: "CSR DNS name is invalid: idna error\nidna: invalid label \"abc-\"",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TTL:           "0",
						},
					},
				}
			},
		},
		{
			name: "signing fails",
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{workloadID.URL()},
			},
			code:        codes.Internal,
			err:         "failed to sign X509-SVID: oh no",
			failMinting: true,
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Failed to sign X509-SVID",
						Data: logrus.Fields{
							logrus.ErrorKey: "oh no",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "Internal",
							telemetry.StatusMessage: "failed to sign X509-SVID: oh no",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TTL:           "0",
						},
					},
				}
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			test.logHook.Reset()

			if tt.failMinting {
				test.ca.SetError(errors.New("oh no"))
			}

			// Create CSR
			var csr []byte
			if tt.csrTemplate != nil {
				csr = createCSR(t, tt.csrTemplate)
			}
			if tt.mutateCSR != nil {
				csr = tt.mutateCSR(csr)
			}

			// Mint CSR
			resp, err := test.client.MintX509SVID(context.Background(), &svidv1.MintX509SVIDRequest{
				Csr: csr,
				Ttl: int32(tt.ttl / time.Second),
			})
			expectLogs := tt.expectLogs(csr)
			spiretest.AssertLogs(t, test.logHook.AllEntries(), expectLogs)
			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				require.Nil(t, resp)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.NotNil(t, resp.Svid)

			certChain, err := x509util.RawCertsToCertificates(resp.Svid.CertChain)
			require.NoError(t, err)
			require.NotEmpty(t, certChain)
			svid := certChain[0]

			id, err := api.TrustDomainWorkloadIDFromProto(context.Background(), td, resp.Svid.Id)
			require.NoError(t, err)

			require.Equal(t, workloadID, id)
			require.Equal(t, []*url.URL{workloadID.URL()}, svid.URIs)

			require.Equal(t, tt.expiredAt.Unix(), resp.Svid.ExpiresAt)
			require.Equal(t, tt.expiredAt, svid.NotAfter)

			if len(tt.dns) > 0 {
				require.Equal(t, tt.dns[0], svid.Subject.CommonName)
			}
			require.Equal(t, tt.dns, svid.DNSNames)
			require.Equal(t, tt.subject, svid.Subject.String())
		})
	}
}

func TestServiceMintJWTSVID(t *testing.T) {
	test := setupServiceTest(t)
	defer test.Cleanup()

	now := test.ca.Clock().Now().UTC()
	issuedAt := now
	expiresAt := now.Add(test.ca.JWTSVIDTTL())

	for _, tt := range []struct {
		name string

		code            codes.Code
		err             string
		expiresAt       time.Time
		id              spiffeid.ID
		ttl             time.Duration
		disableJWTSVIDs bool
		failMinting     bool
		audience        []string
		expectLogs      []spiretest.LogEntry
	}{
		{
			name:      "success",
			audience:  []string{"AUDIENCE"},
			expiresAt: expiresAt,
			id:        workloadID,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:   "success",
						telemetry.Type:     "audit",
						telemetry.Audience: "AUDIENCE",
						telemetry.SPIFFEID: "spiffe://example.org/workload1",
						telemetry.TTL:      "0",
					},
				},
			},
		},
		{
			name:      "success custom TTL with rotation warning",
			audience:  []string{"AUDIENCE"},
			ttl:       20 * time.Minute,
			expiresAt: now.Add(20 * time.Minute),
			id:        workloadID,
			expectLogs: []spiretest.LogEntry{
				lifetimeWarning(telemetry.JWTSVIDTTL, "1200", logrus.Fields{
					telemetry.SPIFFEID: "spiffe://example.org/workload1",
					telemetry.TTL:      "1200",
					telemetry.Audience: "AUDIENCE",
				}),
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:   "success",
						telemetry.Type:     "audit",
						telemetry.Audience: "AUDIENCE",
						telemetry.SPIFFEID: "spiffe://example.org/workload1",
						telemetry.TTL:      "1200",
					},
				},
			},
		},
		{
			name:     "bad id",
			code:     codes.InvalidArgument,
			audience: []string{"AUDIENCE"},
			id:       spiffeid.ID{},
			err:      "invalid SPIFFE ID: trust domain is missing",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid SPIFFE ID",
					Data: logrus.Fields{
						logrus.ErrorKey: "trust domain is missing",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "InvalidArgument",
						telemetry.StatusMessage: "invalid SPIFFE ID: trust domain is missing",
						telemetry.Audience:      "AUDIENCE",
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name:     "invalid trust domain",
			code:     codes.InvalidArgument,
			audience: []string{"AUDIENCE"},
			id:       spiffeid.RequireFromString("spiffe://invalid.test/workload1"),
			err:      `invalid SPIFFE ID: "spiffe://invalid.test/workload1" is not a member of trust domain "example.org"`,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid SPIFFE ID",
					Data: logrus.Fields{
						logrus.ErrorKey: `"spiffe://invalid.test/workload1" is not a member of trust domain "example.org"`,
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "InvalidArgument",
						telemetry.StatusMessage: `invalid SPIFFE ID: "spiffe://invalid.test/workload1" is not a member of trust domain "example.org"`,
						telemetry.Audience:      "AUDIENCE",
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name:     "SPIFFE ID is not for a workload in the trust domain",
			code:     codes.InvalidArgument,
			audience: []string{"AUDIENCE"},
			id:       spiffeid.RequireFromString("spiffe://invalid.test"),
			err:      `invalid SPIFFE ID: "spiffe://invalid.test" is not a member of trust domain "example.org"`,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid SPIFFE ID",
					Data: logrus.Fields{
						logrus.ErrorKey: `"spiffe://invalid.test" is not a member of trust domain "example.org"`,
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "InvalidArgument",
						telemetry.StatusMessage: `invalid SPIFFE ID: "spiffe://invalid.test" is not a member of trust domain "example.org"`,
						telemetry.Audience:      "AUDIENCE",
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name:      "no audience",
			code:      codes.InvalidArgument,
			err:       "at least one audience is required",
			expiresAt: expiresAt,
			id:        workloadID,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: at least one audience is required",
					Data: logrus.Fields{
						telemetry.SPIFFEID: "spiffe://example.org/workload1",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "InvalidArgument",
						telemetry.StatusMessage: "at least one audience is required",
						telemetry.SPIFFEID:      "spiffe://example.org/workload1",
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name:        "fails minting",
			code:        codes.Internal,
			audience:    []string{"AUDIENCE"},
			err:         "failed to sign JWT-SVID: oh no",
			failMinting: true,
			expiresAt:   expiresAt,
			id:          workloadID,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Failed to sign JWT-SVID",
					Data: logrus.Fields{
						logrus.ErrorKey:    "oh no",
						telemetry.SPIFFEID: "spiffe://example.org/workload1",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "Internal",
						telemetry.StatusMessage: "failed to sign JWT-SVID: oh no",
						telemetry.Audience:      "AUDIENCE",
						telemetry.SPIFFEID:      "spiffe://example.org/workload1",
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name:            "jwt is disabled",
			disableJWTSVIDs: true,
			code:            codes.Unimplemented,
			audience:        []string{"AUDIENCE"},
			expiresAt:       expiresAt,
			id:              workloadID,
			err:             "JWT functionality is disabled",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "JWT functionality is disabled",
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "Unimplemented",
						telemetry.StatusMessage: "JWT functionality is disabled",
					},
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			test.logHook.Reset()

			test.ca.SetDisableJWTSVIDs(tt.disableJWTSVIDs)
			if tt.failMinting {
				test.ca.SetError(errors.New("oh no"))
			}

			resp, err := test.client.MintJWTSVID(context.Background(), &svidv1.MintJWTSVIDRequest{
				Id:       api.ProtoFromID(tt.id),
				Audience: tt.audience,
				Ttl:      int32(tt.ttl / time.Second),
			})

			spiretest.AssertLogs(t, test.logHook.AllEntries(), tt.expectLogs)
			// Check for expected errors
			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				require.Nil(t, resp)

				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)

			// Verify response
			verifyJWTSVIDResponse(t, resp.Svid, tt.id, tt.audience, issuedAt, tt.expiresAt, expiresAt, tt.ttl)
		})
	}
}

func TestServiceMintWITSVID(t *testing.T) {
	test := setupServiceTest(t)
	defer test.Cleanup()

	now := test.ca.Clock().Now().UTC()
	issuedAt := now
	expiresAt := now.Add(test.ca.WITSVIDTTL())

	for _, tt := range []struct {
		name string

		code             codes.Code
		err              string
		expiresAt        time.Time
		id               spiffeid.ID
		curve            elliptic.Curve
		signingAlgorithm string
		ttl              time.Duration
		disableWITSVIDs  bool
		failMinting      bool
		expectLogs       []spiretest.LogEntry
	}{
		{
			name:      "success",
			expiresAt: expiresAt,
			id:        workloadID,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:   "success",
						telemetry.Type:     "audit",
						telemetry.SPIFFEID: "spiffe://example.org/workload1",
						telemetry.TTL:      "0",
					},
				},
			},
		},
		{
			name:      "success custom TTL with rotation warning",
			ttl:       20 * time.Minute,
			expiresAt: now.Add(20 * time.Minute),
			id:        workloadID,
			expectLogs: []spiretest.LogEntry{
				lifetimeWarning(telemetry.WITSVIDTTL, "1200", logrus.Fields{
					telemetry.SPIFFEID: "spiffe://example.org/workload1",
					telemetry.TTL:      "1200",
				}),
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:   "success",
						telemetry.Type:     "audit",
						telemetry.SPIFFEID: "spiffe://example.org/workload1",
						telemetry.TTL:      "1200",
					},
				},
			},
		},
		{
			name: "bad id",
			code: codes.InvalidArgument,
			id:   spiffeid.ID{},
			err:  "invalid SPIFFE ID: trust domain is missing",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid SPIFFE ID",
					Data: logrus.Fields{
						logrus.ErrorKey: "trust domain is missing",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "InvalidArgument",
						telemetry.StatusMessage: "invalid SPIFFE ID: trust domain is missing",
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name:             "invalid signing algorithm",
			code:             codes.InvalidArgument,
			id:               workloadID,
			signingAlgorithm: "ES123",
			err:              "unsupported signing algorithm for ec-p256 key: ES123",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid signing algorithm or key type",
					Data: logrus.Fields{
						logrus.ErrorKey:    "unsupported signing algorithm for ec-p256 key: ES123",
						telemetry.SPIFFEID: "spiffe://example.org/workload1",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.SPIFFEID:      "spiffe://example.org/workload1",
						telemetry.StatusCode:    "InvalidArgument",
						telemetry.StatusMessage: "invalid signing algorithm or key type: unsupported signing algorithm for ec-p256 key: ES123",
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name:  "unsupported elliptic curve",
			code:  codes.InvalidArgument,
			id:    workloadID,
			curve: elliptic.P224(),
			err:   "unsupported elliptic curve: P-224",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid signing algorithm or key type",
					Data: logrus.Fields{
						logrus.ErrorKey:    "unsupported elliptic curve: P-224",
						telemetry.SPIFFEID: "spiffe://example.org/workload1",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.SPIFFEID:      "spiffe://example.org/workload1",
						telemetry.StatusCode:    "InvalidArgument",
						telemetry.StatusMessage: "invalid signing algorithm or key type: unsupported elliptic curve: P-224",
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name: "invalid trust domain",
			code: codes.InvalidArgument,
			id:   spiffeid.RequireFromString("spiffe://invalid.test/workload1"),
			err:  `invalid SPIFFE ID: "spiffe://invalid.test/workload1" is not a member of trust domain "example.org"`,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid SPIFFE ID",
					Data: logrus.Fields{
						logrus.ErrorKey: `"spiffe://invalid.test/workload1" is not a member of trust domain "example.org"`,
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "InvalidArgument",
						telemetry.StatusMessage: `invalid SPIFFE ID: "spiffe://invalid.test/workload1" is not a member of trust domain "example.org"`,
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name: "SPIFFE ID is not for a workload in the trust domain",
			code: codes.InvalidArgument,
			id:   spiffeid.RequireFromString("spiffe://invalid.test"),
			err:  `invalid SPIFFE ID: "spiffe://invalid.test" is not a member of trust domain "example.org"`,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid SPIFFE ID",
					Data: logrus.Fields{
						logrus.ErrorKey: `"spiffe://invalid.test" is not a member of trust domain "example.org"`,
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "InvalidArgument",
						telemetry.StatusMessage: `invalid SPIFFE ID: "spiffe://invalid.test" is not a member of trust domain "example.org"`,
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name:        "fails minting",
			code:        codes.Internal,
			err:         "failed to sign WIT-SVID: oh no",
			failMinting: true,
			expiresAt:   expiresAt,
			id:          workloadID,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Failed to sign WIT-SVID",
					Data: logrus.Fields{
						logrus.ErrorKey:    "oh no",
						telemetry.SPIFFEID: "spiffe://example.org/workload1",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "Internal",
						telemetry.StatusMessage: "failed to sign WIT-SVID: oh no",
						telemetry.SPIFFEID:      "spiffe://example.org/workload1",
						telemetry.TTL:           "0",
					},
				},
			},
		},
		{
			name:            "wit is disabled",
			disableWITSVIDs: true,
			code:            codes.Unimplemented,
			expiresAt:       expiresAt,
			id:              workloadID,
			err:             "WIT functionality is disabled",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "WIT functionality is disabled",
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "Unimplemented",
						telemetry.StatusMessage: "WIT functionality is disabled",
					},
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			test.logHook.Reset()

			test.ca.SetDisableWITSVIDs(tt.disableWITSVIDs)
			if tt.failMinting {
				test.ca.SetError(errors.New("oh no"))
			}

			if tt.signingAlgorithm == "" {
				tt.signingAlgorithm = "ES256"
			}

			curve := tt.curve
			if curve == nil {
				curve = elliptic.P256()
			}
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			require.NoError(t, err)

			keyDer, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
			require.NoError(t, err)

			resp, err := test.client.MintWITSVID(context.Background(), &svidv1.MintWITSVIDRequest{
				Id:               api.ProtoFromID(tt.id),
				Ttl:              int32(tt.ttl / time.Second),
				PublicKey:        keyDer,
				SigningAlgorithm: tt.signingAlgorithm,
			})

			spiretest.AssertLogs(t, test.logHook.AllEntries(), tt.expectLogs)
			// Check for expected errors
			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				require.Nil(t, resp)

				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)

			// Verify response
			verifyWITSVIDResponse(t, resp.Svid, tt.id, issuedAt, tt.expiresAt, expiresAt, tt.ttl)
		})
	}
}

func TestServiceNewJWTSVID(t *testing.T) {
	test := setupServiceTest(t)
	defer test.Cleanup()

	entry := &types.Entry{
		Id:       "agent-entry-id",
		ParentId: api.ProtoFromID(agentID),
		SpiffeId: &types.SPIFFEID{TrustDomain: "example.org", Path: "/agent"},
	}
	entryWithTTL := &types.Entry{
		Id:          "agent-entry-ttl-id",
		ParentId:    api.ProtoFromID(agentID),
		SpiffeId:    &types.SPIFFEID{TrustDomain: "example.org", Path: "/agent-ttl"},
		X509SvidTtl: 10,
	}
	entryWithJWTTTL := &types.Entry{
		Id:          "agent-entry-ttl-id",
		ParentId:    api.ProtoFromID(agentID),
		SpiffeId:    &types.SPIFFEID{TrustDomain: "example.org", Path: "/agent-ttl"},
		X509SvidTtl: 30, // ensure this isn't used
		JwtSvidTtl:  10,
	}
	invalidEntry := &types.Entry{
		Id:       "invalid-entry",
		ParentId: api.ProtoFromID(agentID),
		SpiffeId: &types.SPIFFEID{},
	}
	entryJTIDisabled := &types.Entry{
		Id:                   "agent-entry-jti-disabled",
		ParentId:             api.ProtoFromID(agentID),
		SpiffeId:             &types.SPIFFEID{TrustDomain: "example.org", Path: "/agent-jti-disabled"},
		AdditionalAttributes: &types.Entry_AdditionalAttributes{JwtSvidIncludeJti: false},
	}
	entryJTIEnabled := &types.Entry{
		Id:                   "agent-entry-jti-enabled",
		ParentId:             api.ProtoFromID(agentID),
		SpiffeId:             &types.SPIFFEID{TrustDomain: "example.org", Path: "/agent-jti-enabled"},
		AdditionalAttributes: &types.Entry_AdditionalAttributes{JwtSvidIncludeJti: true},
	}

	test.ef.entries = []*types.Entry{entry, entryWithTTL, entryWithJWTTTL, invalidEntry, entryJTIDisabled, entryJTIEnabled}
	now := test.ca.Clock().Now().UTC()

	issuedAt := now
	expiresAt := now.Add(test.ca.JWTSVIDTTL())

	for _, tt := range []struct {
		name string

		code            codes.Code
		err             string
		expiresAt       time.Time
		entry           *types.Entry
		disableJWTSVIDs bool
		failMinting     bool
		failCallerID    bool
		audience        []string
		rateLimiterErr  error
		expectJTI       bool
		expectLogs      []spiretest.LogEntry
	}{
		{
			name:      "success",
			audience:  []string{"AUDIENCE"},
			entry:     entry,
			expiresAt: expiresAt,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "success",
						telemetry.Type:           "audit",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "agent-entry-id",
						telemetry.SPIFFEID:       "spiffe://example.org/agent",
						telemetry.TTL:            "0",
					},
				},
			},
		},
		{
			name:      "success custom TTL",
			audience:  []string{"AUDIENCE"},
			entry:     entryWithTTL,
			expiresAt: now.Add(10 * time.Second),
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "success",
						telemetry.Type:           "audit",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "agent-entry-ttl-id",
						telemetry.SPIFFEID:       "spiffe://example.org/agent-ttl",
						telemetry.TTL:            "10",
					},
				},
			},
		},
		{
			name:      "success custom JWT TTL",
			audience:  []string{"AUDIENCE"},
			entry:     entryWithJWTTTL,
			expiresAt: now.Add(10 * time.Second),
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "success",
						telemetry.Type:           "audit",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "agent-entry-ttl-id",
						telemetry.SPIFFEID:       "spiffe://example.org/agent-ttl",
						telemetry.TTL:            "10",
					},
				},
			},
		},
		{
			name:     "no SPIFFE ID",
			code:     codes.InvalidArgument,
			audience: []string{"AUDIENCE"},
			entry:    invalidEntry,
			err:      "invalid SPIFFE ID: trust domain is missing",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid SPIFFE ID",
					Data: logrus.Fields{
						logrus.ErrorKey: "trust domain is missing",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.StatusCode:     "InvalidArgument",
						telemetry.StatusMessage:  "invalid SPIFFE ID: trust domain is missing",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "invalid-entry",
					},
				},
			},
		},
		{
			name:  "no audience",
			code:  codes.InvalidArgument,
			err:   "at least one audience is required",
			entry: entry,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: at least one audience is required",
					Data: logrus.Fields{
						telemetry.SPIFFEID: "spiffe://example.org/agent",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.StatusCode:     "InvalidArgument",
						telemetry.StatusMessage:  "at least one audience is required",
						telemetry.Audience:       "",
						telemetry.RegistrationID: "agent-entry-id",
						telemetry.SPIFFEID:       "spiffe://example.org/agent",
					},
				},
			},
		},
		{
			name:         "no caller id",
			code:         codes.Internal,
			audience:     []string{"AUDIENCE"},
			err:          "caller ID missing from request context",
			entry:        entry,
			failCallerID: true,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Caller ID missing from request context",
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.StatusCode:     "Internal",
						telemetry.StatusMessage:  "caller ID missing from request context",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "agent-entry-id",
					},
				},
			},
		},
		{
			name:           "rate limit fails",
			code:           codes.Internal,
			audience:       []string{"AUDIENCE"},
			entry:          entry,
			err:            "rate limit error",
			rateLimiterErr: status.Error(codes.Internal, "rate limit error"),
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Rejecting request due to JWT signing request rate limiting",
					Data: logrus.Fields{
						logrus.ErrorKey: "rpc error: code = Internal desc = rate limit error",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.StatusCode:     "Internal",
						telemetry.StatusMessage:  "rejecting request due to JWT signing request rate limiting: rate limit error",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "agent-entry-id",
					},
				},
			},
		},
		{
			name:     "entry not found",
			code:     codes.NotFound,
			audience: []string{"AUDIENCE"},
			entry:    &types.Entry{Id: "non-existent-entry"},
			err:      "entry not found or not authorized",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Entry not found or not authorized",
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.StatusCode:     "NotFound",
						telemetry.StatusMessage:  "entry not found or not authorized",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "non-existent-entry",
					},
				},
			},
		},
		{
			name:        "fails minting",
			code:        codes.Internal,
			audience:    []string{"AUDIENCE"},
			entry:       entry,
			err:         "failed to sign JWT-SVID: oh no",
			failMinting: true,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Failed to sign JWT-SVID",
					Data: logrus.Fields{
						logrus.ErrorKey:    "oh no",
						telemetry.SPIFFEID: "spiffe://example.org/agent",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.StatusCode:     "Internal",
						telemetry.StatusMessage:  "failed to sign JWT-SVID: oh no",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "agent-entry-id",
						telemetry.SPIFFEID:       "spiffe://example.org/agent",
					},
				},
			},
		},
		{
			name:            "jwt is disabled",
			disableJWTSVIDs: true,
			code:            codes.Unimplemented,
			audience:        []string{"AUDIENCE"},
			entry:           entry,
			err:             "JWT functionality is disabled",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "JWT functionality is disabled",
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.StatusCode:     "Unimplemented",
						telemetry.StatusMessage:  "JWT functionality is disabled",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "agent-entry-id",
					},
				},
			},
		},
		{
			name:      "success without additional attributes does not include jti",
			audience:  []string{"AUDIENCE"},
			entry:     entry,
			expiresAt: expiresAt,
			expectJTI: false,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "success",
						telemetry.Type:           "audit",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "agent-entry-id",
						telemetry.SPIFFEID:       "spiffe://example.org/agent",
						telemetry.TTL:            "0",
					},
				},
			},
		},
		{
			name:      "success with jwtSvidIncludeJti false does not include jti",
			audience:  []string{"AUDIENCE"},
			entry:     entryJTIDisabled,
			expiresAt: expiresAt,
			expectJTI: false,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "success",
						telemetry.Type:           "audit",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "agent-entry-jti-disabled",
						telemetry.SPIFFEID:       "spiffe://example.org/agent-jti-disabled",
						telemetry.TTL:            "0",
					},
				},
			},
		},
		{
			name:      "success with jwtSvidIncludeJti true includes jti",
			audience:  []string{"AUDIENCE"},
			entry:     entryJTIEnabled,
			expiresAt: expiresAt,
			expectJTI: true,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "success",
						telemetry.Type:           "audit",
						telemetry.Audience:       "AUDIENCE",
						telemetry.RegistrationID: "agent-entry-jti-enabled",
						telemetry.SPIFFEID:       "spiffe://example.org/agent-jti-enabled",
						telemetry.TTL:            "0",
					},
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			test.logHook.Reset()

			test.ca.SetDisableJWTSVIDs(tt.disableJWTSVIDs)
			if tt.failMinting {
				test.ca.SetError(errors.New("oh no"))
			} else {
				test.ca.SetError(nil)
			}

			test.rateLimiter.count = 1
			test.rateLimiter.err = tt.rateLimiterErr
			test.withCallerID = !tt.failCallerID

			resp, err := test.client.NewJWTSVID(context.Background(), &svidv1.NewJWTSVIDRequest{
				EntryId:  tt.entry.Id,
				Audience: tt.audience,
			})

			spiretest.AssertLogs(t, test.logHook.AllEntries(), tt.expectLogs)
			// Check for expected errors
			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				require.Nil(t, resp)

				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.NotNil(t, resp.Svid)

			// Verify response
			verifyJWTSVIDResponse(t, resp.Svid,
				idutil.RequireIDFromProto(tt.entry.SpiffeId),
				tt.audience,
				issuedAt,
				tt.expiresAt,
				expiresAt,
				time.Duration(tt.entry.X509SvidTtl)*time.Second)

			parsed, err := jwt.ParseSigned(resp.Svid.Token, jwtsvid.AllowedSignatureAlgorithms)
			require.NoError(t, err)
			var jtiClaims jwt.Claims
			require.NoError(t, parsed.UnsafeClaimsWithoutVerification(&jtiClaims))
			if tt.expectJTI {
				require.NotEmpty(t, jtiClaims.ID, "expected jti claim to be present")
			} else {
				require.Empty(t, jtiClaims.ID, "expected no jti claim")
			}
		})
	}
}

func TestServiceBatchNewX509SVID(t *testing.T) {
	test := setupServiceTest(t)
	defer test.Cleanup()

	workloadEntry := &types.Entry{
		Id:       "workload",
		ParentId: api.ProtoFromID(agentID),
		SpiffeId: &types.SPIFFEID{TrustDomain: "example.org", Path: "/workload1"},
	}
	dnsEntry := &types.Entry{
		Id:       "dns",
		ParentId: api.ProtoFromID(agentID),
		SpiffeId: &types.SPIFFEID{TrustDomain: "example.org", Path: "/dns"},
		DnsNames: []string{"entryDNS1", "entryDNS2"},
	}
	ttlEntry := &types.Entry{
		Id:          "ttl",
		ParentId:    api.ProtoFromID(agentID),
		SpiffeId:    &types.SPIFFEID{TrustDomain: "example.org", Path: "/ttl"},
		X509SvidTtl: 10,
		JwtSvidTtl:  30, // ensures this is ignored
	}
	x509TtlEntry := &types.Entry{
		Id:          "x509ttl",
		ParentId:    api.ProtoFromID(agentID),
		SpiffeId:    &types.SPIFFEID{TrustDomain: "example.org", Path: "/ttl"},
		X509SvidTtl: 50,
		JwtSvidTtl:  30, // ensures this is ignored
	}
	invalidEntry := &types.Entry{
		Id:       "invalid",
		SpiffeId: &types.SPIFFEID{},
		ParentId: api.ProtoFromID(agentID),
	}
	test.ef.entries = []*types.Entry{workloadEntry, dnsEntry, ttlEntry, x509TtlEntry, invalidEntry}

	now := test.ca.Clock().Now().UTC()

	expiresAtFromTTLEntry := now.Add(time.Duration(ttlEntry.X509SvidTtl) * time.Second).Unix()
	expiresAtFromTTLEntryStr := strconv.FormatInt(expiresAtFromTTLEntry, 10)
	expiresAtFromX509TTLEntry := now.Add(time.Duration(x509TtlEntry.X509SvidTtl) * time.Second).Unix()
	expiresAtFromX509TTLEntryStr := strconv.FormatInt(expiresAtFromX509TTLEntry, 10)
	expiresAtFromCA := now.Add(test.ca.X509SVIDTTL()).Unix()
	expiresAtFromCAStr := strconv.FormatInt(expiresAtFromCA, 10)

	_, invalidCsrErr := x509.ParseCertificateRequest([]byte{1, 2, 3})
	require.Error(t, invalidCsrErr)

	type expectResult struct {
		entry  *types.Entry
		status *types.Status
	}

	for _, tt := range []struct {
		name           string
		code           codes.Code
		reqs           []string
		err            string
		expectLogs     func(map[string][]byte) []spiretest.LogEntry
		expectResults  []*expectResult
		failSigning    bool
		failCallerID   bool
		fetcherErr     string
		mutateCSR      func([]byte) []byte
		rateLimiterErr error
	}{
		{
			name: "success",
			reqs: []string{workloadEntry.Id},
			expectResults: []*expectResult{
				{
					entry: workloadEntry,
				},
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "success",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "workload",
							telemetry.Csr:            api.HashByte(m["workload"]),
							telemetry.ExpiresAt:      expiresAtFromCAStr,
							telemetry.SPIFFEID:       "spiffe://example.org/workload1",
						},
					},
				}
			},
		}, {
			name: "custom ttl",
			reqs: []string{ttlEntry.Id},
			expectResults: []*expectResult{
				{
					entry: ttlEntry,
				},
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "success",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "ttl",
							telemetry.Csr:            api.HashByte(m["ttl"]),
							telemetry.ExpiresAt:      expiresAtFromTTLEntryStr,
							telemetry.SPIFFEID:       "spiffe://example.org/ttl",
						},
					},
				}
			},
		}, {
			name: "custom x509 ttl",
			reqs: []string{x509TtlEntry.Id},
			expectResults: []*expectResult{
				{
					entry: x509TtlEntry,
				},
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "success",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "x509ttl",
							telemetry.Csr:            api.HashByte(m["x509ttl"]),
							telemetry.ExpiresAt:      expiresAtFromX509TTLEntryStr,
							telemetry.SPIFFEID:       "spiffe://example.org/ttl",
						},
					},
				}
			},
		}, {
			name: "custom dns",
			reqs: []string{dnsEntry.Id},
			expectResults: []*expectResult{
				{
					entry: dnsEntry,
				},
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "success",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "dns",
							telemetry.Csr:            api.HashByte(m["dns"]),
							telemetry.ExpiresAt:      expiresAtFromCAStr,
							telemetry.SPIFFEID:       "spiffe://example.org/dns",
						},
					},
				}
			},
		}, {
			name: "keep request order",
			reqs: []string{workloadEntry.Id, invalidEntry.Id, dnsEntry.Id},
			expectResults: []*expectResult{
				{
					entry: workloadEntry,
				},
				{
					status: &types.Status{
						Code:    int32(codes.Internal),
						Message: "entry has malformed SPIFFE ID",
					},
				},
				{
					entry: dnsEntry,
				},
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "success",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "workload",
							telemetry.Csr:            api.HashByte(m["workload"]),
							telemetry.ExpiresAt:      expiresAtFromCAStr,
							telemetry.SPIFFEID:       "spiffe://example.org/workload1",
						},
					},
					{
						Level:   logrus.ErrorLevel,
						Message: "Entry has malformed SPIFFE ID",
						Data: logrus.Fields{
							telemetry.RegistrationID: "invalid",
							logrus.ErrorKey:          "trust domain is missing",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "error",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "invalid",
							telemetry.Csr:            api.HashByte(m["invalid"]),
							telemetry.StatusCode:     "Internal",
							telemetry.StatusMessage:  "entry has malformed SPIFFE ID: trust domain is missing",
							telemetry.SPIFFEID:       "",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "success",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "dns",
							telemetry.Csr:            api.HashByte(m["dns"]),
							telemetry.ExpiresAt:      expiresAtFromCAStr,
							telemetry.SPIFFEID:       "spiffe://example.org/dns",
						},
					},
				}
			},
		}, {
			name:         "no caller id",
			reqs:         []string{workloadEntry.Id},
			code:         codes.Internal,
			err:          "caller ID missing from request context",
			failCallerID: true,
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Caller ID missing from request context",
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "Internal",
							telemetry.StatusMessage: "caller ID missing from request context",
						},
					},
				}
			},
		}, {
			name: "no parameters",
			reqs: []string{},
			code: codes.InvalidArgument,
			err:  "missing parameters",
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: missing parameters",
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: "missing parameters",
						},
					},
				}
			},
		}, {
			name:           "rate limit fails",
			reqs:           []string{workloadEntry.Id},
			code:           codes.Internal,
			err:            "rate limit error",
			rateLimiterErr: status.Error(codes.Internal, "rate limit error"),
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Rejecting request due to certificate signing rate limiting",
						Data: logrus.Fields{
							logrus.ErrorKey: "rpc error: code = Internal desc = rate limit error",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "Internal",
							telemetry.StatusMessage: "rejecting request due to certificate signing rate limiting: rate limit error",
						},
					},
				}
			},
		}, {
			name:       "fetch entries fails",
			reqs:       []string{workloadEntry.Id},
			code:       codes.Internal,
			err:        "failed to fetch registration entries",
			fetcherErr: "fetcher fails",
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Failed to fetch registration entries",
						Data: logrus.Fields{
							logrus.ErrorKey: "rpc error: code = Internal desc = fetcher fails",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "Internal",
							telemetry.StatusMessage: "failed to fetch registration entries: fetcher fails",
						},
					},
				}
			},
		}, {
			name: "missing entry ID",
			reqs: []string{""},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.InvalidArgument),
						Message: "missing entry ID",
					},
				},
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: missing entry ID",
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "error",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "",
							telemetry.Csr:            api.HashByte(m[""]),
							telemetry.StatusCode:     "InvalidArgument",
							telemetry.StatusMessage:  "missing entry ID",
							telemetry.SPIFFEID:       "",
						},
					},
				}
			},
		}, {
			name: "missing CSR",
			reqs: []string{workloadEntry.Id},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.InvalidArgument),
						Message: `missing CSR`,
					},
				},
			},
			mutateCSR: func([]byte) []byte {
				return []byte{}
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: missing CSR",
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "error",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "workload",
							telemetry.Csr:            "",
							telemetry.StatusCode:     "InvalidArgument",
							telemetry.StatusMessage:  "missing CSR",
							telemetry.SPIFFEID:       "",
						},
					},
				}
			},
		}, {
			name: "entry not found",
			reqs: []string{"invalid entry"},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.NotFound),
						Message: "entry not found or not authorized",
					},
				},
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Entry not found or not authorized",
						Data: logrus.Fields{
							telemetry.RegistrationID: "invalid entry",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "error",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "invalid entry",
							telemetry.Csr:            api.HashByte(m["invalid entry"]),
							telemetry.StatusCode:     "NotFound",
							telemetry.StatusMessage:  "entry not found or not authorized",
							telemetry.SPIFFEID:       "",
						},
					},
				}
			},
		}, {
			name: "malformed CSR",
			reqs: []string{workloadEntry.Id},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.InvalidArgument),
						Message: "malformed CSR: asn1:",
					},
				},
			},
			mutateCSR: func([]byte) []byte {
				return []byte{1, 2, 3}
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: malformed CSR",
						Data: logrus.Fields{
							telemetry.RegistrationID: "workload",
							logrus.ErrorKey:          invalidCsrErr.Error(),
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "error",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "workload",
							telemetry.Csr:            api.HashByte(m["workload"]),
							telemetry.StatusCode:     "InvalidArgument",
							telemetry.StatusMessage:  fmt.Sprintf("malformed CSR: %v", invalidCsrErr),
							telemetry.SPIFFEID:       "",
						},
					},
				}
			},
		}, {
			name: "invalid signature",
			reqs: []string{workloadEntry.Id},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.InvalidArgument),
						Message: "invalid CSR signature",
					},
				},
			},
			mutateCSR: func(csr []byte) []byte {
				// 4 bytes from the end should be back far enough to be in the
				// signature bytes.
				csr[len(csr)-4]++
				return csr
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: invalid CSR signature",
						Data: logrus.Fields{
							telemetry.RegistrationID: "workload",
							logrus.ErrorKey:          "x509: ECDSA verification failure",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "error",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "workload",
							telemetry.Csr:            api.HashByte(m["workload"]),
							telemetry.StatusCode:     "InvalidArgument",
							telemetry.StatusMessage:  "invalid CSR signature: x509: ECDSA verification failure",
							telemetry.SPIFFEID:       "",
						},
					},
				}
			},
		}, {
			name: "malformed SPIFFE ID",
			reqs: []string{invalidEntry.Id},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.Internal),
						Message: "entry has malformed SPIFFE ID",
					},
				},
			},
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Entry has malformed SPIFFE ID",
						Data: logrus.Fields{
							telemetry.RegistrationID: "invalid",
							logrus.ErrorKey:          "trust domain is missing",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "error",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "invalid",
							telemetry.Csr:            api.HashByte(m["invalid"]),
							telemetry.StatusCode:     "Internal",
							telemetry.StatusMessage:  "entry has malformed SPIFFE ID: trust domain is missing",
							telemetry.SPIFFEID:       "",
						},
					},
				}
			},
		}, {
			name: "signing fails",
			reqs: []string{workloadEntry.Id},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.Internal),
						Message: "failed to sign X509-SVID: oh no",
					},
				},
			},
			failSigning: true,
			expectLogs: func(m map[string][]byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Failed to sign X509-SVID",
						Data: logrus.Fields{
							telemetry.RegistrationID: "workload",
							logrus.ErrorKey:          "oh no",
							telemetry.SPIFFEID:       workloadID.String(),
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:         "error",
							telemetry.Type:           "audit",
							telemetry.RegistrationID: "workload",
							telemetry.Csr:            api.HashByte(m["workload"]),
							telemetry.StatusCode:     "Internal",
							telemetry.StatusMessage:  "failed to sign X509-SVID: oh no",
							telemetry.SPIFFEID:       "",
						},
					},
				}
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			test.logHook.Reset()

			if tt.failSigning {
				test.ca.SetError(errors.New("oh no"))
			}

			ctx := context.Background()

			test.rateLimiter.count = len(tt.reqs)
			test.rateLimiter.err = tt.rateLimiterErr

			test.withCallerID = !tt.failCallerID
			test.ef.err = tt.fetcherErr

			csrMap := make(map[string][]byte, len(tt.reqs))
			var params []*svidv1.NewX509SVIDParams
			for _, entryID := range tt.reqs {
				// Create CSR
				csr := createCSR(t, &x509.CertificateRequest{})
				if tt.mutateCSR != nil {
					csr = tt.mutateCSR(csr)
				}
				params = append(params, &svidv1.NewX509SVIDParams{
					EntryId: entryID,
					Csr:     csr,
				})
				csrMap[entryID] = csr
			}

			// Batch svids
			resp, err := test.client.BatchNewX509SVID(ctx, &svidv1.BatchNewX509SVIDRequest{
				Params: params,
			})
			expectLogs := tt.expectLogs(csrMap)
			spiretest.AssertLogs(t, test.logHook.AllEntries(), expectLogs)
			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				require.Nil(t, resp)

				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.NotEmpty(t, resp.Results)

			for i, result := range resp.Results {
				expect := tt.expectResults[i]

				if expect.status != nil {
					require.Nil(t, result.Svid)
					require.Equal(t, expect.status.Code, result.Status.Code)
					require.Contains(t, result.Status.Message, expect.status.Message)

					continue
				}
				spiretest.AssertProtoEqual(t, &types.Status{Code: int32(codes.OK), Message: "OK"}, result.Status)

				require.NotNil(t, result.Svid)

				entry := expect.entry

				require.Equal(t, entry.SpiffeId.TrustDomain, result.Svid.Id.TrustDomain)
				require.Equal(t, entry.SpiffeId.Path, result.Svid.Id.Path)

				certChain, err := x509util.RawCertsToCertificates(result.Svid.CertChain)
				require.NoError(t, err)
				require.NotEmpty(t, certChain)
				svid := certChain[0]

				entrySPIFFEID := idutil.RequireIDFromProto(entry.SpiffeId)
				require.Equal(t, []*url.URL{entrySPIFFEID.URL()}, svid.URIs)

				// Use entry ttl when defined
				ttl := test.ca.X509SVIDTTL()
				if entry.X509SvidTtl != 0 {
					ttl = time.Duration(entry.X509SvidTtl) * time.Second
				}
				expiresAt := now.Add(ttl)

				require.Equal(t, expiresAt, svid.NotAfter)
				require.Equal(t, expiresAt.UTC().Unix(), result.Svid.ExpiresAt)

				require.Equal(t, entry.DnsNames, svid.DNSNames)

				expectedSubject := &pkix.Name{
					Organization: []string{"SPIRE"},
					Country:      []string{"US"},
				}
				if len(entry.DnsNames) > 0 {
					expectedSubject.CommonName = entry.DnsNames[0]
				}
				require.Equal(t, expectedSubject.String(), svid.Subject.String())
			}
		})
	}
}

func TestServiceBatchNewWITSVID(t *testing.T) {
	test := setupServiceTest(t)
	defer test.Cleanup()

	workloadEntry1 := &types.Entry{
		Id:       "workload1",
		ParentId: api.ProtoFromID(agentID),
		SpiffeId: &types.SPIFFEID{TrustDomain: "example.org", Path: "/workload1"},
	}
	workloadEntry2 := &types.Entry{
		Id:       "workload2",
		ParentId: api.ProtoFromID(agentID),
		SpiffeId: &types.SPIFFEID{TrustDomain: "example.org", Path: "/workload2"},
	}
	workloadEntryWithWITTTL := &types.Entry{
		Id:         "workload-with-wit-ttl",
		ParentId:   api.ProtoFromID(agentID),
		SpiffeId:   &types.SPIFFEID{TrustDomain: "example.org", Path: "/workload-with-wit-ttl"},
		WitSvidTtl: 90,
	}
	invalidEntry := &types.Entry{
		Id:       "invalid",
		SpiffeId: &types.SPIFFEID{},
		ParentId: api.ProtoFromID(agentID),
	}
	test.ef.entries = []*types.Entry{workloadEntry1, workloadEntry2, workloadEntryWithWITTTL, invalidEntry}

	now := test.ca.Clock().Now().UTC()

	expiresAtFromCA := now.Add(test.ca.WITSVIDTTL()).Unix()
	expiresAtFromCAStr := strconv.FormatInt(expiresAtFromCA, 10)
	expiresAtFromEntry := now.Add(time.Duration(workloadEntryWithWITTTL.WitSvidTtl) * time.Second).Unix()
	expiresAtFromEntryStr := strconv.FormatInt(expiresAtFromEntry, 10)

	_, invalidPublicKeyErr := x509.ParsePKIXPublicKey([]byte{1, 2, 3})
	require.Error(t, invalidPublicKeyErr)

	type expectResult struct {
		entry     *types.Entry
		status    *types.Status
		expiresAt int64
	}

	for _, tt := range []struct {
		name             string
		code             codes.Code
		reqs             []string
		err              string
		disableWITSVIDs  bool
		expectLogs       []spiretest.LogEntry
		expectResults    []*expectResult
		failSigning      bool
		failCallerID     bool
		fetcherErr       string
		setPublicKey     func() []byte
		signingAlgorithm string
		rateLimiterErr   error
	}{
		{
			name: "success",
			reqs: []string{workloadEntry1.Id},
			expectResults: []*expectResult{
				{
					entry: workloadEntry1,
				},
			},
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "success",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "workload1",
						telemetry.ExpiresAt:      expiresAtFromCAStr,
						telemetry.SPIFFEID:       "spiffe://example.org/workload1",
					},
				},
			},
		}, {
			name: "success with entry WIT-SVID TTL",
			reqs: []string{workloadEntryWithWITTTL.Id},
			expectResults: []*expectResult{
				{
					entry:     workloadEntryWithWITTTL,
					expiresAt: expiresAtFromEntry,
				},
			},
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "success",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: workloadEntryWithWITTTL.Id,
						telemetry.ExpiresAt:      expiresAtFromEntryStr,
						telemetry.SPIFFEID:       "spiffe://example.org/workload-with-wit-ttl",
					},
				},
			},
		}, {
			name:            "WIT is disabled",
			disableWITSVIDs: true,
			reqs:            []string{workloadEntry1.Id},
			code:            codes.Unimplemented,
			err:             "WIT functionality is disabled",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "WIT functionality is disabled",
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "Unimplemented",
						telemetry.StatusMessage: "WIT functionality is disabled",
					},
				},
			},
		}, {
			name: "keep request order",
			reqs: []string{workloadEntry1.Id, invalidEntry.Id, workloadEntry2.Id},
			expectResults: []*expectResult{
				{
					entry: workloadEntry1,
				},
				{
					status: &types.Status{
						Code:    int32(codes.Internal),
						Message: "entry has malformed SPIFFE ID",
					},
				},
				{
					entry: workloadEntry2,
				},
			},
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "success",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "workload1",
						telemetry.ExpiresAt:      expiresAtFromCAStr,
						telemetry.SPIFFEID:       "spiffe://example.org/workload1",
					},
				},
				{
					Level:   logrus.ErrorLevel,
					Message: "Entry has malformed SPIFFE ID",
					Data: logrus.Fields{
						telemetry.RegistrationID: "invalid",
						logrus.ErrorKey:          "trust domain is missing",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "invalid",
						telemetry.StatusCode:     "Internal",
						telemetry.StatusMessage:  "entry has malformed SPIFFE ID: trust domain is missing",
						telemetry.SPIFFEID:       "",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "success",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "workload2",
						telemetry.ExpiresAt:      expiresAtFromCAStr,
						telemetry.SPIFFEID:       "spiffe://example.org/workload2",
					},
				},
			},
		}, {
			name:             "invalid signing algorithm",
			reqs:             []string{workloadEntry1.Id},
			signingAlgorithm: "ES123",
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.InvalidArgument),
						Message: "invalid signing algorithm or key type: unsupported signing algorithm for ec-p256 key: ES123",
					},
				},
			},
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid signing algorithm or key type",
					Data: logrus.Fields{
						telemetry.RegistrationID: "workload1",
						logrus.ErrorKey:          "unsupported signing algorithm for ec-p256 key: ES123",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "workload1",
						telemetry.StatusCode:     "InvalidArgument",
						telemetry.StatusMessage:  "invalid signing algorithm or key type: unsupported signing algorithm for ec-p256 key: ES123",
						telemetry.SPIFFEID:       "",
					},
				},
			},
		}, {
			name: "unsupported elliptic curve",
			reqs: []string{workloadEntry1.Id},
			setPublicKey: func() []byte {
				key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
				require.NoError(t, err)
				keyDer, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
				require.NoError(t, err)
				return keyDer
			},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.InvalidArgument),
						Message: "invalid signing algorithm or key type: unsupported elliptic curve: P-224",
					},
				},
			},
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: invalid signing algorithm or key type",
					Data: logrus.Fields{
						telemetry.RegistrationID: "workload1",
						logrus.ErrorKey:          "unsupported elliptic curve: P-224",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "workload1",
						telemetry.StatusCode:     "InvalidArgument",
						telemetry.StatusMessage:  "invalid signing algorithm or key type: unsupported elliptic curve: P-224",
						telemetry.SPIFFEID:       "",
					},
				},
			},
		}, {
			name:         "no caller id",
			reqs:         []string{workloadEntry1.Id},
			code:         codes.Internal,
			err:          "caller ID missing from request context",
			failCallerID: true,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Caller ID missing from request context",
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "Internal",
						telemetry.StatusMessage: "caller ID missing from request context",
					},
				},
			},
		}, {
			name: "no parameters",
			reqs: []string{},
			code: codes.InvalidArgument,
			err:  "missing parameters",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: missing parameters",
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "InvalidArgument",
						telemetry.StatusMessage: "missing parameters",
					},
				},
			},
		}, {
			name:           "rate limit fails",
			reqs:           []string{workloadEntry1.Id},
			code:           codes.Internal,
			err:            "rate limit error",
			rateLimiterErr: status.Error(codes.Internal, "rate limit error"),
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Rejecting request due to certificate signing rate limiting",
					Data: logrus.Fields{
						logrus.ErrorKey: "rpc error: code = Internal desc = rate limit error",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "Internal",
						telemetry.StatusMessage: "rejecting request due to certificate signing rate limiting: rate limit error",
					},
				},
			},
		}, {
			name:       "fetch entries fails",
			reqs:       []string{workloadEntry1.Id},
			code:       codes.Internal,
			err:        "failed to fetch registration entries",
			fetcherErr: "fetcher fails",
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Failed to fetch registration entries",
					Data: logrus.Fields{
						logrus.ErrorKey: "rpc error: code = Internal desc = fetcher fails",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:        "error",
						telemetry.Type:          "audit",
						telemetry.StatusCode:    "Internal",
						telemetry.StatusMessage: "failed to fetch registration entries: fetcher fails",
					},
				},
			},
		}, {
			name: "missing entry ID",
			reqs: []string{""},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.InvalidArgument),
						Message: "missing entry ID",
					},
				},
			},
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: missing entry ID",
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "",
						telemetry.StatusCode:     "InvalidArgument",
						telemetry.StatusMessage:  "missing entry ID",
						telemetry.SPIFFEID:       "",
					},
				},
			},
		}, {
			name: "missing public key",
			reqs: []string{workloadEntry1.Id},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.InvalidArgument),
						Message: `missing public key`,
					},
				},
			},
			setPublicKey: func() []byte {
				return []byte{}
			},
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: missing public key",
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "workload1",
						telemetry.StatusCode:     "InvalidArgument",
						telemetry.StatusMessage:  "missing public key",
						telemetry.SPIFFEID:       "",
					},
				},
			},
		}, {
			name: "entry not found",
			reqs: []string{"invalid entry"},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.NotFound),
						Message: "entry not found or not authorized",
					},
				},
			},
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Entry not found or not authorized",
					Data: logrus.Fields{
						telemetry.RegistrationID: "invalid entry",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "invalid entry",
						telemetry.StatusCode:     "NotFound",
						telemetry.StatusMessage:  "entry not found or not authorized",
						telemetry.SPIFFEID:       "",
					},
				},
			},
		}, {
			name: "malformed public key",
			reqs: []string{workloadEntry1.Id},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.InvalidArgument),
						Message: "malformed public key: asn1:",
					},
				},
			},
			setPublicKey: func() []byte {
				return []byte{1, 2, 3}
			},
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Invalid argument: malformed public key",
					Data: logrus.Fields{
						telemetry.RegistrationID: "workload1",
						logrus.ErrorKey:          invalidPublicKeyErr.Error(),
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "workload1",
						telemetry.StatusCode:     "InvalidArgument",
						telemetry.StatusMessage:  fmt.Sprintf("malformed public key: %v", invalidPublicKeyErr),
						telemetry.SPIFFEID:       "",
					},
				},
			},
		}, {
			name: "malformed SPIFFE ID",
			reqs: []string{invalidEntry.Id},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.Internal),
						Message: "entry has malformed SPIFFE ID",
					},
				},
			},
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Entry has malformed SPIFFE ID",
					Data: logrus.Fields{
						telemetry.RegistrationID: "invalid",
						logrus.ErrorKey:          "trust domain is missing",
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "invalid",
						telemetry.StatusCode:     "Internal",
						telemetry.StatusMessage:  "entry has malformed SPIFFE ID: trust domain is missing",
						telemetry.SPIFFEID:       "",
					},
				},
			},
		}, {
			name: "signing fails",
			reqs: []string{workloadEntry1.Id},
			expectResults: []*expectResult{
				{
					status: &types.Status{
						Code:    int32(codes.Internal),
						Message: "failed to sign WIT-SVID: oh no",
					},
				},
			},
			failSigning: true,
			expectLogs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Failed to sign WIT-SVID",
					Data: logrus.Fields{
						telemetry.RegistrationID: "workload1",
						logrus.ErrorKey:          "oh no",
						telemetry.SPIFFEID:       workloadID.String(),
					},
				},
				{
					Level:   logrus.InfoLevel,
					Message: "API accessed",
					Data: logrus.Fields{
						telemetry.Status:         "error",
						telemetry.Type:           "audit",
						telemetry.RegistrationID: "workload1",
						telemetry.StatusCode:     "Internal",
						telemetry.StatusMessage:  "failed to sign WIT-SVID: oh no",
						telemetry.SPIFFEID:       "",
					},
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			test.logHook.Reset()
			test.ca.SetDisableWITSVIDs(tt.disableWITSVIDs)

			if tt.failSigning {
				test.ca.SetError(errors.New("oh no"))
			}

			ctx := context.Background()

			test.rateLimiter.count = len(tt.reqs)
			test.rateLimiter.err = tt.rateLimiterErr

			test.withCallerID = !tt.failCallerID
			test.ef.err = tt.fetcherErr

			if tt.signingAlgorithm == "" {
				tt.signingAlgorithm = "ES256"
			}

			var params []*svidv1.NewWITSVIDParams
			for _, entryID := range tt.reqs {
				key := testkey.MustEC256()
				keyDer, err := x509.MarshalPKIXPublicKey(key.Public())
				require.NoError(t, err)

				params = append(params, &svidv1.NewWITSVIDParams{
					EntryId:          entryID,
					PublicKey:        keyDer,
					SigningAlgorithm: tt.signingAlgorithm,
				})
				if tt.setPublicKey != nil {
					params[len(params)-1].PublicKey = tt.setPublicKey()
				}
			}

			// Batch svids
			resp, err := test.client.BatchNewWITSVID(ctx, &svidv1.BatchNewWITSVIDRequest{
				Params: params,
			})
			spiretest.AssertLogs(t, test.logHook.AllEntries(), tt.expectLogs)
			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				require.Nil(t, resp)

				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.NotEmpty(t, resp.Results)

			for i, result := range resp.Results {
				expect := tt.expectResults[i]

				if expect.status != nil {
					require.Nil(t, result.Svid)
					require.Equal(t, expect.status.Code, result.Status.Code)
					require.Contains(t, result.Status.Message, expect.status.Message)

					continue
				}
				spiretest.AssertProtoEqual(t, &types.Status{Code: int32(codes.OK), Message: "OK"}, result.Status)

				require.NotNil(t, result.Svid)

				svid := result.Svid
				entry := expect.entry

				require.Equal(t, entry.SpiffeId.TrustDomain, svid.Id.TrustDomain)
				require.Equal(t, entry.SpiffeId.Path, svid.Id.Path)
				require.NotEmpty(t, svid.Token)
				require.Equal(t, now.Unix(), svid.IssuedAt)
				expectedExpiresAt := expiresAtFromCA
				if expect.expiresAt != 0 {
					expectedExpiresAt = expect.expiresAt
				}
				require.Equal(t, expectedExpiresAt, svid.ExpiresAt)
			}
		})
	}
}

func TestNewDownstreamX509CA(t *testing.T) {
	type downstreamCaTest struct {
		name           string
		ttl            int32
		err            string
		failSigning    bool
		failDataStore  bool
		rateLimiterErr error
		entry          *types.Entry
		csr            []byte
		csrTemplate    *x509.CertificateRequest
		code           codes.Code
		fetcherErr     string
		expectLogs     func([]byte) []spiretest.LogEntry
	}

	downstreamEntry1 := &types.Entry{
		Id:         "downstreamCA1",
		ParentId:   api.ProtoFromID(agentID),
		SpiffeId:   &types.SPIFFEID{TrustDomain: "example.org", Path: ""},
		Downstream: true,
	}

	test := setupServiceTest(t)
	defer test.Cleanup()

	_, csrErr := x509.ParseCertificateRequest([]byte{1, 2, 3})

	now := test.ca.Clock().Now().UTC()
	expiresAt := now.Add(test.ca.X509CATTL()).Unix()

	for _, tt := range []downstreamCaTest{
		{
			name:           "Malformed CSR",
			rateLimiterErr: nil,
			err:            "malformed CSR: asn1: structure error",
			failSigning:    false,
			csr:            []byte{1, 2, 3},
			code:           codes.InvalidArgument,
			fetcherErr:     "",
			entry:          downstreamEntry1,
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Invalid argument: malformed CSR",
						Data: logrus.Fields{
							logrus.ErrorKey: csrErr.Error(),
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "InvalidArgument",
							telemetry.StatusMessage: fmt.Sprintf("malformed CSR: %v", csrErr),
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TrustDomainID: "spiffe://example.org",
						},
					},
				}
			},
		},
		{
			name:           "Rate Limiter Err",
			rateLimiterErr: status.Error(codes.Internal, "rate limit error"),
			err:            "rate limit error",
			failSigning:    false,
			csr:            []byte{1, 2, 3},
			code:           codes.Internal,
			fetcherErr:     "",
			entry:          downstreamEntry1,
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Rejecting request due to downstream CA signing rate limit",
						Data: logrus.Fields{
							logrus.ErrorKey: "rpc error: code = Internal desc = rate limit error",
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "Internal",
							telemetry.StatusMessage: "rejecting request due to downstream CA signing rate limit: rate limit error",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TrustDomainID: "spiffe://example.org",
						},
					},
				}
			},
		},
		{
			name:           "Unauthorized",
			rateLimiterErr: nil,
			err:            "caller is not a downstream workload",
			failSigning:    false,
			csr:            []byte{1, 2, 3},
			code:           codes.Internal,
			fetcherErr:     "",
			entry:          nil,
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Caller is not a downstream workload",
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "Internal",
							telemetry.StatusMessage: "caller is not a downstream workload",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TrustDomainID: "spiffe://example.org",
						},
					},
				}
			},
		},
		{
			name:           "Fail Data Store",
			ttl:            600,
			rateLimiterErr: nil,
			err:            "bundle not found",
			failSigning:    false,
			csrTemplate:    &x509.CertificateRequest{},
			code:           codes.NotFound,
			fetcherErr:     "",
			entry:          downstreamEntry1,
			failDataStore:  true,
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.ErrorLevel,
						Message: "Bundle not found",
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "error",
							telemetry.Type:          "audit",
							telemetry.StatusCode:    "NotFound",
							telemetry.StatusMessage: "bundle not found",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TrustDomainID: "spiffe://example.org",
						},
					},
				}
			},
		},
		{
			name:           "Requested CA lifetime is shortened",
			ttl:            7200,
			rateLimiterErr: nil,
			err:            "",
			failSigning:    false,
			failDataStore:  false,
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{workloadID.URL()},
			},
			fetcherErr: "",
			entry:      downstreamEntry1,
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					lifetimeWarning("downstream_ca_ttl", "7200", logrus.Fields{
						telemetry.SPIFFEID: "spiffe://example.org",
					}),
					{
						Level:   logrus.WarnLevel,
						Message: "Issued downstream X509 CA with a shorter lifetime than requested",
						Data: logrus.Fields{
							telemetry.Alert:        "true",
							telemetry.AlertType:    telemetry.ShortenedLifetimeAlertType,
							telemetry.SPIFFEID:     "spiffe://example.org",
							telemetry.RequestedTTL: "7200",
							telemetry.EffectiveTTL: "3600",
							telemetry.Expiration:   now.Add(time.Hour).Format(time.RFC3339),
						},
					},
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "success",
							telemetry.Type:          "audit",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TrustDomainID: "spiffe://example.org",
							telemetry.ExpiresAt:     strconv.FormatInt(expiresAt, 10),
						},
					},
				}
			},
		},
		{
			name:           "Successful CA Request with default TTL",
			rateLimiterErr: nil,
			err:            "",
			failSigning:    false,
			failDataStore:  false,
			csrTemplate: &x509.CertificateRequest{
				URIs: []*url.URL{workloadID.URL()},
			},
			fetcherErr: "",
			entry:      downstreamEntry1,
			expectLogs: func(csr []byte) []spiretest.LogEntry {
				return []spiretest.LogEntry{
					{
						Level:   logrus.InfoLevel,
						Message: "API accessed",
						Data: logrus.Fields{
							telemetry.Status:        "success",
							telemetry.Type:          "audit",
							telemetry.Csr:           api.HashByte(csr),
							telemetry.TrustDomainID: "spiffe://example.org",
							telemetry.ExpiresAt:     strconv.FormatInt(expiresAt, 10),
						},
					},
				}
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			test.logHook.Reset()
			test.ef.err = tt.fetcherErr
			if !tt.failDataStore {
				_, err := test.ds.AppendBundle(context.Background(), &common.Bundle{
					// The SPIFFE ID of the bundle in the datastore needs to match the SPIFFE ID
					// provided by the client
					TrustDomainId: td.IDString(),
					RootCas: []*common.Certificate{
						{DerBytes: []byte("RootCa1")},
					},
				})
				require.NoError(t, err)
			} else {
				err := test.ds.DeleteBundle(context.Background(), td.IDString(), datastore.Restrict)
				require.NoError(t, err)
			}

			test.withCallerID = true
			test.rateLimiter.count = 1
			test.rateLimiter.err = tt.rateLimiterErr

			if tt.failSigning {
				test.ca.SetError(errors.New("oh no"))
			}

			csr := tt.csr
			if tt.csrTemplate != nil {
				csr = createCSR(t, tt.csrTemplate)
			}

			ctx := context.Background()

			test.downstream.entries = nil
			if tt.entry != nil {
				test.downstream.entries = []*types.Entry{tt.entry}
			}

			resp, err := test.client.NewDownstreamX509CA(ctx, &svidv1.NewDownstreamX509CARequest{
				Csr:          csr,
				PreferredTtl: tt.ttl,
			})
			expectLogs := tt.expectLogs(csr)
			spiretest.AssertLogs(t, test.logHook.AllEntries(), expectLogs)

			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, resp)
			require.NotEmpty(t, resp.CaCertChain)
			require.NotEmpty(t, resp.X509Authorities)

			certChain, err := x509util.RawCertsToCertificates(resp.CaCertChain)
			require.NoError(t, err)
			require.NotEmpty(t, certChain)
			require.NotEmpty(t, certChain[0].URIs)
			require.Equal(t, certChain[0].URIs[0].String(), td.IDString())

			require.Equal(t, "RootCa1", string(resp.X509Authorities[0]))
		})
	}
}

func TestValidatePublicKeyAndSigningAlgorithm(t *testing.T) {
	p224Key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)

	testCases := []struct {
		name              string
		key               crypto.PublicKey
		signingAlgorithms []string
		expectedErrors    []error
	}{
		{
			name:              "rsa-2048",
			key:               &testkey.MustRSA2048().PublicKey,
			signingAlgorithms: []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "BLABLA"},
			expectedErrors:    []error{nil, nil, nil, nil, nil, nil, errors.New("unsupported signing algorithm for RSA key: BLABLA")},
		},
		{
			name:              "rsa-4096",
			key:               &testkey.MustRSA4096().PublicKey,
			signingAlgorithms: []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "BLABLA"},
			expectedErrors:    []error{nil, nil, nil, nil, nil, nil, errors.New("unsupported signing algorithm for RSA key: BLABLA")},
		},
		{
			name:              "ec-p256",
			key:               &testkey.MustEC256().PublicKey,
			signingAlgorithms: []string{"ES256", "ES384", "BLABLA"},
			expectedErrors:    []error{nil, errors.New("unsupported signing algorithm for ec-p256 key: ES384"), errors.New("unsupported signing algorithm for ec-p256 key: BLABLA")},
		},
		{
			name:              "ec-p384",
			key:               &testkey.MustEC384().PublicKey,
			signingAlgorithms: []string{"ES384", "ES256", "BLABLA"},
			expectedErrors:    []error{nil, errors.New("unsupported signing algorithm for ec-p384 key: ES256"), errors.New("unsupported signing algorithm for ec-p384 key: BLABLA")},
		},
		{
			name:              "ec-p521",
			key:               &p521Key.PublicKey,
			signingAlgorithms: []string{"ES512", "ES256", "BLABLA"},
			expectedErrors:    []error{nil, errors.New("unsupported signing algorithm for ec-p521 key: ES256"), errors.New("unsupported signing algorithm for ec-p521 key: BLABLA")},
		},
		{
			name:              "ec-p224",
			key:               &p224Key.PublicKey,
			signingAlgorithms: []string{"", "ES256", "RS256", "BLABLA"},
			expectedErrors:    []error{errors.New("unsupported elliptic curve: P-224"), errors.New("unsupported elliptic curve: P-224"), errors.New("unsupported elliptic curve: P-224"), errors.New("unsupported elliptic curve: P-224")},
		},
		{
			name:              "ec-nil-curve",
			key:               &ecdsa.PublicKey{},
			signingAlgorithms: []string{"ES256"},
			expectedErrors:    []error{errors.New("unsupported elliptic curve")},
		},
		{
			name:              "ml-dsa-44",
			key:               mustMLDSA(t, mldsa.MLDSA44()).Public(),
			signingAlgorithms: []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"},
			expectedErrors:    []error{nil, errors.New("unsupported signing algorithm for ML-DSA-44 key: ML-DSA-65"), errors.New("unsupported signing algorithm for ML-DSA-44 key: ML-DSA-87"), errors.New("unsupported signing algorithm for ML-DSA-44 key: ES256")},
		},
		{
			name:              "ml-dsa-65",
			key:               mustMLDSA(t, mldsa.MLDSA65()).Public(),
			signingAlgorithms: []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"},
			expectedErrors:    []error{errors.New("unsupported signing algorithm for ML-DSA-65 key: ML-DSA-44"), nil, errors.New("unsupported signing algorithm for ML-DSA-65 key: ML-DSA-87"), errors.New("unsupported signing algorithm for ML-DSA-65 key: ES256")},
		},
		{
			name:              "ml-dsa-87",
			key:               mustMLDSA(t, mldsa.MLDSA87()).Public(),
			signingAlgorithms: []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"},
			expectedErrors:    []error{errors.New("unsupported signing algorithm for ML-DSA-87 key: ML-DSA-44"), errors.New("unsupported signing algorithm for ML-DSA-87 key: ML-DSA-65"), nil, errors.New("unsupported signing algorithm for ML-DSA-87 key: ES256")},
		},
		{
			name:              "invalid key type",
			key:               "this is not a key",
			signingAlgorithms: []string{"ES256"},
			expectedErrors:    []error{errors.New("unsupported key type 'string'")},
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			require.Len(t, tt.expectedErrors, len(tt.signingAlgorithms))

			for ind, signingAlgorithm := range tt.signingAlgorithms {
				err := svid.ValidatePublicKeyAndSigningAlgorithm(tt.key, signingAlgorithm)
				require.Equal(t, err, tt.expectedErrors[ind])
			}
		})
	}
}

func mustMLDSA(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	return key
}

type serviceTest struct {
	client       svidv1.SVIDClient
	ef           *entryFetcher // Stores entries explicitly fetched using FetchAuthorizedEntries
	downstream   *entryFetcher // Stores Downstream entries which end up in the context
	ca           *fakeserverca.CA
	ds           *fakedatastore.DataStore
	logHook      *test.Hook
	rateLimiter  *fakeRateLimiter
	withCallerID bool
	done         func()
}

func (c *serviceTest) Cleanup() {
	c.done()
}

func setupServiceTest(t *testing.T) *serviceTest {
	trustDomain := spiffeid.RequireTrustDomainFromString("example.org")
	ca := fakeserverca.New(t, trustDomain, &fakeserverca.Options{})
	ef := &entryFetcher{}
	downstream := &entryFetcher{}
	ds := fakedatastore.New(t)

	rateLimiter := &fakeRateLimiter{}
	service := svid.New(svid.Config{
		EntryFetcher: ef,
		ServerCA:     ca,
		TrustDomain:  trustDomain,
		DataStore:    ds,
		CATTL:        ca.X509CATTL(),
		Clock:        ca.Clock(),
	})

	log, logHook := test.NewNullLogger()
	test := &serviceTest{
		ca:          ca,
		ef:          ef,
		downstream:  downstream,
		ds:          ds,
		logHook:     logHook,
		rateLimiter: rateLimiter,
	}
	overrideContext := func(ctx context.Context) context.Context {
		ctx = rpccontext.WithLogger(ctx, log)
		ctx = rpccontext.WithRateLimiter(ctx, rateLimiter)
		if test.withCallerID {
			ctx = rpccontext.WithCallerID(ctx, agentID)
		}
		if test.downstream.entries != nil {
			ctx = rpccontext.WithCallerDownstreamEntries(ctx, downstream.entries)
		}
		return ctx
	}

	server := grpctest.StartServer(t, func(s grpc.ServiceRegistrar) {
		svid.RegisterService(s, service)
	},
		grpctest.OverrideContext(overrideContext),
		grpctest.Middleware(middleware.WithAuditLog(false, false)),
	)

	conn := server.NewGRPCClient(t)

	test.client = svidv1.NewSVIDClient(conn)
	test.done = server.Stop

	return test
}

func createCSR(tb testing.TB, template *x509.CertificateRequest) []byte {
	csr, err := x509.CreateCertificateRequest(rand.Reader, template, testKey)
	require.NoError(tb, err)
	return csr
}

func verifyJWTSVIDResponse(t *testing.T, svid *types.JWTSVID, id spiffeid.ID, audience []string, issuedAt, expiresAt, defaultExpiresAt time.Time, ttl time.Duration) {
	require.NotNil(t, svid)
	require.NotEmpty(t, svid.Token)

	token, err := jwt.ParseSigned(svid.Token, jwtsvid.AllowedSignatureAlgorithms)
	require.NoError(t, err)

	var claims jwt.Claims
	err = token.UnsafeClaimsWithoutVerification(&claims)
	require.NoError(t, err)

	jwtsvidID, err := api.TrustDomainWorkloadIDFromProto(context.Background(), td, svid.Id)
	require.NoError(t, err)
	require.Equal(t, id, jwtsvidID)
	require.Equal(t, id.String(), claims.Subject)

	require.Equal(t, jwt.Audience(audience), claims.Audience)

	require.NotNil(t, claims.IssuedAt)
	require.Equal(t, issuedAt.Unix(), svid.IssuedAt)
	require.Equal(t, issuedAt.Unix(), int64(*claims.IssuedAt))

	require.NotNil(t, claims.Expiry)
	if ttl == 0 {
		require.Equal(t, defaultExpiresAt.Unix(), svid.ExpiresAt)
		require.Equal(t, defaultExpiresAt.Unix(), int64(*claims.Expiry))
	} else {
		require.Equal(t, expiresAt.Unix(), svid.ExpiresAt)
		require.Equal(t, expiresAt.Unix(), int64(*claims.Expiry))
	}
}

func verifyWITSVIDResponse(t *testing.T, svid *types.WITSVID, id spiffeid.ID, issuedAt, expiresAt, defaultExpiresAt time.Time, ttl time.Duration) {
	require.NotNil(t, svid)
	require.NotEmpty(t, svid.Token)

	token, err := jwt.ParseSigned(svid.Token, jwtsvid.AllowedSignatureAlgorithms)
	require.NoError(t, err)

	var claims jwt.Claims
	err = token.UnsafeClaimsWithoutVerification(&claims)
	require.NoError(t, err)

	jwtsvidID, err := api.TrustDomainWorkloadIDFromProto(context.Background(), td, svid.Id)
	require.NoError(t, err)
	require.Equal(t, id, jwtsvidID)
	require.Equal(t, id.String(), claims.Subject)

	require.NotNil(t, claims.IssuedAt)
	require.Equal(t, issuedAt.Unix(), svid.IssuedAt)
	require.Equal(t, issuedAt.Unix(), int64(*claims.IssuedAt))

	require.NotNil(t, claims.Expiry)
	if ttl == 0 {
		require.Equal(t, defaultExpiresAt.Unix(), svid.ExpiresAt)
		require.Equal(t, defaultExpiresAt.Unix(), int64(*claims.Expiry))
	} else {
		require.Equal(t, expiresAt.Unix(), svid.ExpiresAt)
		require.Equal(t, expiresAt.Unix(), int64(*claims.Expiry))
	}
}

type entryFetcher struct {
	err     string
	entries []*types.Entry
}

func (f *entryFetcher) LookupAuthorizedEntries(ctx context.Context, agentID spiffeid.ID, _ map[string]struct{}) (map[string]api.ReadOnlyEntry, error) {
	entries, err := f.FetchAuthorizedEntries(ctx, agentID)
	if err != nil {
		return nil, err
	}

	entriesMap := make(map[string]api.ReadOnlyEntry)
	for _, entry := range entries {
		entriesMap[entry.GetId()] = entry
	}

	return entriesMap, nil
}

func (f *entryFetcher) FetchAuthorizedEntries(ctx context.Context, agentID spiffeid.ID) ([]api.ReadOnlyEntry, error) {
	if f.err != "" {
		return nil, status.Error(codes.Internal, f.err)
	}

	caller, ok := rpccontext.CallerID(ctx)
	if !ok {
		return nil, errors.New("missing caller ID")
	}

	if caller != agentID {
		return nil, errors.New("provided caller id is different to expected")
	}

	entries := []api.ReadOnlyEntry{}
	for _, entry := range f.entries {
		entries = append(entries, api.NewReadOnlyEntry(entry))
	}

	return entries, nil
}

type fakeRateLimiter struct {
	count int
	err   error
}

func (f *fakeRateLimiter) RateLimit(_ context.Context, count int) error {
	if f.count != count {
		return fmt.Errorf("rate limiter got %d but expected %d", count, f.count)
	}

	return f.err
}

func lifetimeWarning(name, requestedTTL string, fields logrus.Fields) spiretest.LogEntry {
	data := logrus.Fields{
		telemetry.Alert:        "true",
		telemetry.AlertType:    telemetry.ShortenedLifetimeAlertType,
		telemetry.TTLName:      name,
		telemetry.RequestedTTL: requestedTTL,
		telemetry.MaxTTL:       "600",
		telemetry.CATTL:        "3600",
	}
	maps.Copy(data, fields)
	return spiretest.LogEntry{
		Level:   logrus.WarnLevel,
		Message: "Requested TTL exceeds the lifetime guaranteed by scheduled authority rotation; shorter lifetimes may be issued",
		Data:    data,
	}
}
