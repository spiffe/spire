package credtemplate_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	credentialcomposerv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/credentialcomposer/v1"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/cryptoutil"
	"github.com/spiffe/spire/pkg/common/x509util"
	"github.com/spiffe/spire/pkg/server/credtemplate"
	"github.com/spiffe/spire/pkg/server/plugin/credentialcomposer"
	"github.com/spiffe/spire/test/clock"
	"github.com/spiffe/spire/test/plugintest"
	"github.com/spiffe/spire/test/testkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	ctx                 = context.Background()
	now                 = time.Now().Add(time.Hour).Truncate(time.Minute)
	td                  = spiffeid.RequireTrustDomainFromString("domain.test")
	sn                  = big.NewInt(99)
	publicKey           = testkey.MustEC256().Public()
	publicKeyID, _      = x509util.GetSubjectKeyID(publicKey)
	mldsaPublicKey      = mustMLDSA65PublicKey()
	mldsaPublicKeyID, _ = x509util.GetSubjectKeyID(mldsaPublicKey)
	parentTTL           = 7 * 24 * time.Hour
	parentNotAfter      = now.Add(parentTTL)
	parentKey           = testkey.MustEC256().Public()
	parentKeyID, _      = x509util.GetSubjectKeyID(parentKey)
	parentChain         = []*x509.Certificate{{PublicKey: parentKey, SubjectKeyId: parentKeyID, NotAfter: parentNotAfter}}
	caID                = td.ID()
	notBefore           = now.Add(-10 * time.Second)
	x509CANotAfter      = now.Add(credtemplate.DefaultX509CATTL)
	x509SVIDNotAfter    = now.Add(credtemplate.DefaultX509SVIDTTL)
	jwtSVIDNotAfter     = now.Add(credtemplate.DefaultJWTSVIDTTL)
	witSVIDNotAfter     = now.Add(credtemplate.DefaultWITSVIDTTL)
	caKeyUsage          = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	svidKeyUsage        = x509.KeyUsageKeyEncipherment | x509.KeyUsageKeyAgreement | x509.KeyUsageDigitalSignature
	svidExtKeyUsage     = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	serverID            = spiffeid.RequireFromPath(td, "/spire/server")
	agentID             = spiffeid.RequireFromPath(td, "/spire/agent/foo/foo-1")
	workloadID          = spiffeid.RequireFromPath(td, "/workload")
)

func TestNewBuilderRequiresTrustDomain(t *testing.T) {
	_, err := credtemplate.NewBuilder(credtemplate.Config{})
	assert.EqualError(t, err, "trust domain must be set")
}

func TestNewBuilderSetsDefaults(t *testing.T) {
	builder, err := credtemplate.NewBuilder(credtemplate.Config{
		TrustDomain: td,
	})
	require.NoError(t, err)

	config := builder.Config()

	// Assert that the Clock and NewSerialNumber are not nil and then set them
	// to nil before comparing the whole config. Checking the whole config in a
	// single equality check is more future-proof but the defaults for these
	// fields are hard to compare.
	assert.NotNil(t, config.Clock)
	config.Clock = nil
	assert.NotNil(t, config.NewSerialNumber)
	config.NewSerialNumber = nil

	assert.Equal(t, credtemplate.Config{
		TrustDomain:     td,
		X509CASubject:   credtemplate.DefaultX509CASubject(),
		X509CATTL:       credtemplate.DefaultX509CATTL,
		X509SVIDSubject: credtemplate.DefaultX509SVIDSubject(),
		X509SVIDTTL:     credtemplate.DefaultX509SVIDTTL,
		JWTSVIDTTL:      credtemplate.DefaultJWTSVIDTTL,
		WITSVIDTTL:      credtemplate.DefaultWITSVIDTTL,
		JWTIssuer:       "",
		AgentSVIDTTL:    credtemplate.DefaultX509SVIDTTL,
	}, config)
}

func TestNewBuilderAllowsConfigOverrides(t *testing.T) {
	configIn := credtemplate.Config{
		TrustDomain:     td,
		X509CASubject:   pkix.Name{CommonName: "X509CA"},
		X509SVIDSubject: pkix.Name{CommonName: "X509SVID"},
		X509CATTL:       1 * time.Minute,
		X509SVIDTTL:     2 * time.Minute,
		JWTSVIDTTL:      3 * time.Minute,
		WITSVIDTTL:      4 * time.Minute,
		JWTIssuer:       "ISSUER",
		AgentSVIDTTL:    4 * time.Minute,
	}
	builder, err := credtemplate.NewBuilder(configIn)
	require.NoError(t, err)

	configOut := builder.Config()

	// Assert that the Clock and NewSerialNumber are not nil and then set them
	// to nil before comparing the whole config. Checking the whole config in a
	// single equality check is more future-proof but the defaults for these
	// fields are hard to compare.
	assert.NotNil(t, configOut.Clock)
	configOut.Clock = nil
	assert.NotNil(t, configOut.NewSerialNumber)
	configOut.NewSerialNumber = nil

	assert.Equal(t, configIn, configOut)
}

func TestBuildSelfSignedX509CATemplate(t *testing.T) {
	oneTwoThreeFourOID, err := x509.ParseOID("1.2.3.4")
	require.NoError(t, err)

	for _, tc := range []struct {
		desc             string
		overrideConfig   func(config *credtemplate.Config)
		overrideParams   func(params *credtemplate.SelfSignedX509CAParams)
		overrideExpected func(expected *x509.Certificate)
		expectErr        string
	}{
		{
			desc: "defaults",
		},
		{
			desc: "fail to get serial number",
			overrideConfig: func(config *credtemplate.Config) {
				config.NewSerialNumber = failNewSerialNumber
			},
			expectErr: "failed to get new serial number: oh no",
		},
		{
			desc: "invalid public key",
			overrideParams: func(params *credtemplate.SelfSignedX509CAParams) {
				params.PublicKey = nil
			},
			expectErr: "x509: unsupported public key type: <nil>",
		},
		{
			desc: "override X509CATTL",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509CATTL = time.Minute * 23
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(time.Minute * 23)
			},
		},
		{
			desc: "override X509CASubject",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509CASubject = pkix.Name{CommonName: "OVERRIDE"}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject = pkix.Name{CommonName: "OVERRIDE", SerialNumber: "99"}
			},
		},
		{
			desc: "override X509CASubject including SerialNumber",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509CASubject = pkix.Name{CommonName: "OVERRIDE", SerialNumber: "42"}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject = pkix.Name{CommonName: "OVERRIDE", SerialNumber: "42"}
			},
		},
		{
			desc: "single composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject.CommonName = "OVERRIDE-[1 2 3 4]"
				expected.Policies = []x509.OID{oneTwoThreeFourOID}
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "two composers",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}, fakeCC{id: []byte{2, 3, 4, 5}, onlyCommonName: true}}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject.CommonName = "OVERRIDE-[2 3 4 5]"
				expected.Policies = []x509.OID{oneTwoThreeFourOID}
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "composer fails",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{badCC{}}
			},
			expectErr: "oh no",
		},
		{
			desc: "real no-op composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{loadNoopV1Plugin(t)}
			},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			testBuilder(t, tc.overrideConfig, func(t *testing.T, credBuilder *credtemplate.Builder) {
				params := credtemplate.SelfSignedX509CAParams{
					PublicKey: publicKey,
				}
				if tc.overrideParams != nil {
					tc.overrideParams(&params)
				}
				template, err := credBuilder.BuildSelfSignedX509CATemplate(ctx, params)
				if tc.expectErr != "" {
					require.EqualError(t, err, tc.expectErr)
					return
				}
				require.NoError(t, err)

				expected := &x509.Certificate{
					SerialNumber:          sn,
					URIs:                  idURIs(caID),
					Subject:               pkix.Name{Country: []string{"US"}, SerialNumber: "99", Organization: []string{"SPIFFE"}},
					SubjectKeyId:          publicKeyID,
					BasicConstraintsValid: true,
					IsCA:                  true,
					KeyUsage:              caKeyUsage,
					NotBefore:             notBefore,
					NotAfter:              x509CANotAfter,
					PublicKey:             publicKey,
				}
				if tc.overrideExpected != nil {
					tc.overrideExpected(expected)
				}
				require.Equal(t, expected, template)
			})
		})
	}
}

func TestBuildUpstreamSignedX509CACSR(t *testing.T) {
	for _, tc := range []struct {
		desc             string
		overrideConfig   func(config *credtemplate.Config)
		overrideParams   func(params *credtemplate.UpstreamSignedX509CAParams)
		overrideExpected func(expected *x509.CertificateRequest)
		expectErr        string
	}{
		{
			desc: "defaults",
		},
		{
			desc: "fail to get serial number",
			overrideConfig: func(config *credtemplate.Config) {
				config.NewSerialNumber = failNewSerialNumber
			},
			expectErr: "failed to get new serial number: oh no",
		},
		{
			desc: "invalid public key",
			overrideParams: func(params *credtemplate.UpstreamSignedX509CAParams) {
				params.PublicKey = nil
			},
			expectErr: "x509: unsupported public key type: <nil>",
		},
		{
			desc: "override X509CASubject",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509CASubject = pkix.Name{CommonName: "OVERRIDE"}
			},
			overrideExpected: func(expected *x509.CertificateRequest) {
				expected.Subject = pkix.Name{CommonName: "OVERRIDE", SerialNumber: "99"}
			},
		},
		{
			desc: "override X509CASubject including SerialNumber",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509CASubject = pkix.Name{CommonName: "OVERRIDE", SerialNumber: "42"}
			},
			overrideExpected: func(expected *x509.CertificateRequest) {
				expected.Subject = pkix.Name{CommonName: "OVERRIDE", SerialNumber: "42"}
			},
		},
		{
			desc: "single composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}}
			},
			overrideExpected: func(expected *x509.CertificateRequest) {
				expected.Subject.CommonName = "OVERRIDE-[1 2 3 4]"
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "two composers",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}, fakeCC{id: []byte{2, 3, 4, 5}, onlyCommonName: true}}
			},
			overrideExpected: func(expected *x509.CertificateRequest) {
				expected.Subject.CommonName = "OVERRIDE-[2 3 4 5]"
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "composer fails",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{badCC{}}
			},
			expectErr: "oh no",
		},
		{
			desc: "real no-op composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{loadNoopV1Plugin(t)}
			},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			testBuilder(t, tc.overrideConfig, func(t *testing.T, credBuilder *credtemplate.Builder) {
				params := credtemplate.UpstreamSignedX509CAParams{
					PublicKey: publicKey,
				}
				if tc.overrideParams != nil {
					tc.overrideParams(&params)
				}
				template, err := credBuilder.BuildUpstreamSignedX509CACSR(ctx, params)
				if tc.expectErr != "" {
					require.EqualError(t, err, tc.expectErr)
					return
				}
				require.NoError(t, err)

				expected := &x509.CertificateRequest{
					Subject:   pkix.Name{Country: []string{"US"}, SerialNumber: "99", Organization: []string{"SPIFFE"}},
					URIs:      idURIs(caID),
					PublicKey: publicKey,
				}
				if tc.overrideExpected != nil {
					tc.overrideExpected(expected)
				}
				require.Equal(t, expected, template)
			})
		})
	}
}

func TestBuildDownstreamX509CATemplate(t *testing.T) {
	oneTwoThreeFourOID, err := x509.ParseOID("1.2.3.4")
	require.NoError(t, err)

	for _, tc := range []struct {
		desc             string
		overrideConfig   func(config *credtemplate.Config)
		overrideParams   func(params *credtemplate.DownstreamX509CAParams)
		overrideExpected func(expected *x509.Certificate)
		expectErr        string
	}{
		{
			desc: "defaults",
		},
		{
			desc: "fail to get serial number",
			overrideConfig: func(config *credtemplate.Config) {
				config.NewSerialNumber = failNewSerialNumber
			},
			expectErr: "failed to get new serial number: oh no",
		},
		{
			desc: "invalid parent chain",
			overrideParams: func(params *credtemplate.DownstreamX509CAParams) {
				params.ParentChain = nil
			},
			expectErr: "parent chain required to build downstream X509 CA template",
		},
		{
			desc: "invalid public key",
			overrideParams: func(params *credtemplate.DownstreamX509CAParams) {
				params.PublicKey = nil
			},
			expectErr: "x509: unsupported public key type: <nil>",
		},
		{
			desc: "overridden X509CASubject does not apply to downstream CA",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509CASubject = pkix.Name{CommonName: "OVERRIDE"}
			},
			overrideExpected: func(expected *x509.Certificate) {
			},
		},
		{
			desc: "with ttl",
			overrideParams: func(params *credtemplate.DownstreamX509CAParams) {
				params.TTL = credtemplate.DefaultX509SVIDTTL / 2
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(credtemplate.DefaultX509SVIDTTL / 2)
			},
		},
		{
			desc: "ttl gets capped",
			overrideParams: func(params *credtemplate.DownstreamX509CAParams) {
				params.TTL = parentTTL + time.Hour
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(parentTTL)
			},
		},
		{
			desc: "ttl gets capped by explicit expiration",
			overrideParams: func(params *credtemplate.DownstreamX509CAParams) {
				params.ExpirationCap = now.Add(time.Minute)
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(time.Minute)
			},
		},
		{
			desc: "single composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject.CommonName = "OVERRIDE-[1 2 3 4]"
				expected.Policies = []x509.OID{oneTwoThreeFourOID}
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "two composers",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}, fakeCC{id: []byte{2, 3, 4, 5}, onlyCommonName: true}}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject.CommonName = "OVERRIDE-[2 3 4 5]"
				expected.Policies = []x509.OID{oneTwoThreeFourOID}
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "composer fails",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{badCC{}}
			},
			expectErr: "oh no",
		},
		{
			desc: "real no-op composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{loadNoopV1Plugin(t)}
			},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			testBuilder(t, tc.overrideConfig, func(t *testing.T, credBuilder *credtemplate.Builder) {
				params := credtemplate.DownstreamX509CAParams{
					ParentChain: parentChain,
					PublicKey:   publicKey,
				}
				if tc.overrideParams != nil {
					tc.overrideParams(&params)
				}
				template, err := credBuilder.BuildDownstreamX509CATemplate(ctx, params)
				if tc.expectErr != "" {
					require.EqualError(t, err, tc.expectErr)
					return
				}
				require.NoError(t, err)

				expected := &x509.Certificate{
					SerialNumber:          sn,
					Subject:               pkix.Name{OrganizationalUnit: []string{"DOWNSTREAM-1"}},
					URIs:                  idURIs(caID),
					PublicKey:             publicKey,
					IsCA:                  true,
					BasicConstraintsValid: true,
					KeyUsage:              caKeyUsage,
					SubjectKeyId:          publicKeyID,
					AuthorityKeyId:        parentKeyID,
					NotBefore:             notBefore,
					NotAfter:              x509CANotAfter,
				}
				if tc.overrideExpected != nil {
					tc.overrideExpected(expected)
				}
				require.Equal(t, expected, template)
			})
		})
	}
}

func TestBuildServerX509SVIDTemplate(t *testing.T) {
	for _, tc := range []struct {
		desc             string
		overrideConfig   func(config *credtemplate.Config)
		overrideParams   func(params *credtemplate.ServerX509SVIDParams)
		overrideExpected func(expected *x509.Certificate)
		expectErr        string
	}{
		{
			desc: "defaults",
		},
		{
			desc: "fail to get serial number",
			overrideConfig: func(config *credtemplate.Config) {
				config.NewSerialNumber = failNewSerialNumber
			},
			expectErr: "failed to get new serial number: oh no",
		},
		{
			desc: "invalid parent chain",
			overrideParams: func(params *credtemplate.ServerX509SVIDParams) {
				params.ParentChain = nil
			},
			expectErr: "parent chain required to build X509-SVID template",
		},
		{
			desc: "invalid public key",
			overrideParams: func(params *credtemplate.ServerX509SVIDParams) {
				params.PublicKey = nil
			},
			expectErr: "x509: unsupported public key type: <nil>",
		},
		{
			desc: "ML-DSA public key",
			overrideParams: func(params *credtemplate.ServerX509SVIDParams) {
				params.PublicKey = mldsaPublicKey
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.PublicKey = mldsaPublicKey
				expected.SubjectKeyId = mldsaPublicKeyID
				expected.KeyUsage = x509.KeyUsageDigitalSignature
			},
		},
		{
			desc: "override X509SVIDTTL",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509SVIDTTL = credtemplate.DefaultX509SVIDTTL * 2
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(credtemplate.DefaultX509SVIDTTL * 2)
			},
		},
		{
			desc: "ttl capped by parent chain",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509SVIDTTL = parentTTL + time.Hour
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(parentTTL)
			},
		},
		{
			desc: "ttl capped by explicit expiration",
			overrideParams: func(params *credtemplate.ServerX509SVIDParams) {
				params.ExpirationCap = now.Add(time.Minute)
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(time.Minute)
			},
		},
		{
			desc: "override X509SVIDSubject",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509SVIDSubject = pkix.Name{CommonName: "OVERRIDE"}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject = pkix.Name{
					CommonName: "OVERRIDE",
				}
			},
		},
		{
			desc: "single composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject.CommonName = "OVERRIDE-[1 2 3 4]"
				expected.DNSNames = []string{"OVERRIDE-[1 2 3 4]"}
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "two composers",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}, fakeCC{id: []byte{2, 3, 4, 5}, onlyCommonName: true}}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject.CommonName = "OVERRIDE-[2 3 4 5]"
				expected.DNSNames = []string{"OVERRIDE-[1 2 3 4]"}
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "composer fails",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{badCC{}}
			},
			expectErr: "oh no",
		},
		{
			desc: "real no-op composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{loadNoopV1Plugin(t)}
			},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			testBuilder(t, tc.overrideConfig, func(t *testing.T, credBuilder *credtemplate.Builder) {
				params := credtemplate.ServerX509SVIDParams{
					ParentChain: parentChain,
					PublicKey:   publicKey,
				}
				if tc.overrideParams != nil {
					tc.overrideParams(&params)
				}
				template, err := credBuilder.BuildServerX509SVIDTemplate(ctx, params)
				if tc.expectErr != "" {
					require.EqualError(t, err, tc.expectErr)
					return
				}
				require.NoError(t, err)

				expected := &x509.Certificate{
					SerialNumber: sn,
					Subject: pkix.Name{
						Country:      []string{"US"},
						Organization: []string{"SPIRE"},
					},
					SubjectKeyId:          publicKeyID,
					AuthorityKeyId:        parentKeyID,
					URIs:                  idURIs(serverID),
					PublicKey:             publicKey,
					BasicConstraintsValid: true,
					IsCA:                  false,
					KeyUsage:              svidKeyUsage,
					ExtKeyUsage:           svidExtKeyUsage,
					NotBefore:             notBefore,
					NotAfter:              x509SVIDNotAfter,
				}
				if tc.overrideExpected != nil {
					tc.overrideExpected(expected)
				}
				require.Equal(t, expected, template)
			})
		})
	}
}

func TestBuildAgentX509SVIDTemplate(t *testing.T) {
	for _, tc := range []struct {
		desc             string
		overrideConfig   func(config *credtemplate.Config)
		overrideParams   func(params *credtemplate.AgentX509SVIDParams)
		overrideExpected func(expected *x509.Certificate)
		expectErr        string
	}{
		{
			desc: "defaults",
		},
		{
			desc: "fail to get serial number",
			overrideConfig: func(config *credtemplate.Config) {
				config.NewSerialNumber = failNewSerialNumber
			},
			expectErr: "failed to get new serial number: oh no",
		},
		{
			desc: "invalid parent chain",
			overrideParams: func(params *credtemplate.AgentX509SVIDParams) {
				params.ParentChain = nil
			},
			expectErr: "parent chain required to build X509-SVID template",
		},
		{
			desc: "empty SPIFFE ID",
			overrideParams: func(params *credtemplate.AgentX509SVIDParams) {
				params.SPIFFEID = spiffeid.ID{}
			},
			expectErr: "invalid X509-SVID ID: cannot be empty",
		},
		{
			desc: "SPIFFE ID from another trust domain",
			overrideParams: func(params *credtemplate.AgentX509SVIDParams) {
				params.SPIFFEID = spiffeid.RequireFromString("spiffe://otherdomain.test/spire/agent/foo/foo-1")
			},
			expectErr: `invalid X509-SVID ID: "spiffe://otherdomain.test/spire/agent/foo/foo-1" is not a member of trust domain "domain.test"`,
		},
		{
			desc: "invalid public key",
			overrideParams: func(params *credtemplate.AgentX509SVIDParams) {
				params.PublicKey = nil
			},
			expectErr: "x509: unsupported public key type: <nil>",
		},
		{
			desc: "ML-DSA public key",
			overrideParams: func(params *credtemplate.AgentX509SVIDParams) {
				params.PublicKey = mldsaPublicKey
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.PublicKey = mldsaPublicKey
				expected.SubjectKeyId = mldsaPublicKeyID
				expected.KeyUsage = x509.KeyUsageDigitalSignature
			},
		},
		{
			desc: "override X509SVIDTTL",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509SVIDTTL = credtemplate.DefaultX509SVIDTTL * 2
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(credtemplate.DefaultX509SVIDTTL * 2)
			},
		},
		{
			desc: "override AgentX509SVIDTTL",
			overrideConfig: func(config *credtemplate.Config) {
				// Set X509SVIDTTL as well just to make sure the AgentX509SVIDTTL is preferred.
				config.X509SVIDTTL = credtemplate.DefaultX509SVIDTTL * 2
				config.AgentSVIDTTL = credtemplate.DefaultX509SVIDTTL * 3
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(credtemplate.DefaultX509SVIDTTL * 3)
			},
		},
		{
			desc: "ttl capped by parent chain",
			overrideConfig: func(config *credtemplate.Config) {
				config.AgentSVIDTTL = parentTTL + time.Hour
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(parentTTL)
			},
		},
		{
			desc: "ttl capped by explicit expiration",
			overrideParams: func(params *credtemplate.AgentX509SVIDParams) {
				params.ExpirationCap = now.Add(time.Minute)
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(time.Minute)
			},
		},
		{
			desc: "override X509SVIDSubject",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509SVIDSubject = pkix.Name{CommonName: "OVERRIDE"}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject = pkix.Name{
					CommonName: "OVERRIDE",
				}
			},
		},
		{
			desc: "single composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject.CommonName = "OVERRIDE-[1 2 3 4]"
				expected.DNSNames = []string{"OVERRIDE-[1 2 3 4]"}
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "two composers",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}, fakeCC{id: []byte{2, 3, 4, 5}, onlyCommonName: true}}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject.CommonName = "OVERRIDE-[2 3 4 5]"
				expected.DNSNames = []string{"OVERRIDE-[1 2 3 4]"}
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "composer fails",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{badCC{}}
			},
			expectErr: "oh no",
		},
		{
			desc: "real no-op composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{loadNoopV1Plugin(t)}
			},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			testBuilder(t, tc.overrideConfig, func(t *testing.T, credBuilder *credtemplate.Builder) {
				params := credtemplate.AgentX509SVIDParams{
					ParentChain: parentChain,
					PublicKey:   publicKey,
					SPIFFEID:    agentID,
				}
				if tc.overrideParams != nil {
					tc.overrideParams(&params)
				}
				template, err := credBuilder.BuildAgentX509SVIDTemplate(ctx, params)
				if tc.expectErr != "" {
					require.EqualError(t, err, tc.expectErr)
					return
				}
				require.NoError(t, err)

				expected := &x509.Certificate{
					SerialNumber: sn,
					Subject: pkix.Name{
						Country:      []string{"US"},
						Organization: []string{"SPIRE"},
					},
					SubjectKeyId:          publicKeyID,
					AuthorityKeyId:        parentKeyID,
					URIs:                  idURIs(agentID),
					PublicKey:             publicKey,
					BasicConstraintsValid: true,
					IsCA:                  false,
					KeyUsage:              svidKeyUsage,
					ExtKeyUsage:           svidExtKeyUsage,
					NotBefore:             notBefore,
					NotAfter:              x509SVIDNotAfter,
				}
				if tc.overrideExpected != nil {
					tc.overrideExpected(expected)
				}
				require.Equal(t, expected, template)
			})
		})
	}
}

func TestBuildWorkloadX509SVIDTemplate(t *testing.T) {
	for _, tc := range []struct {
		desc             string
		overrideConfig   func(config *credtemplate.Config)
		overrideParams   func(params *credtemplate.WorkloadX509SVIDParams)
		overrideExpected func(expected *x509.Certificate)
		expectErr        string
	}{
		{
			desc: "defaults",
		},
		{
			desc: "fail to get serial number",
			overrideConfig: func(config *credtemplate.Config) {
				config.NewSerialNumber = failNewSerialNumber
			},
			expectErr: "failed to get new serial number: oh no",
		},
		{
			desc: "invalid parent chain",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.ParentChain = nil
			},
			expectErr: "parent chain required to build X509-SVID template",
		},
		{
			desc: "empty SPIFFE ID",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.SPIFFEID = spiffeid.ID{}
			},
			expectErr: "invalid X509-SVID ID: cannot be empty",
		},
		{
			desc: "SPIFFE ID from another trust domain",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.SPIFFEID = spiffeid.RequireFromString("spiffe://otherdomain.test/spire/agent/foo/foo-1")
			},
			expectErr: `invalid X509-SVID ID: "spiffe://otherdomain.test/spire/agent/foo/foo-1" is not a member of trust domain "domain.test"`,
		},
		{
			desc: "invalid public key",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.PublicKey = nil
			},
			expectErr: "x509: unsupported public key type: <nil>",
		},
		{
			desc: "ML-DSA public key",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.PublicKey = mldsaPublicKey
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.PublicKey = mldsaPublicKey
				expected.SubjectKeyId = mldsaPublicKeyID
				expected.KeyUsage = x509.KeyUsageDigitalSignature
			},
		},
		{
			desc: "invalid DNS names",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.PublicKey = nil
			},
			expectErr: "x509: unsupported public key type: <nil>",
		},
		{
			desc: "override X509SVIDTTL",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509SVIDTTL = credtemplate.DefaultX509SVIDTTL * 2
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(credtemplate.DefaultX509SVIDTTL * 2)
			},
		},
		{
			desc: "ttl capped by parent chain",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509SVIDTTL = parentTTL + time.Hour
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(parentTTL)
			},
		},
		{
			desc: "override X509SVIDSubject",
			overrideConfig: func(config *credtemplate.Config) {
				config.X509SVIDSubject = pkix.Name{CommonName: "OVERRIDE"}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject = pkix.Name{
					CommonName: "OVERRIDE",
				}
			},
		},
		{
			desc: "with DNS names",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.DNSNames = []string{"DNSNAME1", "DNSNAME2"}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.DNSNames = []string{"DNSNAME1", "DNSNAME2"}
				// CommonName is set to first DNS name by default
				expected.Subject.CommonName = "DNSNAME1"
			},
		},
		{
			desc: "with DNS names and subject",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.DNSNames = []string{"DNSNAME1", "DNSNAME2"}
				params.Subject.CommonName = "COMMONNAME"
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.DNSNames = []string{"DNSNAME1", "DNSNAME2"}
				// CommonName is set to first DNS name by default even when
				// Subject is explicit.
				expected.Subject = pkix.Name{
					CommonName: "DNSNAME1",
				}
			},
		},
		{
			desc: "with DNS names and subject and composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}, onlyCommonName: true}}
			},
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.DNSNames = []string{"DNSNAME1", "DNSNAME2"}
				params.Subject.CommonName = "COMMONNAME"
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.DNSNames = []string{"DNSNAME1", "DNSNAME2"}
				// CommonName would normally be set to first DNS name by
				// default even when Subject is explicit but the composer is
				// allowed to override.
				expected.Subject = pkix.Name{
					CommonName: "OVERRIDE-[1 2 3 4]",
				}
			},
		},

		{
			desc: "with ttl",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.TTL = credtemplate.DefaultX509SVIDTTL / 2
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(credtemplate.DefaultX509SVIDTTL / 2)
			},
		},
		{
			desc: "ttl gets capped",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.TTL = parentTTL + time.Hour
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(parentTTL)
			},
		},
		{
			desc: "ttl gets capped by explicit expiration",
			overrideParams: func(params *credtemplate.WorkloadX509SVIDParams) {
				params.ExpirationCap = now.Add(time.Minute)
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.NotAfter = now.Add(time.Minute)
			},
		},
		{
			desc: "single composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject.CommonName = "OVERRIDE-[1 2 3 4]"
				expected.DNSNames = []string{"OVERRIDE-[1 2 3 4]"}
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "two composers",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}, fakeCC{id: []byte{2, 3, 4, 5}, onlyCommonName: true}}
			},
			overrideExpected: func(expected *x509.Certificate) {
				expected.Subject.CommonName = "OVERRIDE-[2 3 4 5]"
				expected.DNSNames = []string{"OVERRIDE-[1 2 3 4]"}
				expected.ExtraExtensions = []pkix.Extension{{Id: makeOID(1, 2, 3, 4), Value: []byte{1, 2, 3, 4}}}
			},
		},
		{
			desc: "composer fails",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{badCC{}}
			},
			expectErr: "oh no",
		},
		{
			desc: "real no-op composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{loadNoopV1Plugin(t)}
			},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			testBuilder(t, tc.overrideConfig, func(t *testing.T, credBuilder *credtemplate.Builder) {
				params := credtemplate.WorkloadX509SVIDParams{
					ParentChain: parentChain,
					PublicKey:   publicKey,
					SPIFFEID:    workloadID,
				}
				if tc.overrideParams != nil {
					tc.overrideParams(&params)
				}
				template, err := credBuilder.BuildWorkloadX509SVIDTemplate(ctx, params)
				if tc.expectErr != "" {
					require.EqualError(t, err, tc.expectErr)
					return
				}
				require.NoError(t, err)

				expected := &x509.Certificate{
					SerialNumber: sn,
					Subject: pkix.Name{
						Country:      []string{"US"},
						Organization: []string{"SPIRE"},
					},
					SubjectKeyId:          publicKeyID,
					AuthorityKeyId:        parentKeyID,
					URIs:                  idURIs(workloadID),
					PublicKey:             publicKey,
					BasicConstraintsValid: true,
					IsCA:                  false,
					KeyUsage:              svidKeyUsage,
					ExtKeyUsage:           svidExtKeyUsage,
					NotBefore:             notBefore,
					NotAfter:              x509SVIDNotAfter,
				}
				if tc.overrideExpected != nil {
					tc.overrideExpected(expected)
				}
				require.Equal(t, expected, template)
			})
		})
	}
}

func TestBuildWorkloadJWTSVIDClaims(t *testing.T) {
	for _, tc := range []struct {
		desc             string
		overrideConfig   func(config *credtemplate.Config)
		overrideParams   func(params *credtemplate.WorkloadJWTSVIDParams)
		overrideExpected func(expected map[string]any)
		expectErr        string
	}{
		{
			desc: "defaults",
		},
		{
			desc: "empty SPIFFE ID",
			overrideParams: func(params *credtemplate.WorkloadJWTSVIDParams) {
				params.SPIFFEID = spiffeid.ID{}
			},
			expectErr: "invalid JWT-SVID ID: cannot be empty",
		},
		{
			desc: "SPIFFE ID from another trust domain",
			overrideParams: func(params *credtemplate.WorkloadJWTSVIDParams) {
				params.SPIFFEID = spiffeid.RequireFromString("spiffe://otherdomain.test/spire/agent/foo/foo-1")
			},
			expectErr: `invalid JWT-SVID ID: "spiffe://otherdomain.test/spire/agent/foo/foo-1" is not a member of trust domain "domain.test"`,
		},
		{
			desc: "empty audience",
			overrideParams: func(params *credtemplate.WorkloadJWTSVIDParams) {
				params.Audience = nil
			},
			expectErr: "invalid JWT-SVID audience: cannot be empty",
		},
		{
			desc: "empty audience value",
			overrideParams: func(params *credtemplate.WorkloadJWTSVIDParams) {
				params.Audience = []string{""}
			},
			expectErr: "invalid JWT-SVID audience: cannot be empty",
		},
		{
			desc: "empty audience value otherwise ignored",
			overrideParams: func(params *credtemplate.WorkloadJWTSVIDParams) {
				params.Audience = []string{"", "AUDIENCE"}
			},
		},
		{
			desc: "multiple audience value",
			overrideParams: func(params *credtemplate.WorkloadJWTSVIDParams) {
				params.Audience = []string{"AUDIENCE1", "AUDIENCE2"}
			},
			overrideExpected: func(expected map[string]any) {
				expected["aud"] = []string{"AUDIENCE1", "AUDIENCE2"}
			},
		},
		{
			desc: "override JWTSVIDTTL",
			overrideConfig: func(config *credtemplate.Config) {
				config.JWTSVIDTTL = credtemplate.DefaultJWTSVIDTTL * 2
			},
			overrideExpected: func(expected map[string]any) {
				expected["exp"] = jwt.NewNumericDate(now.Add(credtemplate.DefaultJWTSVIDTTL * 2))
			},
		},
		{
			desc: "ttl capped by expiration cap",
			overrideConfig: func(config *credtemplate.Config) {
				config.JWTSVIDTTL = parentTTL + time.Hour
			},
			overrideParams: func(params *credtemplate.WorkloadJWTSVIDParams) {
				params.ExpirationCap = now.Add(parentTTL)
			},
			overrideExpected: func(expected map[string]any) {
				expected["exp"] = jwt.NewNumericDate(now.Add(parentTTL))
			},
		},
		{
			desc: "with ttl",
			overrideParams: func(params *credtemplate.WorkloadJWTSVIDParams) {
				params.TTL = credtemplate.DefaultJWTSVIDTTL / 2
			},
			overrideExpected: func(expected map[string]any) {
				expected["exp"] = jwt.NewNumericDate(now.Add(credtemplate.DefaultJWTSVIDTTL / 2))
			},
		},
		{
			desc: "with issuer",
			overrideConfig: func(config *credtemplate.Config) {
				config.JWTIssuer = "ISSUER"
			},
			overrideExpected: func(expected map[string]any) {
				expected["iss"] = "ISSUER"
			},
		},

		{
			desc: "single composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}}
			},
			overrideExpected: func(expected map[string]any) {
				expected["foo"] = "VALUE-[1 2 3 4]"
				expected["bar"] = "VALUE-[1 2 3 4]"
			},
		},
		{
			desc: "two composers",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}}, fakeCC{id: []byte{2, 3, 4, 5}, onlyFoo: true}}
			},
			overrideExpected: func(expected map[string]any) {
				expected["foo"] = "VALUE-[2 3 4 5]"
				expected["bar"] = "VALUE-[1 2 3 4]"
			},
		},
		{
			desc: "composer fails",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{badCC{}}
			},
			expectErr: "oh no",
		},
		{
			desc: "real no-op composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{loadNoopV1Plugin(t)}
			},
		},
		{
			desc: "real grpc composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{loadGrpcPlugin(t)}
			},
			overrideExpected: func(expected map[string]any) {
				expected["aud"] = []any{"AUDIENCE"}
				expected["iat"] = now.Unix()
				expected["exp"] = jwtSVIDNotAfter.Unix()
			},
		},
		{
			desc: "real grpc composer overriding first composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{fakeCC{id: []byte{1, 2, 3, 4}, onlyFoo: true, addInt64: true}, loadGrpcPlugin(t)}
			},
			overrideExpected: func(expected map[string]any) {
				expected["aud"] = []any{"AUDIENCE"}
				expected["iat"] = now.Unix()
				expected["exp"] = jwtSVIDNotAfter.Unix()
				expected["foo"] = "VALUE-[1 2 3 4]"
				expected["i64"] = float64(math.MaxInt64)
			},
		},
		{
			desc: "real grpc composer with second composer",
			overrideConfig: func(config *credtemplate.Config) {
				config.CredentialComposers = []credentialcomposer.CredentialComposer{loadGrpcPlugin(t), fakeCC{id: []byte{1, 2, 3, 4}, onlyFoo: true, addInt64: true}}
			},
			overrideExpected: func(expected map[string]any) {
				expected["aud"] = []any{"AUDIENCE"}
				expected["iat"] = now.Unix()
				expected["exp"] = jwtSVIDNotAfter.Unix()
				expected["foo"] = "VALUE-[1 2 3 4]"
				expected["i64"] = math.MaxInt64
			},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			testBuilder(t, tc.overrideConfig, func(t *testing.T, credBuilder *credtemplate.Builder) {
				params := credtemplate.WorkloadJWTSVIDParams{
					SPIFFEID: workloadID,
					Audience: []string{"AUDIENCE"},
				}
				if tc.overrideParams != nil {
					tc.overrideParams(&params)
				}
				template, err := credBuilder.BuildWorkloadJWTSVIDClaims(ctx, params)
				if tc.expectErr != "" {
					require.EqualError(t, err, tc.expectErr)
					return
				}
				require.NoError(t, err)
				require.NotContains(t, template, "jti", "jti should not be set when IncludeJTI is false")

				expected := map[string]any{
					"aud": []string{"AUDIENCE"},
					"iat": jwt.NewNumericDate(now),
					"exp": jwt.NewNumericDate(jwtSVIDNotAfter),
					"sub": workloadID.String(),
				}
				if tc.overrideExpected != nil {
					tc.overrideExpected(expected)
				}
				require.Equal(t, expected, template)
			})
		})
	}
}

func TestBuildWorkloadJWTSVIDClaimsNumbersAfterComposer(t *testing.T) {
	const (
		maxSafeInteger = 1<<53 - 1
		claimName      = "n"
	)

	grpcLast := func(t *testing.T, value any) []credentialcomposer.CredentialComposer {
		return []credentialcomposer.CredentialComposer{claimCC{name: claimName, value: value}, loadGrpcPlugin(t)}
	}
	grpcFirst := func(t *testing.T, value any) []credentialcomposer.CredentialComposer {
		return []credentialcomposer.CredentialComposer{loadGrpcPlugin(t), claimCC{name: claimName, value: value}}
	}
	noGrpc := func(_ *testing.T, value any) []credentialcomposer.CredentialComposer {
		return []credentialcomposer.CredentialComposer{claimCC{name: claimName, value: value}}
	}

	for _, tc := range []struct {
		desc      string
		composers func(*testing.T, any) []credentialcomposer.CredentialComposer
		value     any
		// expectClaim is the Go value the builder returns for the claim.
		expectClaim any
		// expectJSON is the claim as it is written in the signed token payload.
		expectJSON string
		// expectErr is the error returned by the builder, if any.
		expectErr string
		// expectSignErr is the error returned when signing the claims, if any.
		expectSignErr string
	}{
		{
			desc:        "max int32",
			composers:   grpcLast,
			value:       math.MaxInt32,
			expectClaim: int64(math.MaxInt32),
			expectJSON:  "2147483647",
		},
		{
			desc:        "min int32",
			composers:   grpcLast,
			value:       math.MinInt32,
			expectClaim: int64(math.MinInt32),
			expectJSON:  "-2147483648",
		},
		{
			desc:        "unix timestamp in a custom claim",
			composers:   grpcLast,
			value:       1700000000,
			expectClaim: int64(1700000000),
			expectJSON:  "1700000000",
		},
		{
			desc:        "largest safe integer",
			composers:   grpcLast,
			value:       int64(maxSafeInteger),
			expectClaim: int64(maxSafeInteger),
			expectJSON:  "9007199254740991",
		},
		{
			desc:        "smallest safe integer",
			composers:   grpcLast,
			value:       int64(-maxSafeInteger),
			expectClaim: int64(-maxSafeInteger),
			expectJSON:  "-9007199254740991",
		},
		{
			desc:        "zero",
			composers:   grpcLast,
			value:       0,
			expectClaim: int64(0),
			expectJSON:  "0",
		},
		{
			desc:        "nested object and array",
			composers:   grpcLast,
			value:       map[string]any{"a": 1700000000, "b": []any{1700000000, 1.5}},
			expectClaim: map[string]any{"a": int64(1700000000), "b": []any{int64(1700000000), 1.5}},
			expectJSON:  `{"a":1700000000,"b":[1700000000,1.5]}`,
		},
		{
			desc:        "one past the largest safe integer is left alone",
			composers:   grpcLast,
			value:       int64(maxSafeInteger + 1),
			expectClaim: float64(maxSafeInteger + 1),
			expectJSON:  "9.007199254740992e+15",
		},
		{
			desc:        "integer above the safe range is left alone",
			composers:   grpcLast,
			value:       int64(maxSafeInteger + 3),
			expectClaim: float64(maxSafeInteger + 3),
			expectJSON:  "9.007199254740994e+15",
		},
		{
			desc:        "one past the smallest safe integer is left alone",
			composers:   grpcLast,
			value:       int64(-maxSafeInteger - 1),
			expectClaim: float64(-maxSafeInteger - 1),
			expectJSON:  "-9.007199254740992e+15",
		},
		{
			desc:        "max int64 is left alone",
			composers:   grpcLast,
			value:       math.MaxInt64,
			expectClaim: float64(math.MaxInt64),
			expectJSON:  "9.223372036854776e+18",
		},
		{
			desc:        "fraction is left alone",
			composers:   grpcLast,
			value:       1.5,
			expectClaim: 1.5,
			expectJSON:  "1.5",
		},
		{
			desc:        "negative zero is left alone",
			composers:   grpcLast,
			value:       math.Copysign(0, -1),
			expectClaim: math.Copysign(0, -1),
			expectJSON:  "-0",
		},
		{
			desc:      "positive infinity is rejected by the plugin wrapper",
			composers: grpcLast,
			value:     math.Inf(1),
			expectErr: "rpc error: code = Internal desc = credentialcomposer(grpcPlugin): invalid workload JWTSVID attributes: failed to marshal claims: json: unsupported value: +Inf",
		},
		{
			desc:      "NaN is rejected by the plugin wrapper",
			composers: grpcLast,
			value:     math.NaN(),
			expectErr: "rpc error: code = Internal desc = credentialcomposer(grpcPlugin): invalid workload JWTSVID attributes: failed to marshal claims: json: unsupported value: NaN",
		},
		{
			desc:          "positive infinity set after the plugin is left alone",
			composers:     grpcFirst,
			value:         math.Inf(1),
			expectClaim:   math.Inf(1),
			expectSignErr: "json: unsupported value: +Inf",
		},
		{
			desc:          "NaN set after the plugin is left alone",
			composers:     grpcFirst,
			value:         math.NaN(),
			expectClaim:   math.NaN(),
			expectSignErr: "json: unsupported value: NaN",
		},
		{
			desc:        "integer set after the plugin keeps its type",
			composers:   grpcFirst,
			value:       math.MaxInt32,
			expectClaim: math.MaxInt32,
			expectJSON:  "2147483647",
		},
		{
			desc:        "integer set without a plugin keeps its type",
			composers:   noGrpc,
			value:       math.MaxInt32,
			expectClaim: math.MaxInt32,
			expectJSON:  "2147483647",
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			overrideConfig := func(config *credtemplate.Config) {
				config.CredentialComposers = tc.composers(t, tc.value)
			}
			testBuilder(t, overrideConfig, func(t *testing.T, credBuilder *credtemplate.Builder) {
				claims, err := credBuilder.BuildWorkloadJWTSVIDClaims(ctx, credtemplate.WorkloadJWTSVIDParams{
					SPIFFEID: workloadID,
					Audience: []string{"AUDIENCE"},
				})
				if tc.expectErr != "" {
					require.EqualError(t, err, tc.expectErr)
					return
				}
				require.NoError(t, err)

				if expected, ok := tc.expectClaim.(float64); ok {
					// Compare bits so that -0 differs from 0 and NaN equals NaN.
					actual, ok := claims[claimName].(float64)
					require.True(t, ok, "claim should be a float64, got %T", claims[claimName])
					require.Equal(t, math.Float64bits(expected), math.Float64bits(actual))
				} else {
					require.Equal(t, tc.expectClaim, claims[claimName])
				}

				payload, err := signedJWTPayload(claims)
				if tc.expectSignErr != "" {
					require.EqualError(t, err, tc.expectSignErr)
					return
				}
				require.NoError(t, err)

				// Compare the payload text of the signed token. Decoding it
				// again would turn every number back into a float64.
				expectedPayload := fmt.Sprintf(`{"aud":["AUDIENCE"],"exp":%d,"iat":%d,"n":%s,"sub":%q}`,
					jwtSVIDNotAfter.Unix(), now.Unix(), tc.expectJSON, workloadID.String())
				require.Equal(t, expectedPayload, payload)
			})
		})
	}
}

func TestBuildWorkloadWITSVIDClaims(t *testing.T) {
	for _, tc := range []struct {
		desc             string
		overrideConfig   func(config *credtemplate.Config)
		overrideParams   func(params *credtemplate.WorkloadWITSVIDParams)
		overrideExpected func(expected map[string]any)
		expectErr        string
	}{
		{
			desc: "defaults",
		},
		{
			desc: "empty SPIFFE ID",
			overrideParams: func(params *credtemplate.WorkloadWITSVIDParams) {
				params.SPIFFEID = spiffeid.ID{}
			},
			expectErr: "invalid WIT-SVID ID: cannot be empty",
		},
		{
			desc: "SPIFFE ID from another trust domain",
			overrideParams: func(params *credtemplate.WorkloadWITSVIDParams) {
				params.SPIFFEID = spiffeid.RequireFromString("spiffe://otherdomain.test/spire/agent/foo/foo-1")
			},
			expectErr: `invalid WIT-SVID ID: "spiffe://otherdomain.test/spire/agent/foo/foo-1" is not a member of trust domain "domain.test"`,
		},
		{
			desc: "override WITSVIDTTL",
			overrideConfig: func(config *credtemplate.Config) {
				config.WITSVIDTTL = credtemplate.DefaultWITSVIDTTL * 2
			},
			overrideExpected: func(expected map[string]any) {
				expected["exp"] = jwt.NewNumericDate(now.Add(credtemplate.DefaultWITSVIDTTL * 2))
			},
		},
		{
			desc: "ttl capped by expiration cap",
			overrideConfig: func(config *credtemplate.Config) {
				config.WITSVIDTTL = parentTTL + time.Hour
			},
			overrideParams: func(params *credtemplate.WorkloadWITSVIDParams) {
				params.ExpirationCap = now.Add(parentTTL)
			},
			overrideExpected: func(expected map[string]any) {
				expected["exp"] = jwt.NewNumericDate(now.Add(parentTTL))
			},
		},
		{
			desc: "with ttl",
			overrideParams: func(params *credtemplate.WorkloadWITSVIDParams) {
				params.TTL = credtemplate.DefaultWITSVIDTTL / 2
			},
			overrideExpected: func(expected map[string]any) {
				expected["exp"] = jwt.NewNumericDate(now.Add(credtemplate.DefaultWITSVIDTTL / 2))
			},
		},
		{
			desc: "without issuer",
		},
		{
			desc: "with issuer",
			overrideConfig: func(config *credtemplate.Config) {
				config.WITIssuer = "ISSUER"
			},
			overrideExpected: func(expected map[string]any) {
				expected["iss"] = "ISSUER"
			},
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			testBuilder(t, tc.overrideConfig, func(t *testing.T, credBuilder *credtemplate.Builder) {
				signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)

				params := credtemplate.WorkloadWITSVIDParams{
					SPIFFEID: workloadID,
					PublicKey: jose.JSONWebKey{
						Key: signer.PublicKey,
					},
				}
				if tc.overrideParams != nil {
					tc.overrideParams(&params)
				}
				template, err := credBuilder.BuildWorkloadWITSVIDClaims(ctx, params)
				if tc.expectErr != "" {
					require.EqualError(t, err, tc.expectErr)
					return
				}
				require.NoError(t, err)

				expected := map[string]any{
					"exp": jwt.NewNumericDate(witSVIDNotAfter),
					"iat": jwt.NewNumericDate(now),
					"sub": workloadID.String(),
					"cnf": map[string]any{
						"jwk": jose.JSONWebKey{
							Key: signer.PublicKey,
						},
					},
				}
				if tc.overrideExpected != nil {
					tc.overrideExpected(expected)
				}
				require.Equal(t, expected, template)
			})
		})
	}
}

func TestBuildWorkloadJWTSVIDClaimsIncludeJTI(t *testing.T) {
	testBuilder(t, nil, func(t *testing.T, credBuilder *credtemplate.Builder) {
		params := credtemplate.WorkloadJWTSVIDParams{
			SPIFFEID:   workloadID,
			Audience:   []string{"AUDIENCE"},
			IncludeJTI: true,
		}

		jtis := make(map[string]bool)
		for range 10 {
			template, err := credBuilder.BuildWorkloadJWTSVIDClaims(ctx, params)
			require.NoError(t, err)

			jti, ok := template["jti"].(string)
			require.True(t, ok, "jti claim should be a string")
			require.NotEmpty(t, jti, "jti should not be empty")

			decoded, err := base64.RawURLEncoding.DecodeString(jti)
			require.NoError(t, err, "jti should be a valid base64url string")
			require.Len(t, decoded, 16, "jti should encode 16 random bytes")

			require.False(t, jtis[jti], "jti should be unique across calls")
			jtis[jti] = true
		}
	})
}

func testBuilder(t *testing.T, overrideConfig func(config *credtemplate.Config), fn func(*testing.T, *credtemplate.Builder)) {
	config := credtemplate.Config{
		TrustDomain:     td,
		Clock:           clock.NewMockAt(t, now),
		NewSerialNumber: func() (*big.Int, error) { return sn, nil },
	}
	if overrideConfig != nil {
		overrideConfig(&config)
	}
	credBuilder, err := credtemplate.NewBuilder(config)
	require.NoError(t, err)
	fn(t, credBuilder)
}

func failNewSerialNumber() (*big.Int, error) { return nil, errors.New("oh no") }

type badCC struct {
	catalog.PluginInfo
}

func (badCC) ComposeServerX509CA(context.Context, credentialcomposer.X509CAAttributes) (credentialcomposer.X509CAAttributes, error) {
	return credentialcomposer.X509CAAttributes{}, errors.New("oh no")
}

func (badCC) ComposeServerX509SVID(context.Context, credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	return credentialcomposer.X509SVIDAttributes{}, errors.New("oh no")
}

func (badCC) ComposeAgentX509SVID(context.Context, spiffeid.ID, crypto.PublicKey, credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	return credentialcomposer.X509SVIDAttributes{}, errors.New("oh no")
}

func (badCC) ComposeWorkloadX509SVID(context.Context, spiffeid.ID, crypto.PublicKey, credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	return credentialcomposer.X509SVIDAttributes{}, errors.New("oh no")
}

func (badCC) ComposeWorkloadJWTSVID(context.Context, spiffeid.ID, credentialcomposer.JWTSVIDAttributes) (credentialcomposer.JWTSVIDAttributes, error) {
	return credentialcomposer.JWTSVIDAttributes{}, errors.New("oh no")
}

type fakeCC struct {
	catalog.PluginInfo

	id             []byte
	onlyCommonName bool
	onlyFoo        bool
	addInt64       bool
}

func (cc fakeCC) ComposeServerX509CA(_ context.Context, attributes credentialcomposer.X509CAAttributes) (credentialcomposer.X509CAAttributes, error) {
	attributes.Subject.CommonName = cc.applySuffix("OVERRIDE")

	if !cc.onlyCommonName {
		var uids []uint64
		for _, id := range cc.id {
			uids = append(uids, uint64(id))
		}
		oid, err := x509.OIDFromInts(uids)
		if err != nil {
			return attributes, err
		}

		attributes.Policies = []x509.OID{oid}
		attributes.ExtraExtensions = []pkix.Extension{{Id: makeOID(cc.id...), Value: cc.id}}
	}
	return attributes, nil
}

func (cc fakeCC) ComposeServerX509SVID(_ context.Context, attributes credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	return cc.overrideX509SVIDAttributes(attributes), nil
}

func (cc fakeCC) ComposeAgentX509SVID(_ context.Context, _ spiffeid.ID, _ crypto.PublicKey, attributes credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	return cc.overrideX509SVIDAttributes(attributes), nil
}

func (cc fakeCC) ComposeWorkloadX509SVID(_ context.Context, _ spiffeid.ID, _ crypto.PublicKey, attributes credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	return cc.overrideX509SVIDAttributes(attributes), nil
}

func (cc fakeCC) ComposeWorkloadJWTSVID(_ context.Context, _ spiffeid.ID, attributes credentialcomposer.JWTSVIDAttributes) (credentialcomposer.JWTSVIDAttributes, error) {
	attributes.Claims["foo"] = cc.applySuffix("VALUE")
	if !cc.onlyFoo {
		attributes.Claims["bar"] = cc.applySuffix("VALUE")
	}
	if cc.addInt64 {
		attributes.Claims["i64"] = math.MaxInt64
	}
	return attributes, nil
}

func (cc fakeCC) overrideX509SVIDAttributes(attributes credentialcomposer.X509SVIDAttributes) credentialcomposer.X509SVIDAttributes {
	attributes.Subject.CommonName = cc.applySuffix("OVERRIDE")
	if !cc.onlyCommonName {
		attributes.DNSNames = []string{cc.applySuffix("OVERRIDE")}
		attributes.ExtraExtensions = []pkix.Extension{{Id: makeOID(cc.id...), Value: cc.id}}
	}
	return attributes
}

func (cc fakeCC) applySuffix(s string) string {
	return fmt.Sprintf("%s-%d", s, cc.id)
}

func makeOID(ids ...byte) []int {
	var oid []int
	for _, id := range ids {
		oid = append(oid, int(id))
	}
	return oid
}

func idURIs(id spiffeid.ID) []*url.URL {
	return []*url.URL{id.URL()}
}

// claimCC is an in-process composer that sets a single JWT-SVID claim.
type claimCC struct {
	fakeCC

	name  string
	value any
}

func (cc claimCC) ComposeWorkloadJWTSVID(_ context.Context, _ spiffeid.ID, attributes credentialcomposer.JWTSVIDAttributes) (credentialcomposer.JWTSVIDAttributes, error) {
	attributes.Claims[cc.name] = cc.value
	return attributes, nil
}

// signedJWTPayload signs the claims the same way the server CA does and
// returns the decoded payload segment of the token as text.
func signedJWTPayload(claims map[string]any) (string, error) {
	key := testkey.MustEC256()
	alg, err := cryptoutil.JoseAlgFromPublicKey(key.Public())
	if err != nil {
		return "", err
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{
			Algorithm: alg,
			Key: jose.JSONWebKey{
				Key:   cryptosigner.Opaque(key),
				KeyID: "kid",
			},
		},
		new(jose.SignerOptions).WithType("JWT"),
	)
	if err != nil {
		return "", err
	}

	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", err
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("expected 3 token segments, got %d", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	return string(payload), nil
}

func loadNoopV1Plugin(t *testing.T) credentialcomposer.CredentialComposer {
	server := credentialcomposerv1.CredentialComposerPluginServer(credentialcomposerv1.UnimplementedCredentialComposerServer{})
	cc := new(credentialcomposer.V1)
	plugintest.Load(t, catalog.MakeBuiltIn("noop", server), cc)
	return cc
}

type grpcPlugin struct {
	credentialcomposerv1.UnimplementedCredentialComposerServer
}

func (p grpcPlugin) ComposeWorkloadJWTSVID(_ context.Context, a *credentialcomposerv1.ComposeWorkloadJWTSVIDRequest) (*credentialcomposerv1.ComposeWorkloadJWTSVIDResponse, error) {
	return &credentialcomposerv1.ComposeWorkloadJWTSVIDResponse{
		Attributes: a.Attributes,
	}, nil
}

func loadGrpcPlugin(t *testing.T) credentialcomposer.CredentialComposer {
	server := credentialcomposerv1.CredentialComposerPluginServer(grpcPlugin{})
	cc := new(credentialcomposer.V1)
	plugintest.Load(t, catalog.MakeBuiltIn("grpcPlugin", server), cc)
	return cc
}

func mustMLDSA65PublicKey() crypto.PublicKey {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		panic(err)
	}
	return key.Public()
}
