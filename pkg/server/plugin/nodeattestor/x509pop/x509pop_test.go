package x509pop

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	identityproviderv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/hostservice/server/identityprovider/v1"
	plugintypes "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/types"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/plugin/x509pop"
	spirecommonutil "github.com/spiffe/spire/pkg/common/util"
	"github.com/spiffe/spire/pkg/server/plugin/nodeattestor"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/spiffe/spire/test/fakes/fakeidentityprovider"
	"github.com/spiffe/spire/test/fixture"
	"github.com/spiffe/spire/test/plugintest"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/spiffe/spire/test/testkey"
	"github.com/spiffe/spire/test/util"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
)

func TestX509PoP(t *testing.T) {
	spiretest.Run(t, new(Suite))
}

type Suite struct {
	spiretest.Suite

	rootCertPath     string
	leafBundle       [][]byte
	leafKey          crypto.PrivateKey
	leafCert         *x509.Certificate
	intermediateCert *x509.Certificate
	rootCert         *x509.Certificate
	svidReg          [][]byte
	svidExchange     [][]byte

	alternativeBundlePath string
	alternativeBundle     *x509.Certificate
}

func (s *Suite) SetupTest() {
	require := s.Require()

	s.rootCertPath = fixture.Join("nodeattestor", "x509pop", "root-crt.pem")
	leafCertPath := fixture.Join("nodeattestor", "x509pop", "leaf-crt-bundle.pem")
	leafKeyPath := fixture.Join("nodeattestor", "x509pop", "leaf-key.pem")
	svidRegPath := fixture.Join("nodeattestor", "x509pop", "svidreg.pem")
	svidExchangePath := fixture.Join("nodeattestor", "x509pop", "svidexchange.pem")

	kp, err := tls.LoadX509KeyPair(leafCertPath, leafKeyPath)
	require.NoError(err)
	s.leafBundle = kp.Certificate
	s.leafKey = kp.PrivateKey
	s.leafCert, err = x509.ParseCertificate(s.leafBundle[0])
	require.NoError(err)
	s.intermediateCert, err = x509.ParseCertificate(s.leafBundle[1])
	require.NoError(err)
	s.rootCert, err = util.LoadCert(s.rootCertPath)
	require.NoError(err)

	kp, err = tls.LoadX509KeyPair(svidRegPath, leafKeyPath)
	require.NoError(err)
	s.svidReg = kp.Certificate
	require.NoError(err)

	kp, err = tls.LoadX509KeyPair(svidExchangePath, leafKeyPath)
	require.NoError(err)
	s.svidExchange = kp.Certificate

	// Add alternative bundle
	s.alternativeBundlePath = fixture.Join("certs", "ca.pem")
	s.alternativeBundle, err = util.LoadCert(s.alternativeBundlePath)
	require.NoError(err)
}

func (s *Suite) TestAttestSuccess() {
	tests := []struct {
		desc          string
		giveConfig    string
		expectAgentID string
		certs         [][]byte
		serialnumber  string
		expectGroup   string
	}{
		{
			desc:          "default success (ca_bundle_path)",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/" + x509pop.Fingerprint(s.leafCert),
			giveConfig:    s.createConfiguration("ca_bundle_path", ""),
			certs:         s.leafBundle,
			serialnumber:  "serialnumber:0a1b2c3d4e5f",
		},
		{
			desc:          "success with custom agent id (ca_bundle_path)",
			expectAgentID: "spiffe://example.org/spire/agent/cn/COMMONNAME",
			giveConfig:    s.createConfiguration("ca_bundle_path", `agent_path_template = "/cn/{{ .Subject.CommonName }}"`),
			certs:         s.leafBundle,
			serialnumber:  "serialnumber:0a1b2c3d4e5f",
		},
		{
			desc:          "default success (ca_bundle_paths)",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/" + x509pop.Fingerprint(s.leafCert),
			giveConfig:    s.createConfiguration("ca_bundle_path", ""),
			certs:         s.leafBundle,
			serialnumber:  "serialnumber:0a1b2c3d4e5f",
		},
		{
			desc:          "success with custom agent id (ca_bundle_paths)",
			expectAgentID: "spiffe://example.org/spire/agent/serialnumber/0a1b2c3d4e5f",
			giveConfig:    s.createConfiguration("ca_bundle_paths", `agent_path_template = "/serialnumber/{{ .SerialNumberHex }}"`),
			certs:         s.leafBundle,
			serialnumber:  "serialnumber:0a1b2c3d4e5f",
		},
		{
			desc:          "success with spiffe exchange",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/testhost",
			giveConfig:    s.createConfigurationModeSPIFFE(""),
			certs:         s.svidExchange,
			serialnumber:  "serialnumber:0a1b2c3d4e7f",
		},
		{
			desc:          "success with spiffe exchange and spiffe_prefix without trailing slash",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/testhost",
			giveConfig:    s.createConfigurationModeSPIFFE(`spiffe_prefix = "/spire-exchange"`),
			certs:         s.svidExchange,
			serialnumber:  "serialnumber:0a1b2c3d4e7f",
		},
		{
			desc:          "success with spiffe exchange and empty spiffe_prefix",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/spire-exchange/testhost",
			giveConfig:    s.createConfigurationModeSPIFFE(`spiffe_prefix = ""`),
			certs:         s.svidExchange,
			serialnumber:  "serialnumber:0a1b2c3d4e7f",
		},
		{
			desc:          "success with custom X509pop san selectors",
			expectAgentID: "spiffe://example.org/spire/agent/foo/us-east-1/production/path/to/value",
			giveConfig:    s.createConfiguration("ca_bundle_paths", `agent_path_template = "/foo/{{ .URISanSelectors.datacenter }}/{{ .URISanSelectors.environment }}/{{ .URISanSelectors.key }}"`),
			certs:         s.leafBundle,
			serialnumber:  "serialnumber:0a1b2c3d4e5f",
		},
		{
			desc:          "success with max intermediates at limit",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/" + x509pop.Fingerprint(s.leafCert),
			giveConfig:    s.createConfiguration("ca_bundle_path", "max_intermediates = 1"),
			certs:         s.leafBundle, // has 1 leaf and 1 intermediate
			serialnumber:  "serialnumber:0a1b2c3d4e5f",
		},
		{
			desc:          "success with group selector",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/testhost",
			giveConfig:    s.createConfigurationModeSPIFFE(`group_template = "{{ .SVIDPathTrimmed }}"` + "\n" + `allowed_groups = ["testhost"]`),
			certs:         s.svidExchange,
			serialnumber:  "serialnumber:0a1b2c3d4e7f",
			expectGroup:   "testhost",
		},
		{
			desc:          "group selector not emitted when path not allowed",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/testhost",
			giveConfig:    s.createConfigurationModeSPIFFE(`group_template = "{{ .SVIDPathTrimmed }}"` + "\n" + `allowed_groups = ["other"]`),
			certs:         s.svidExchange,
			serialnumber:  "serialnumber:0a1b2c3d4e7f",
		},
		{
			desc:          "success with group selector in external_pki mode",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/" + x509pop.Fingerprint(s.leafCert),
			giveConfig:    s.createConfiguration("ca_bundle_path", `group_template = "{{ .Subject.CommonName }}"`+"\n"+`allowed_groups = ["COMMONNAME"]`),
			certs:         s.leafBundle,
			serialnumber:  "serialnumber:0a1b2c3d4e5f",
			expectGroup:   "COMMONNAME",
		},
		{
			desc:          "surrounding whitespace is trimmed from the group",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/testhost",
			giveConfig:    s.createConfigurationModeSPIFFE(`group_template = "\n{{ .SVIDPathTrimmed }}\n"` + "\n" + `allowed_groups = ["testhost"]`),
			certs:         s.svidExchange,
			serialnumber:  "serialnumber:0a1b2c3d4e7f",
			expectGroup:   "testhost",
		},
		{
			desc:          "no group when the template renders nothing",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/testhost",
			giveConfig:    s.createConfigurationModeSPIFFE(`group_template = "{{ if hasKey .URISanSelectors \"nope\" }}{{ .URISanSelectors.nope }}{{ end }}"` + "\n" + `allowed_groups = ["testhost"]`),
			certs:         s.svidExchange,
			serialnumber:  "serialnumber:0a1b2c3d4e7f",
		},
		{
			desc:          "no group when the template fails to execute",
			expectAgentID: "spiffe://example.org/spire/agent/x509pop/testhost",
			giveConfig:    s.createConfigurationModeSPIFFE(`group_template = "{{ .URISanSelectors.nope }}"` + "\n" + `allowed_groups = ["testhost"]`),
			certs:         s.svidExchange,
			serialnumber:  "serialnumber:0a1b2c3d4e7f",
		},
	}

	for _, tt := range tests {
		s.T().Run(tt.desc, func(t *testing.T) {
			attestor := s.loadPlugin(t, tt.giveConfig)

			attestationData := &x509pop.AttestationData{
				Certificates: tt.certs,
			}
			payload := marshal(t, attestationData)

			challengeFn := func(ctx context.Context, challenge []byte) ([]byte, error) {
				require.NotEmpty(t, challenge)
				popChallenge := new(x509pop.Challenge)
				unmarshal(t, challenge, popChallenge)

				// calculate and send the response
				response, err := x509pop.CalculateResponse(s.leafKey, popChallenge)
				require.NoError(t, err)
				return marshal(t, response), nil
			}

			result, err := attestor.Attest(context.Background(), payload, challengeFn)

			require.NoError(t, err)
			require.Equal(t, tt.expectAgentID, result.AgentID)

			expectedSelectors := []*common.Selector{
				{Type: "x509pop", Value: "subject:cn:COMMONNAME"},
				{Type: "x509pop", Value: "ca:fingerprint:" + x509pop.Fingerprint(s.intermediateCert)},
				{Type: "x509pop", Value: "ca:fingerprint:" + x509pop.Fingerprint(s.rootCert)},
				{Type: "x509pop", Value: tt.serialnumber},
				{Type: "x509pop", Value: "san:datacenter:us-east-1"},
				{Type: "x509pop", Value: "san:environment:production"},
				{Type: "x509pop", Value: "san:key:path/to/value"},
			}

			if tt.expectGroup != "" {
				expectedSelectors = append(expectedSelectors, &common.Selector{
					Type:  "x509pop",
					Value: "group:" + tt.expectGroup,
				})
			}

			spirecommonutil.SortSelectors(expectedSelectors)
			spirecommonutil.SortSelectors(result.Selectors)

			spiretest.AssertProtoListEqual(t,
				expectedSelectors, result.Selectors)
		})
	}
}

func (s *Suite) TestAttestFailure() {
	successConfiguration := s.createConfiguration("ca_bundle_path", "")
	spiffeConfiguration := s.createConfigurationModeSPIFFE("")

	makePayload := func(t *testing.T, attestationData *x509pop.AttestationData) []byte {
		return marshal(t, attestationData)
	}

	attestFails := func(t *testing.T, attestor nodeattestor.NodeAttestor, payload []byte, expectCode codes.Code, expectMessage string) {
		result, err := attestor.Attest(context.Background(), payload, expectNoChallenge)

		spiretest.RequireGRPCStatusContains(t, err, expectCode, expectMessage)
		require.Nil(t, result)
	}

	challengeResponseFails := func(t *testing.T, attestor nodeattestor.NodeAttestor, certs [][]byte, challengeResp string, fullChallenge bool, expectCode codes.Code, expectMessage string) {
		payload := makePayload(t, &x509pop.AttestationData{
			Certificates: certs,
		})
		doChallenge := func(ctx context.Context, challenge []byte) ([]byte, error) {
			return []byte(challengeResp), nil
		}
		if fullChallenge {
			doChallenge = func(ctx context.Context, challenge []byte) ([]byte, error) {
				require.NotEmpty(t, challenge)
				popChallenge := new(x509pop.Challenge)
				unmarshal(t, challenge, popChallenge)
				response, err := x509pop.CalculateResponse(s.leafKey, popChallenge)
				require.NoError(t, err)
				return marshal(t, response), nil
			}
		}
		result, err := attestor.Attest(context.Background(), payload, doChallenge)
		spiretest.RequireGRPCStatusContains(t, err, expectCode, expectMessage)
		require.Nil(t, result)
	}

	s.T().Run("not configured", func(t *testing.T) {
		attestor := new(nodeattestor.V1)
		plugintest.Load(t, BuiltIn(), attestor,
			plugintest.HostServices(identityproviderv1.IdentityProviderServiceServer(fakeidentityprovider.New())),
		)
		attestFails(t, attestor, []byte("payload"), codes.FailedPrecondition,
			"nodeattestor(x509pop): not configured")
	})

	s.T().Run("unexpected data type", func(t *testing.T) {
		attestor := s.loadPlugin(t, successConfiguration)
		attestFails(t, attestor, []byte("payload"), codes.InvalidArgument,
			"nodeattestor(x509pop): failed to unmarshal data")
	})

	s.T().Run("no certificate", func(t *testing.T) {
		attestor := s.loadPlugin(t, successConfiguration)
		payload := makePayload(t, &x509pop.AttestationData{})

		attestFails(t, attestor, payload, codes.InvalidArgument,
			"nodeattestor(x509pop): no certificate to attest")
	})

	s.T().Run("malformed leaf", func(t *testing.T) {
		attestor := s.loadPlugin(t, successConfiguration)
		payload := makePayload(t, &x509pop.AttestationData{Certificates: [][]byte{{0x00}}})

		attestFails(t, attestor, payload, codes.InvalidArgument,
			"nodeattestor(x509pop): unable to parse leaf certificate")
	})

	s.T().Run("malformed intermediate", func(t *testing.T) {
		attestor := s.loadPlugin(t, successConfiguration)
		payload := makePayload(t, &x509pop.AttestationData{Certificates: [][]byte{s.leafBundle[0], {0x00}}})

		attestFails(t, attestor, payload, codes.InvalidArgument,
			"nodeattestor(x509pop): unable to parse intermediate certificate 0")
	})

	s.T().Run("incomplete chain of trust", func(t *testing.T) {
		attestor := s.loadPlugin(t, successConfiguration)
		payload := makePayload(t, &x509pop.AttestationData{Certificates: s.leafBundle[:1]})

		attestFails(t, attestor, payload, codes.PermissionDenied,
			"nodeattestor(x509pop): certificate verification failed")
	})

	s.T().Run("malformed challenge response", func(t *testing.T) {
		attestor := s.loadPlugin(t, successConfiguration)
		challengeResponseFails(t, attestor, s.leafBundle, "", false, codes.InvalidArgument, "nodeattestor(x509pop): unable to unmarshal challenge response")
	})

	s.T().Run("invalid response", func(t *testing.T) {
		attestor := s.loadPlugin(t, successConfiguration)
		challengeResponseFails(t, attestor, s.leafBundle, "{}", false, codes.PermissionDenied, "nodeattestor(x509pop): challenge response verification failed")
	})

	s.T().Run("spiffe bad prefix", func(t *testing.T) {
		attestor := s.loadPlugin(t, spiffeConfiguration)

		challengeResponseFails(t, attestor, s.svidReg, "", true, codes.PermissionDenied, "nodeattestor(x509pop): x509 cert doesnt match SVID prefix")
	})

	s.T().Run("spiffe custom prefix does not match", func(t *testing.T) {
		attestor := s.loadPlugin(t, s.createConfigurationModeSPIFFE(`spiffe_prefix = "/other"`))

		challengeResponseFails(t, attestor, s.svidExchange, "", true, codes.PermissionDenied, "nodeattestor(x509pop): x509 cert doesnt match SVID prefix")
	})

	s.T().Run("spiffe non svid", func(t *testing.T) {
		attestor := s.loadPlugin(t, spiffeConfiguration)

		challengeResponseFails(t, attestor, s.leafBundle, "", true, codes.PermissionDenied, "nodeattestor(x509pop): valid SVID x509 cert not found")
	})

	s.T().Run("spiffe non svid", func(t *testing.T) {
		attestor := s.loadPluginFull(t, spiffeConfiguration, fakeidentityprovider.New())

		challengeResponseFails(t, attestor, s.svidExchange, "", true, codes.Internal, "nodeattestor(x509pop): failed to get trust bundle")
	})

	s.T().Run("too many intermediates", func(t *testing.T) {
		attestor := s.loadPlugin(t, successConfiguration)

		// Create a certificate chain with defaultMaxIntermediates + 2 certificates
		// (1 leaf + defaultMaxIntermediates + 1 extra)
		certs := make([][]byte, defaultMaxIntermediates+2)
		certs[0] = s.leafBundle[0] // leaf
		for i := 1; i < len(certs); i++ {
			certs[i] = s.leafBundle[1] // reuse intermediate (doesn't matter for this test)
		}

		payload := makePayload(t, &x509pop.AttestationData{Certificates: certs})
		attestFails(t, attestor, payload, codes.InvalidArgument,
			"nodeattestor(x509pop): too many intermediate certificates")
	})

	s.T().Run("leaf RSA key too large", func(t *testing.T) {
		// Use a smaller limit (2048) and generate a slightly larger key (3072) for faster tests
		customConfig := s.createConfiguration("ca_bundle_path", "max_rsa_key_size = 2048")
		attestor := s.loadPlugin(t, customConfig)

		// Generate a certificate with a 3072-bit RSA key (exceeds 2048 limit)
		testKeySize := 3072
		leafCert := generateCertWithRSAKeySize(t, testKeySize)

		payload := makePayload(t, &x509pop.AttestationData{Certificates: [][]byte{leafCert, s.leafBundle[1]}})
		attestFails(t, attestor, payload, codes.InvalidArgument,
			"nodeattestor(x509pop): leaf certificate key size too large")
	})

	s.T().Run("intermediate RSA key too large", func(t *testing.T) {
		// Use a smaller limit (2048) and generate a slightly larger key (3072) for faster tests
		customConfig := s.createConfiguration("ca_bundle_path", "max_rsa_key_size = 2048")
		attestor := s.loadPlugin(t, customConfig)

		// Generate an intermediate certificate with a 3072-bit RSA key (exceeds 2048 limit)
		testKeySize := 3072
		intermediateCert := generateCertWithRSAKeySize(t, testKeySize)

		payload := makePayload(t, &x509pop.AttestationData{Certificates: [][]byte{s.leafBundle[0], intermediateCert}})
		attestFails(t, attestor, payload, codes.InvalidArgument,
			"nodeattestor(x509pop): intermediate certificate 0 key size too large")
	})
}

func (s *Suite) TestConfigure() {
	doConfig := func(t *testing.T, coreConfig catalog.CoreConfig, config string) error {
		var err error
		plugintest.Load(t, BuiltIn(), nil,
			plugintest.HostServices(identityproviderv1.IdentityProviderServiceServer(fakeidentityprovider.New())),
			plugintest.CaptureConfigureError(&err),
			plugintest.CoreConfig(coreConfig),
			plugintest.Configure(config),
		)
		return err
	}

	coreConfig := catalog.CoreConfig{
		TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
	}

	s.T().Run("malformed", func(t *testing.T) {
		err := doConfig(t, coreConfig, `bad juju`)
		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "unable to decode configuration")
	})

	s.T().Run("missing trust_domain", func(t *testing.T) {
		err := doConfig(t, catalog.CoreConfig{}, `
		ca_bundle_path = "blah"
`)
		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "server core configuration must contain trust_domain")
	})

	s.T().Run("missing ca_bundle_path and ca_bundle_paths", func(t *testing.T) {
		err := doConfig(t, coreConfig, "")
		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "ca_bundle_path or ca_bundle_paths must be configured")
	})

	s.T().Run("ca_bundle_path and ca_bundle_path configured", func(t *testing.T) {
		err := doConfig(t, coreConfig, `
		ca_bundle_path = "blah"
		ca_bundle_paths = ["blah"]
		`)
		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "only one of ca_bundle_path or ca_bundle_paths can be configured, not both")
	})

	s.T().Run("bad ca_bundle_path", func(t *testing.T) {
		err := doConfig(t, coreConfig, `
		ca_bundle_path = "blah"
		`)
		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "unable to load trust bundle")
	})

	s.T().Run("bad ca_bundle_paths", func(t *testing.T) {
		err := doConfig(t, coreConfig, `
		ca_bundle_paths = ["blah"]
		`)

		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "unable to load trust bundle")
	})

	s.T().Run("bad mode and ca_bundle_paths", func(t *testing.T) {
		err := doConfig(t, coreConfig, `
		mode = "spiffe"
		ca_bundle_paths = ["blah"]
		`)

		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "you can not use ca_bundle_path or ca_bundle_paths in spiffe mode")
	})

	s.T().Run("bad mode and ca_bundle_path", func(t *testing.T) {
		err := doConfig(t, coreConfig, `
		mode = "spiffe"
		ca_bundle_path = "blah"
		`)

		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "you can not use ca_bundle_path or ca_bundle_paths in spiffe mode")
	})

	s.T().Run("invalid max_intermediates (zero)", func(t *testing.T) {
		err := doConfig(t, coreConfig, fmt.Sprintf(`
		ca_bundle_path = %q
		max_intermediates = 0
		`, s.rootCertPath))

		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "max_intermediates must be greater than 0")
	})

	s.T().Run("invalid max_intermediates (negative)", func(t *testing.T) {
		err := doConfig(t, coreConfig, fmt.Sprintf(`
		ca_bundle_path = %q
		max_intermediates = -1
		`, s.rootCertPath))

		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "max_intermediates must be greater than 0")
	})

	s.T().Run("invalid max_rsa_key_size (zero)", func(t *testing.T) {
		err := doConfig(t, coreConfig, fmt.Sprintf(`
		ca_bundle_path = %q
		max_rsa_key_size = 0
		`, s.rootCertPath))

		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "max_rsa_key_size must be greater than 0")
	})

	s.T().Run("invalid max_rsa_key_size (negative)", func(t *testing.T) {
		err := doConfig(t, coreConfig, fmt.Sprintf(`
		ca_bundle_path = %q
		max_rsa_key_size = -1
		`, s.rootCertPath))

		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "max_rsa_key_size must be greater than 0")
	})

	s.T().Run("custom max_intermediates", func(t *testing.T) {
		err := doConfig(t, coreConfig, fmt.Sprintf(`
		ca_bundle_path = %q
		max_intermediates = 20
		`, s.rootCertPath))

		require.NoError(t, err)
	})

	s.T().Run("custom max_rsa_key_size", func(t *testing.T) {
		err := doConfig(t, coreConfig, fmt.Sprintf(`
		ca_bundle_path = %q
		max_rsa_key_size = 8192
		`, s.rootCertPath))

		require.NoError(t, err)
	})

	s.T().Run("invalid group_template", func(t *testing.T) {
		err := doConfig(t, coreConfig, `
		mode = "spiffe"
		group_template = "{{ .Invalid"
		allowed_groups = ["foo"]
		`)
		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "failed to parse group template")
	})

	s.T().Run("group_template without allowed_groups", func(t *testing.T) {
		err := doConfig(t, coreConfig, `
		mode = "spiffe"
		group_template = "{{ .SVIDPathTrimmed }}"
		`)
		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "allowed_groups must be set when group_template is configured")
	})

	s.T().Run("invalid group_template reports the reason", func(t *testing.T) {
		err := doConfig(t, coreConfig, `
		mode = "spiffe"
		group_template = "{{ .Invalid"
		allowed_groups = ["foo"]
		`)
		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "unclosed action")
	})

	s.T().Run("allowed_groups without group_template", func(t *testing.T) {
		err := doConfig(t, coreConfig, `
		mode = "spiffe"
		allowed_groups = ["foo"]
		`)
		spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "group_template must be set when allowed_groups is configured")
	})
}

func (s *Suite) TestGroupTemplateLogging() {
	attest := func(t *testing.T, extraConfig string) ([]*logrus.Entry, error) {
		log, hook := test.NewNullLogger()
		log.SetLevel(logrus.DebugLevel)

		attestor := s.loadPluginFull(t, s.createConfigurationModeSPIFFE(extraConfig), nil, plugintest.Log(log))
		payload := marshal(t, &x509pop.AttestationData{Certificates: s.svidExchange})

		_, err := attestor.Attest(context.Background(), payload, func(_ context.Context, challenge []byte) ([]byte, error) {
			popChallenge := new(x509pop.Challenge)
			unmarshal(t, challenge, popChallenge)
			response, err := x509pop.CalculateResponse(s.leafKey, popChallenge)
			require.NoError(t, err)
			return marshal(t, response), nil
		})
		return hook.AllEntries(), err
	}

	requireLogged := func(t *testing.T, entries []*logrus.Entry, level logrus.Level, message string, containsField string) {
		t.Helper()
		for _, entry := range entries {
			if entry.Message != message {
				continue
			}
			require.Equal(t, level, entry.Level, "unexpected level for log entry %q", message)
			if containsField != "" {
				require.Contains(t, fmt.Sprint(entry.Data), containsField)
			}
			return
		}
		require.Failf(t, "log entry not found", "no entry with message %q in %v", message, entries)
	}

	s.T().Run("group not in the configured list", func(t *testing.T) {
		entries, err := attest(t, `group_template = "{{ .SVIDPathTrimmed }}"`+"\n"+`allowed_groups = ["other"]`)
		require.NoError(t, err)

		spiretest.AssertLogsContainEntries(t, entries, []spiretest.LogEntry{
			{
				Level:   logrus.DebugLevel,
				Message: "Group not in allowed_groups",
				Data:    logrus.Fields{"group": "testhost"},
			},
		})
	})

	s.T().Run("template renders no group", func(t *testing.T) {
		entries, err := attest(t, `group_template = "{{ if false }}unreachable{{ end }}"`+"\n"+`allowed_groups = ["testhost"]`)
		require.NoError(t, err)

		requireLogged(t, entries, logrus.DebugLevel, "Group template produced no group", "")
	})

	s.T().Run("template fails to execute", func(t *testing.T) {
		entries, err := attest(t, `group_template = "{{ .URISanSelectors.nope }}"`+"\n"+`allowed_groups = ["testhost"]`)
		require.NoError(t, err)

		requireLogged(t, entries, logrus.DebugLevel, "Failed to execute group template", "map has no entry for key")
	})
}

func (s *Suite) loadPlugin(t *testing.T, config string) nodeattestor.NodeAttestor {
	return s.loadPluginFull(t, config, nil)
}

func (s *Suite) loadPluginFull(t *testing.T, config string, identityProvider *fakeidentityprovider.IdentityProvider, extraOptions ...plugintest.Option) nodeattestor.NodeAttestor {
	v1 := new(nodeattestor.V1)

	if identityProvider == nil {
		caRaw, err := os.ReadFile(s.rootCertPath)
		if err != nil {
			return nil
		}
		ca, _ := pem.Decode(caRaw)

		bundle := &plugintypes.Bundle{
			X509Authorities: []*plugintypes.X509Certificate{
				{Asn1: ca.Bytes},
			},
		}

		identityProvider = fakeidentityprovider.New()
		identityProvider.AppendBundle(bundle)
	}
	options := append([]plugintest.Option{
		plugintest.HostServices(identityproviderv1.IdentityProviderServiceServer(identityProvider)),
		plugintest.CoreConfig(catalog.CoreConfig{
			TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
		}),
		plugintest.Configure(config),
	}, extraOptions...)
	plugintest.Load(t, BuiltIn(), v1, options...)
	return v1
}

func (s *Suite) createConfiguration(bundlePathType, extraConfig string) string {
	switch bundlePathType {
	case "ca_bundle_path":
		return fmt.Sprintf(`
ca_bundle_path = %q 
%s
`, s.rootCertPath, extraConfig)

	case "ca_bundle_paths":
		bundlesPath := fmt.Sprintf("[%q,%q]", s.alternativeBundlePath, s.rootCertPath)
		return fmt.Sprintf(`
ca_bundle_paths = %s 
%s
`, bundlesPath, extraConfig)

	default:
		s.FailNow("Unsupported bundle path type", "type=%q", bundlePathType)
	}

	return ""
}

func (s *Suite) createConfigurationModeSPIFFE(extraConfig string) string {
	return fmt.Sprintf(`
mode = "spiffe"
%s
`, extraConfig)
}

func marshal(t *testing.T, obj any) []byte {
	data, err := json.Marshal(obj)
	require.NoError(t, err)
	return data
}

func unmarshal(t *testing.T, data []byte, obj any) {
	require.NoError(t, json.Unmarshal(data, obj))
}

func expectNoChallenge(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("challenge is not expected")
}

func (s *Suite) TestVerifyClientIP() {
	clientIP := net.ParseIP("192.0.2.1")

	makePayload := func(t *testing.T, certs [][]byte) []byte {
		return marshal(t, &x509pop.AttestationData{Certificates: certs})
	}

	s.T().Run("client IP not available", func(t *testing.T) {
		config := s.createConfiguration("ca_bundle_path", "verify_client_ip = true")
		attestor := s.loadPlugin(t, config)
		payload := makePayload(t, s.leafBundle)
		challengeFn := func(ctx context.Context, challenge []byte) ([]byte, error) {
			popChallenge := new(x509pop.Challenge)
			unmarshal(t, challenge, popChallenge)
			response, err := x509pop.CalculateResponse(s.leafKey, popChallenge)
			require.NoError(t, err)
			return marshal(t, response), nil
		}
		result, err := attestor.Attest(context.Background(), payload, challengeFn)
		spiretest.RequireGRPCStatusContains(t, err, codes.Internal, "client IP not available for verification")
		require.Nil(t, result)
	})

	s.T().Run("client IP does not match cert SAN", func(t *testing.T) {
		config := s.createConfiguration("ca_bundle_path", "verify_client_ip = true")
		attestor := s.loadPlugin(t, config)
		payload := makePayload(t, s.leafBundle)
		ctx := peer.NewContext(context.Background(), &peer.Peer{
			Addr: &net.TCPAddr{IP: clientIP, Port: 12345},
		})
		challengeFn := func(ctx context.Context, challenge []byte) ([]byte, error) {
			popChallenge := new(x509pop.Challenge)
			unmarshal(t, challenge, popChallenge)
			response, err := x509pop.CalculateResponse(s.leafKey, popChallenge)
			require.NoError(t, err)
			return marshal(t, response), nil
		}
		result, err := attestor.Attest(ctx, payload, challengeFn)
		spiretest.RequireGRPCStatusContains(t, err, codes.PermissionDenied, "does not match any certificate IP SAN")
		require.Nil(t, result)
	})

	s.T().Run("client IP matches cert SAN", func(t *testing.T) {
		certChain, leafKey, rootCertPath := generateCertChainWithIPSAN(t, clientIP)
		config := fmt.Sprintf("ca_bundle_path = %q\nverify_client_ip = true\n", rootCertPath)
		attestor := s.loadPlugin(t, config)
		payload := makePayload(t, certChain)
		ctx := peer.NewContext(context.Background(), &peer.Peer{
			Addr: &net.TCPAddr{IP: clientIP, Port: 12345},
		})
		challengeFn := func(ctx context.Context, challenge []byte) ([]byte, error) {
			popChallenge := new(x509pop.Challenge)
			unmarshal(t, challenge, popChallenge)
			response, err := x509pop.CalculateResponse(leafKey, popChallenge)
			require.NoError(t, err)
			return marshal(t, response), nil
		}
		result, err := attestor.Attest(ctx, payload, challengeFn)
		require.NoError(t, err)
		require.NotNil(t, result)
	})

	s.T().Run("client IPv6 matches cert SAN", func(t *testing.T) {
		ipv6 := net.ParseIP("2001:db8::1")
		certChain, leafKey, rootCertPath := generateCertChainWithIPSAN(t, ipv6)
		config := fmt.Sprintf("ca_bundle_path = %q\nverify_client_ip = true\n", rootCertPath)
		attestor := s.loadPlugin(t, config)
		payload := makePayload(t, certChain)
		ctx := peer.NewContext(context.Background(), &peer.Peer{
			Addr: &net.TCPAddr{IP: ipv6, Port: 12345},
		})
		challengeFn := func(ctx context.Context, challenge []byte) ([]byte, error) {
			popChallenge := new(x509pop.Challenge)
			unmarshal(t, challenge, popChallenge)
			response, err := x509pop.CalculateResponse(leafKey, popChallenge)
			require.NoError(t, err)
			return marshal(t, response), nil
		}
		result, err := attestor.Attest(ctx, payload, challengeFn)
		require.NoError(t, err)
		require.NotNil(t, result)
	})
}

func generateCertChainWithIPSAN(t *testing.T, ip net.IP) (certChain [][]byte, leafKey crypto.PrivateKey, rootCertPath string) {
	t.Helper()

	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		BasicConstraintsValid: true,
		IsCA:                  true,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	rootCert, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafKeyRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{ip},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, rootCert, &leafKeyRSA.PublicKey, rootKey)
	require.NoError(t, err)

	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	rootCertPath = filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(rootCertPath, rootPEM, 0o600))

	return [][]byte{leafDER}, leafKeyRSA, rootCertPath
}

func generateCertWithRSAKeySize(t *testing.T, keySize int) []byte {
	// Generate RSA key with specified size
	key, err := rsa.GenerateKey(rand.Reader, keySize)
	require.NoError(t, err)

	// Create a self-signed certificate template
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Test Certificate",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	// Create the certificate
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	return certDER
}

// legacyChallenge mirrors the challenge representation of agents that predate
// hash selection, which do not know about the hash field.
type legacyChallenge struct {
	RSASignature   *x509pop.RSASignatureChallenge   `json:"rsa_signature"`
	ECDSASignature *x509pop.ECDSASignatureChallenge `json:"ecdsa_signature"`
}

type challengeResponder func(t *testing.T, key crypto.Signer, challenge []byte) []byte

// newAgentResponder responds the way an agent with hash selection support does.
func newAgentResponder(t *testing.T, key crypto.Signer, challengeBytes []byte) []byte {
	challenge := new(x509pop.Challenge)
	unmarshal(t, challengeBytes, challenge)
	response, err := x509pop.CalculateResponse(key, challenge)
	require.NoError(t, err)
	return marshal(t, response)
}

// legacyAgentResponder reproduces agents that predate hash selection: the
// hash field is not parsed and the combined nonces are always signed with
// SHA-256.
func legacyAgentResponder(t *testing.T, key crypto.Signer, challengeBytes []byte) []byte {
	challenge := new(legacyChallenge)
	unmarshal(t, challengeBytes, challenge)
	response := new(x509pop.Response)
	var err error
	switch key := key.(type) {
	case *rsa.PrivateKey:
		response.RSASignature, err = x509pop.CalculateRSASignatureResponse(key, challenge.RSASignature, crypto.SHA256)
	case *ecdsa.PrivateKey:
		response.ECDSASignature, err = x509pop.CalculateECDSASignatureResponse(key, challenge.ECDSASignature, crypto.SHA256)
	default:
		require.FailNow(t, "unexpected key type")
	}
	require.NoError(t, err)
	return marshal(t, response)
}

func TestAttestHashAlgorithm(t *testing.T) {
	ca := newExtTestCA(t)

	keys := []struct {
		name string
		key  crypto.Signer
	}{
		{name: "RSA-2048", key: testkey.MustRSA2048()},
		{name: "ECDSA-P256", key: testkey.MustEC256()},
		{name: "ECDSA-P384", key: testkey.MustEC384()},
	}

	tests := []struct {
		desc           string
		config         string
		responder      challengeResponder
		expectWireHash string
		expectErr      string
	}{
		{
			desc:      "default (sha256) with new agent",
			responder: newAgentResponder,
		},
		{
			desc:      "default (sha256) with legacy agent",
			responder: legacyAgentResponder,
		},
		{
			desc:      "explicit sha256 with new agent",
			config:    `hash_algorithm = "sha256"`,
			responder: newAgentResponder,
		},
		{
			desc:      "explicit sha256 with legacy agent",
			config:    `hash_algorithm = "sha256"`,
			responder: legacyAgentResponder,
		},
		{
			desc:           "sha384 with new agent",
			config:         `hash_algorithm = "sha384"`,
			responder:      newAgentResponder,
			expectWireHash: x509pop.HashSHA384,
		},
		{
			desc:           "sha384 rejects legacy sha256 agent",
			config:         `hash_algorithm = "sha384"`,
			responder:      legacyAgentResponder,
			expectWireHash: x509pop.HashSHA384,
			expectErr:      "nodeattestor(x509pop): challenge response verification failed",
		},
	}

	for _, key := range keys {
		leafDER := ca.issueLeaf(t, key.key)
		for _, tt := range tests {
			t.Run(key.name+"/"+tt.desc, func(t *testing.T) {
				attestor := loadHashTestPlugin(t, ca.path, tt.config)
				payload := marshal(t, &x509pop.AttestationData{Certificates: [][]byte{leafDER}})

				result, err := attestor.Attest(context.Background(), payload, func(_ context.Context, challenge []byte) ([]byte, error) {
					fields := map[string]json.RawMessage{}
					unmarshal(t, challenge, &fields)
					if tt.expectWireHash == "" {
						require.NotContains(t, fields, "hash", "SHA-256 challenges must keep the legacy wire format")
					} else {
						require.JSONEq(t, fmt.Sprintf("%q", tt.expectWireHash), string(fields["hash"]))
					}
					return tt.responder(t, key.key, challenge), nil
				})
				if tt.expectErr != "" {
					spiretest.RequireGRPCStatusContains(t, err, codes.PermissionDenied, tt.expectErr)
					require.Nil(t, result)
					return
				}
				require.NoError(t, err)
				require.Equal(t, "spiffe://example.org/spire/agent/x509pop/node1.example.org", result.AgentID)
			})
		}
	}
}

func TestAttestHashAlgorithmIgnoresResponseSelection(t *testing.T) {
	// The response cannot influence the hash used for verification: a response
	// carrying an unexpected "hash" field and a SHA-256 signature is still
	// rejected by a server requiring SHA-384.
	ca := newExtTestCA(t)
	key := testkey.MustEC256()
	leafDER := ca.issueLeaf(t, key)
	attestor := loadHashTestPlugin(t, ca.path, `hash_algorithm = "sha384"`)
	payload := marshal(t, &x509pop.AttestationData{Certificates: [][]byte{leafDER}})

	result, err := attestor.Attest(context.Background(), payload, func(_ context.Context, challengeBytes []byte) ([]byte, error) {
		challenge := new(x509pop.Challenge)
		unmarshal(t, challengeBytes, challenge)
		require.Equal(t, x509pop.HashSHA384, challenge.Hash)
		challenge.Hash = x509pop.HashSHA256
		response, err := x509pop.CalculateResponse(key, challenge)
		require.NoError(t, err)

		fields := map[string]any{}
		unmarshal(t, marshal(t, response), &fields)
		fields["hash"] = x509pop.HashSHA256
		return marshal(t, fields), nil
	})
	spiretest.RequireGRPCStatusContains(t, err, codes.PermissionDenied, "challenge response verification failed")
	require.Nil(t, result)
}

func TestConfigureHashAlgorithm(t *testing.T) {
	caPath := fixture.Join("nodeattestor", "x509pop", "root-crt.pem")
	doConfig := func(t *testing.T, extra string) error {
		var err error
		plugintest.Load(t, BuiltIn(), nil,
			plugintest.HostServices(identityproviderv1.IdentityProviderServiceServer(fakeidentityprovider.New())),
			plugintest.CaptureConfigureError(&err),
			plugintest.CoreConfig(catalog.CoreConfig{TrustDomain: spiffeid.RequireTrustDomainFromString("example.org")}),
			plugintest.Configure(fmt.Sprintf("ca_bundle_path = %q\n%s", caPath, extra)),
		)
		return err
	}

	for _, valid := range []string{"", `hash_algorithm = ""`, `hash_algorithm = "sha256"`, `hash_algorithm = "sha384"`} {
		t.Run("valid "+valid, func(t *testing.T) {
			require.NoError(t, doConfig(t, valid))
		})
	}
	for _, invalid := range []string{"sha512", "sha1", "md5", "SHA384", "sha-384", " sha384"} {
		t.Run("invalid "+invalid, func(t *testing.T) {
			err := doConfig(t, fmt.Sprintf("hash_algorithm = %q", invalid))
			spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, fmt.Sprintf("invalid hash_algorithm %q", invalid))
		})
	}
}

func loadHashTestPlugin(t *testing.T, caPath, extra string) nodeattestor.NodeAttestor {
	v1 := new(nodeattestor.V1)
	plugintest.Load(t, BuiltIn(), v1,
		plugintest.HostServices(identityproviderv1.IdentityProviderServiceServer(fakeidentityprovider.New())),
		plugintest.CoreConfig(catalog.CoreConfig{TrustDomain: spiffeid.RequireTrustDomainFromString("example.org")}),
		plugintest.Configure(fmt.Sprintf(`
ca_bundle_path = %q
agent_path_template = "/x509pop/{{ .Subject.CommonName }}"
%s
`, caPath, extra)),
	)
	return v1
}

func (ca *extTestCA) issueLeaf(t *testing.T, key crypto.Signer) []byte {
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x4d8),
		Subject:      pkix.Name{CommonName: "node1.example.org"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca.cert, key.Public(), ca.key)
	require.NoError(t, err)
	return leafDER
}
