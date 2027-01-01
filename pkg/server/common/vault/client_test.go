package vault

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	vapi "github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/sdk/helper/consts"
	"github.com/spiffe/spire/pkg/common/pemutil"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

const (
	testRootCert          = "testdata/root-cert.pem"
	testInvalidRootCert   = "testdata/invalid-root-cert.pem"
	testServerCert        = "testdata/server-cert.pem"
	testServerKey         = "testdata/server-key.pem"
	testClientCert        = "testdata/client-cert.pem"
	testClientKey         = "testdata/client-key.pem"
	testInvalidClientCert = "testdata/invalid-client-cert.pem"
	testInvalidClientKey  = "testdata/invalid-client-key.pem"
	testReqCSR            = "testdata/intermediate-csr.pem"
)

func TestNewClientConfigWithDefaultValues(t *testing.T) {
	p := &ClientParams{
		VaultAddr:             "http://example.org:8200/",
		PKIMountPoint:         "", // Expect the default value to be used.
		Token:                 "test-token",
		CertAuthMountPoint:    "", // Expect the default value to be used.
		AppRoleAuthMountPoint: "", // Expect the default value to be used.
		K8sAuthMountPoint:     "", // Expect the default value to be used.
		TransitEnginePath:     "", // Expect the default value to be used.
	}

	cc, err := NewClientConfig(p, hclog.Default())
	require.NoError(t, err)
	require.Equal(t, defaultPKIMountPoint, cc.ClientParams.PKIMountPoint)
	require.Equal(t, defaultCertMountPoint, cc.ClientParams.CertAuthMountPoint)
	require.Equal(t, defaultAppRoleMountPoint, cc.ClientParams.AppRoleAuthMountPoint)
	require.Equal(t, defaultK8sMountPoint, cc.ClientParams.K8sAuthMountPoint)
	require.Equal(t, defaultTransitEnginePath, cc.ClientParams.TransitEnginePath)
}

func TestNewClientConfigWithGivenValuesInsteadOfDefaults(t *testing.T) {
	p := &ClientParams{
		VaultAddr:             "http://example.org:8200/",
		PKIMountPoint:         "test-pki",
		Token:                 "test-token",
		CertAuthMountPoint:    "test-tls-cert",
		AppRoleAuthMountPoint: "test-approle",
		K8sAuthMountPoint:     "test-k8s",
		TransitEnginePath:     "test-transit",
	}

	cc, err := NewClientConfig(p, hclog.Default())
	require.NoError(t, err)
	require.Equal(t, "test-pki", cc.ClientParams.PKIMountPoint)
	require.Equal(t, "test-tls-cert", cc.ClientParams.CertAuthMountPoint)
	require.Equal(t, "test-approle", cc.ClientParams.AppRoleAuthMountPoint)
	require.Equal(t, "test-k8s", cc.ClientParams.K8sAuthMountPoint)
	require.Equal(t, "test-transit", cc.ClientParams.TransitEnginePath)
}

func TestNewAuthenticatedClientCertAuth(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	for _, tt := range []struct {
		name      string
		response  []byte
		renew     bool
		namespace string
	}{
		{
			name:     "Cert Authentication success / Token is renewable",
			response: []byte(testCertAuthResponse),
			renew:    true,
		},
		{
			name:     "Cert Authentication success / Token is not renewable",
			response: []byte(testCertAuthResponseNotRenewable),
		},
		{
			name:      "Cert Authentication success / Token is renewable / Namespace is given",
			response:  []byte(testCertAuthResponse),
			renew:     true,
			namespace: "test-ns",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeVaultServer.CertAuthResponse = tt.response

			s, addr, err := fakeVaultServer.NewTLSServer()
			require.NoError(t, err)

			s.Start()
			defer s.Close()

			cp := &ClientParams{
				VaultAddr:      fmt.Sprintf("https://%v/", addr),
				Namespace:      tt.namespace,
				CACertPath:     testRootCert,
				ClientCertPath: testClientCert,
				ClientKeyPath:  testClientKey,
			}
			cc, err := NewClientConfig(cp, hclog.Default())
			require.NoError(t, err)

			renewCh := make(chan struct{})
			client, err := cc.NewAuthenticatedClient(CERT, renewCh)
			require.NoError(t, err)

			select {
			case <-renewCh:
				require.False(t, tt.renew)
			default:
				require.True(t, tt.renew)
			}

			if cp.Namespace != "" {
				headers := client.vaultClient.Headers()
				require.Equal(t, cp.Namespace, headers.Get(consts.NamespaceHeaderName))
			}
		})
	}
}

func TestNewAuthenticatedClientTokenAuth(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.LookupSelfResponseCode = 200
	for _, tt := range []struct {
		name            string
		token           string
		response        []byte
		renew           bool
		namespace       string
		expectCode      codes.Code
		expectMsgPrefix string
	}{
		{
			name:     "Token Authentication success / Token never expire",
			token:    "test-token",
			response: []byte(testLookupSelfResponseNeverExpire),
			renew:    true,
		},
		{
			name:     "Token Authentication success / Token is renewable",
			token:    "test-token",
			response: []byte(testLookupSelfResponse),
			renew:    true,
		},
		{
			name:     "Token Authentication success / Token is not renewable",
			token:    "test-token",
			response: []byte(testLookupSelfResponseNotRenewable),
		},
		{
			name:      "Token Authentication success / Token is renewable / Namespace is given",
			token:     "test-token",
			response:  []byte(testCertAuthResponse),
			renew:     true,
			namespace: "test-ns",
		},
		{
			name:            "Token Authentication error / Token is empty",
			token:           "",
			response:        []byte(testCertAuthResponse),
			renew:           true,
			namespace:       "test-ns",
			expectCode:      codes.InvalidArgument,
			expectMsgPrefix: "token is empty",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeVaultServer.LookupSelfResponse = tt.response

			s, addr, err := fakeVaultServer.NewTLSServer()
			require.NoError(t, err)

			s.Start()
			defer s.Close()

			cp := &ClientParams{
				VaultAddr:  fmt.Sprintf("https://%v/", addr),
				Namespace:  tt.namespace,
				CACertPath: testRootCert,
				Token:      tt.token,
			}
			cc, err := NewClientConfig(cp, hclog.Default())
			require.NoError(t, err)

			renewCh := make(chan struct{})
			client, err := cc.NewAuthenticatedClient(TOKEN, renewCh)
			if tt.expectMsgPrefix != "" {
				spiretest.RequireGRPCStatusHasPrefix(t, err, tt.expectCode, tt.expectMsgPrefix)
				return
			}

			require.NoError(t, err)

			select {
			case <-renewCh:
				require.False(t, tt.renew)
			default:
				require.True(t, tt.renew)
			}

			if cp.Namespace != "" {
				headers := client.vaultClient.Headers()
				require.Equal(t, cp.Namespace, headers.Get(consts.NamespaceHeaderName))
			}
		})
	}
}

func TestNewAuthenticatedClientAppRoleAuth(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.AppRoleAuthResponseCode = 200
	for _, tt := range []struct {
		name      string
		response  []byte
		renew     bool
		namespace string
	}{
		{
			name:     "AppRole Authentication success / Token is renewable",
			response: []byte(testAppRoleAuthResponse),
			renew:    true,
		},
		{
			name:     "AppRole Authentication success / Token is not renewable",
			response: []byte(testAppRoleAuthResponseNotRenewable),
		},
		{
			name:      "AppRole Authentication success / Token is renewable / Namespace is given",
			response:  []byte(testAppRoleAuthResponse),
			renew:     true,
			namespace: "test-ns",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeVaultServer.AppRoleAuthResponse = tt.response

			s, addr, err := fakeVaultServer.NewTLSServer()
			require.NoError(t, err)

			s.Start()
			defer s.Close()

			cp := &ClientParams{
				VaultAddr:       fmt.Sprintf("https://%v/", addr),
				Namespace:       tt.namespace,
				CACertPath:      testRootCert,
				AppRoleID:       "test-approle-id",
				AppRoleSecretID: "test-approle-secret-id",
			}
			cc, err := NewClientConfig(cp, hclog.Default())
			require.NoError(t, err)

			renewCh := make(chan struct{})
			client, err := cc.NewAuthenticatedClient(APPROLE, renewCh)
			require.NoError(t, err)

			select {
			case <-renewCh:
				require.False(t, tt.renew)
			default:
				require.True(t, tt.renew)
			}

			if cp.Namespace != "" {
				headers := client.vaultClient.Headers()
				require.Equal(t, cp.Namespace, headers.Get(consts.NamespaceHeaderName))
			}
		})
	}
}

func TestNewAuthenticatedClientK8sAuth(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.K8sAuthResponseCode = 200
	for _, tt := range []struct {
		name      string
		response  []byte
		renew     bool
		namespace string
	}{
		{
			name:     "K8s Authentication success / Token is renewable",
			response: []byte(testK8sAuthResponse),
			renew:    true,
		},
		{
			name:     "K8s Authentication success / Token is not renewable",
			response: []byte(testK8sAuthResponseNotRenewable),
		},
		{
			name:      "K8s Authentication success / Token is renewable / Namespace is given",
			response:  []byte(testK8sAuthResponse),
			renew:     true,
			namespace: "test-ns",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeVaultServer.K8sAuthResponse = tt.response

			s, addr, err := fakeVaultServer.NewTLSServer()
			require.NoError(t, err)

			s.Start()
			defer s.Close()

			cp := &ClientParams{
				VaultAddr:        fmt.Sprintf("https://%v/", addr),
				Namespace:        tt.namespace,
				CACertPath:       testRootCert,
				K8sAuthRoleName:  "my-role",
				K8sAuthTokenPath: "testdata/k8s/token",
			}
			cc, err := NewClientConfig(cp, hclog.Default())
			require.NoError(t, err)

			renewCh := make(chan struct{})
			client, err := cc.NewAuthenticatedClient(K8S, renewCh)
			require.NoError(t, err)

			select {
			case <-renewCh:
				require.False(t, tt.renew)
			default:
				require.True(t, tt.renew)
			}

			if cp.Namespace != "" {
				headers := client.vaultClient.Headers()
				require.Equal(t, cp.Namespace, headers.Get(consts.NamespaceHeaderName))
			}
		})
	}
}

func TestNewAuthenticatedClientCertAuthFailed(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 500

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	retry := 0 // Disable retry
	cp := &ClientParams{
		MaxRetries:     &retry,
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	_, err = cc.NewAuthenticatedClient(CERT, renewCh)
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.Unauthenticated, "authentication failed auth/cert/login: Error making API request.")
}

func TestNewAuthenticatedClientAppRoleAuthFailed(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.AppRoleAuthResponseCode = 500

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	retry := 0 // Disable retry
	cp := &ClientParams{
		MaxRetries:      &retry,
		VaultAddr:       fmt.Sprintf("https://%v/", addr),
		CACertPath:      testRootCert,
		AppRoleID:       "test-approle-id",
		AppRoleSecretID: "test-approle-secret-id",
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	_, err = cc.NewAuthenticatedClient(APPROLE, renewCh)
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.Unauthenticated, "authentication failed auth/approle/login: Error making API request.")
}

func TestNewAuthenticatedClientK8sAuthFailed(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.K8sAuthResponseCode = 500

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	retry := 0 // Disable retry
	cp := &ClientParams{
		MaxRetries:       &retry,
		VaultAddr:        fmt.Sprintf("https://%v/", addr),
		CACertPath:       testRootCert,
		K8sAuthRoleName:  "my-role",
		K8sAuthTokenPath: "testdata/k8s/token",
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	_, err = cc.NewAuthenticatedClient(K8S, renewCh)
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.Unauthenticated, "authentication failed auth/kubernetes/login: Error making API request.")
}

func TestNewAuthenticatedClientK8sAuthInvalidPath(t *testing.T) {
	retry := 0 // Disable retry
	cp := &ClientParams{
		MaxRetries:       &retry,
		VaultAddr:        "https://example.org:8200",
		CACertPath:       testRootCert,
		K8sAuthTokenPath: "invalid/k8s/token",
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	_, err = cc.NewAuthenticatedClient(K8S, renewCh)
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.Internal, "failed to read k8s service account token:")
}

func TestRenewTokenFailed(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.LookupSelfResponse = []byte(testLookupSelfResponseShortTTL)
	fakeVaultServer.LookupSelfResponseCode = 200
	fakeVaultServer.RenewResponse = []byte("fake renew error")
	fakeVaultServer.RenewResponseCode = 500

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	retry := 0
	cp := &ClientParams{
		MaxRetries: &retry,
		VaultAddr:  fmt.Sprintf("https://%v/", addr),
		CACertPath: testRootCert,
		Token:      "test-token",
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	_, err = cc.NewAuthenticatedClient(TOKEN, renewCh)
	require.NoError(t, err)

	select {
	case <-renewCh:
	case <-time.After(10 * time.Second):
		t.Error("renewChan did not close in the expected time")
	}
}

func TestConfigureTLSWithCertAuth(t *testing.T) {
	cp := &ClientParams{
		VaultAddr:      "http://example.org:8200",
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
		CACertPath:     testRootCert,
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	vc := vapi.DefaultConfig()
	err = cc.configureTLS(vc)
	require.NoError(t, err)

	tcc := vc.HttpClient.Transport.(*http.Transport).TLSClientConfig
	cert, err := tcc.GetClientCertificate(&tls.CertificateRequestInfo{})
	require.NoError(t, err)

	testCert, err := testClientCertificatePair()
	require.NoError(t, err)
	require.Equal(t, testCert.Certificate, cert.Certificate)

	testPool, err := testRootCAs()
	require.NoError(t, err)
	require.True(t, testPool.Equal(tcc.RootCAs))
}

func TestConfigureTLSWithTokenAuth(t *testing.T) {
	cp := &ClientParams{
		VaultAddr:  "http://example.org:8200",
		CACertPath: testRootCert,
		Token:      "test-token",
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	vc := vapi.DefaultConfig()
	err = cc.configureTLS(vc)
	require.NoError(t, err)

	tcc := vc.HttpClient.Transport.(*http.Transport).TLSClientConfig
	require.Nil(t, tcc.GetClientCertificate)

	testPool, err := testRootCAs()
	require.NoError(t, err)
	require.True(t, testPool.Equal(tcc.RootCAs))
}

func TestConfigureTLSWithAppRoleAuth(t *testing.T) {
	cp := &ClientParams{
		VaultAddr:       "http://example.org:8200",
		CACertPath:      testRootCert,
		AppRoleID:       "test-approle-id",
		AppRoleSecretID: "test-approle-secret",
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	vc := vapi.DefaultConfig()
	err = cc.configureTLS(vc)
	require.NoError(t, err)

	tcc := vc.HttpClient.Transport.(*http.Transport).TLSClientConfig
	require.Nil(t, tcc.GetClientCertificate)

	testPool, err := testRootCAs()
	require.NoError(t, err)
	require.True(t, testPool.Equal(tcc.RootCAs))
}

func TestConfigureTLSInvalidCACert(t *testing.T) {
	cp := &ClientParams{
		VaultAddr:      "http://example.org:8200",
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
		CACertPath:     testInvalidRootCert,
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	vc := vapi.DefaultConfig()
	err = cc.configureTLS(vc)
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.InvalidArgument, "failed to load CA certificate: no PEM blocks")
}

func TestConfigureTLSInvalidClientKey(t *testing.T) {
	cp := &ClientParams{
		VaultAddr:      "http://example.org:8200",
		ClientCertPath: testClientCert,
		ClientKeyPath:  testInvalidClientKey,
		CACertPath:     testRootCert,
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	vc := vapi.DefaultConfig()
	err = cc.configureTLS(vc)
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.InvalidArgument, "failed to parse client cert and private-key: tls: failed to find any PEM data in key input")
}

func TestConfigureTLSInvalidClientCert(t *testing.T) {
	cp := &ClientParams{
		VaultAddr:      "http://example.org:8200",
		ClientCertPath: testInvalidClientCert,
		ClientKeyPath:  testClientKey,
		CACertPath:     testRootCert,
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	vc := vapi.DefaultConfig()
	err = cc.configureTLS(vc)
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.InvalidArgument, "failed to parse client cert and private-key: tls: failed to find any PEM data in certificate input")
}

func TestConfigureTLSRequireClientCertAndKey(t *testing.T) {
	cp := &ClientParams{
		VaultAddr:      "http://example.org:8200",
		ClientCertPath: testClientCert,
		CACertPath:     testRootCert,
	}
	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	vc := vapi.DefaultConfig()
	err = cc.configureTLS(vc)
	spiretest.RequireGRPCStatus(t, err, codes.InvalidArgument, "both client cert and client key are required")
}

func TestSignIntermediate(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.SignIntermediateResponseCode = 200
	fakeVaultServer.SignIntermediateResponse = []byte(testSignIntermediateResponse)

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	cp := &ClientParams{
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	testTTL := "0"
	spiffeID := "spiffe://intermediate-spire"
	csr, err := pemutil.LoadCertificateRequest(testReqCSR)
	require.NoError(t, err)

	resp, err := client.SignIntermediate(testTTL, csr)
	require.NoError(t, err)
	require.NotNil(t, resp.UpstreamCACertPEM)
	require.NotNil(t, resp.UpstreamCACertChainPEM)
	require.NotNil(t, resp.CACertPEM)

	cert, err := pemutil.ParseCertificate([]byte(resp.CACertPEM))
	require.NoError(t, err)

	hasURISAN := func(spiffeID string, cert *x509.Certificate) bool {
		for _, uri := range cert.URIs {
			if uri.String() == spiffeID {
				return true
			}
		}
		return false
	}(spiffeID, cert)
	require.True(t, hasURISAN)
}

func TestSignIntermediateErrorFromEndpoint(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.SignIntermediateResponseCode = 500
	fakeVaultServer.SignIntermediateResponse = []byte("test error")

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	retry := 0 // Disable retry
	cp := &ClientParams{
		MaxRetries:     &retry,
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	testTTL := "0"
	csr, err := pemutil.LoadCertificateRequest(testReqCSR)
	require.NoError(t, err)

	_, err = client.SignIntermediate(testTTL, csr)
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.Internal, "failed to sign intermediate: Error making API request.")
}

func TestCreateKey(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.CreateKeyResponseCode = 204

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	cp := &ClientParams{
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	err = client.CreateKey(context.Background(), "x509-CA-A", TransitKeyTypeRSA2048)
	require.NoError(t, err)
}

func TestCreateKeyErrorFromEndpoint(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.CreateKeyResponseCode = 500
	fakeVaultServer.CreateKeyResponse = []byte("test error")

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	retry := 0 // Disable retry
	cp := &ClientParams{
		MaxRetries:     &retry,
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	err = client.CreateKey(context.Background(), "x509-CA-A", TransitKeyTypeRSA2048)
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.Internal, "failed to create transit engine key: Error making API request.")
}

func TestGetKeysSingleKey(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.GetKeysResponseCode = 200
	fakeVaultServer.GetKeysResponse = []byte(testGetKeysResponseOneKey)
	fakeVaultServer.GetKeyResponseCode = 200
	fakeVaultServer.GetKeyResponse = []byte(testGetKeyResponseP256)

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	cp := &ClientParams{
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	resp, err := client.GetKeys(context.Background())
	require.NoError(t, err)

	require.Len(t, resp, 1)
	require.Equal(t, "ab748227-3a10-40cc-87fd-2a5321aa638d-x509-CA-A", resp[0].KeyName)
	require.NotEmpty(t, resp[0].KeyData)
}

func TestGetKeysNoKey(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.GetKeysResponseCode = 200
	fakeVaultServer.GetKeysResponse = []byte(testGetKeysResponseNoKeys)

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	cp := &ClientParams{
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	resp, err := client.GetKeys(context.Background())
	require.NoError(t, err)

	require.Empty(t, resp)
}

func TestGetKeysErrorFromListEndpoint(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.GetKeysResponseCode = 500
	fakeVaultServer.GetKeysResponse = []byte("some error")

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	cp := &ClientParams{
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	resp, err := client.GetKeys(context.Background())
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.Internal, "transit engine list keys call failed: Error making API request.")
	require.Empty(t, resp)
}

func TestGetKeysErrorFromKeyEndpoint(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.GetKeysResponseCode = 200
	fakeVaultServer.GetKeysResponse = []byte(testGetKeysResponseOneKey)
	fakeVaultServer.GetKeyResponseCode = 500
	fakeVaultServer.GetKeyResponse = []byte("some error")

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	cp := &ClientParams{
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	resp, err := client.GetKeys(context.Background())
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.Internal, "failed to get transit engine key: Error making API request.")
	require.Empty(t, resp)
}

func TestGetKey(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.GetKeyResponseCode = 200
	fakeVaultServer.GetKeyResponse = []byte(testGetKeyResponseP256)

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	cp := &ClientParams{
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	resp, err := client.GetKey(context.Background(), "x509-CA-A")
	require.NoError(t, err)

	require.Equal(t, "x509-CA-A", resp.KeyName)
	require.Equal(t, "ecdsa-p256", resp.KeyType)
	require.Equal(t, map[string]any{
		"creation_time": "2024-09-16T18:18:54.284635756Z",
		"name":          "P-256",
		"public_key":    "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEV57LFbIQZzyZ2YcKZfB9mGWkUhJv\niRzIZOqV4wRHoUOZjMuhBMR2WviEsy65TYpcBjreAc6pbneiyhlTwPvgmw==\n-----END PUBLIC KEY-----\n",
	}, resp.KeyData)
}

func TestGetKeyErrorFromEndpoint(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.GetKeyResponseCode = 500
	fakeVaultServer.GetKeyResponse = []byte("test error")

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	retry := 0 // Disable retry
	cp := &ClientParams{
		MaxRetries:     &retry,
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	resp, err := client.GetKey(context.Background(), "x509-CA-A")
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.Internal, "failed to get transit engine key: Error making API request.")
	require.Nil(t, resp)
}

func TestSignDataErrorFromEndpoint(t *testing.T) {
	fakeVaultServer := newFakeVaultServer()
	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.SignDataResponseCode = 500
	fakeVaultServer.SignDataResponse = []byte("test error")

	s, addr, err := fakeVaultServer.NewTLSServer()
	require.NoError(t, err)

	s.Start()
	defer s.Close()

	retry := 0 // Disable retry
	cp := &ClientParams{
		MaxRetries:     &retry,
		VaultAddr:      fmt.Sprintf("https://%v/", addr),
		CACertPath:     testRootCert,
		ClientCertPath: testClientCert,
		ClientKeyPath:  testClientKey,
	}

	cc, err := NewClientConfig(cp, hclog.Default())
	require.NoError(t, err)

	renewCh := make(chan struct{})
	client, err := cc.NewAuthenticatedClient(CERT, renewCh)
	require.NoError(t, err)

	resp, err := client.SignData(context.Background(), "x509-CA-A", []byte("foo"), TransitHashAlgorithmSHA256, TransitSignatureAlgorithmPKCS1v15)
	spiretest.RequireGRPCStatusHasPrefix(t, err, codes.Internal, "transit engine sign call failed: Error making API request.")
	require.Empty(t, resp)
}

func TestCreateKeyMLDSA(t *testing.T) {
	for _, keyType := range []TransitKeyType{
		TransitKeyTypeMLDSA44,
		TransitKeyTypeMLDSA65,
		TransitKeyTypeMLDSA87,
	} {
		t.Run(string(keyType), func(t *testing.T) {
			var capturedBody map[string]any

			fakeVaultServer := newFakeVaultServer()
			fakeVaultServer.CertAuthResponseCode = 200
			fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
			fakeVaultServer.CreateKeyResponseCode = 204
			fakeVaultServer.CreateKeyReqHandler = func(code int, resp []byte) func(http.ResponseWriter, *http.Request) {
				return func(w http.ResponseWriter, r *http.Request) {
					if err := json.NewDecoder(r.Body).Decode(&capturedBody); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					w.WriteHeader(code)
					_, _ = w.Write(resp)
				}
			}

			s, addr, err := fakeVaultServer.NewTLSServer()
			require.NoError(t, err)
			s.Start()
			defer s.Close()

			cp := &ClientParams{
				VaultAddr:      fmt.Sprintf("https://%v/", addr),
				CACertPath:     testRootCert,
				ClientCertPath: testClientCert,
				ClientKeyPath:  testClientKey,
			}
			cc, err := NewClientConfig(cp, hclog.Default())
			require.NoError(t, err)

			renewCh := make(chan struct{})
			client, err := cc.NewAuthenticatedClient(CERT, renewCh)
			require.NoError(t, err)

			err = client.CreateKey(context.Background(), "x509-CA-A", keyType)
			require.NoError(t, err)
			require.Equal(t, string(keyType), capturedBody["type"])
		})
	}
}

func TestSignData(t *testing.T) {
	const signResponse = `{"data":{"signature":"vault:v1:AAAA"}}`

	for _, tt := range []struct {
		name               string
		hashAlgo           TransitHashAlgorithm
		sigAlgo            TransitSignatureAlgorithm
		wantPath           string
		wantPrehashed      bool
		wantMarshalingAlgo string
		wantSigAlgoInBody  bool
	}{
		{
			name:               "EC P-256: sha2-256 hash, no signature_algorithm in body",
			hashAlgo:           TransitHashAlgorithmSHA256,
			sigAlgo:            TransitSignatureAlgorithmNone,
			wantPath:           "/v1/transit/sign/my-key/sha2-256",
			wantPrehashed:      true,
			wantMarshalingAlgo: "asn1",
			wantSigAlgoInBody:  false,
		},
		{
			name:               "EC P-384: sha2-384 hash, no signature_algorithm in body",
			hashAlgo:           TransitHashAlgorithmSHA384,
			sigAlgo:            TransitSignatureAlgorithmNone,
			wantPath:           "/v1/transit/sign/my-key/sha2-384",
			wantPrehashed:      true,
			wantMarshalingAlgo: "asn1",
			wantSigAlgoInBody:  false,
		},
		{
			name:               "RSA PKCS1v15: sha2-256 hash, signature_algorithm present in body",
			hashAlgo:           TransitHashAlgorithmSHA256,
			sigAlgo:            TransitSignatureAlgorithmPKCS1v15,
			wantPath:           "/v1/transit/sign/my-key/sha2-256",
			wantPrehashed:      true,
			wantMarshalingAlgo: "asn1",
			wantSigAlgoInBody:  true,
		},
		{
			name:               "RSA PSS: sha2-384 hash, signature_algorithm present in body",
			hashAlgo:           TransitHashAlgorithmSHA384,
			sigAlgo:            TransitSignatureAlgorithmPSS,
			wantPath:           "/v1/transit/sign/my-key/sha2-384",
			wantPrehashed:      true,
			wantMarshalingAlgo: "asn1",
			wantSigAlgoInBody:  true,
		},
		{
			name:               "ML-DSA: no hash algorithm, prehashed false, no marshaling_algorithm or signature_algorithm",
			hashAlgo:           TransitHashAlgorithmNone,
			sigAlgo:            TransitSignatureAlgorithmNone,
			wantPath:           "/v1/transit/sign/my-key",
			wantPrehashed:      false,
			wantMarshalingAlgo: "",
			wantSigAlgoInBody:  false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var (
				capturedPath string
				capturedBody map[string]any
			)

			fakeVaultServer := newFakeVaultServer()
			fakeVaultServer.CertAuthResponseCode = 200
			fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
			fakeVaultServer.SignDataResponseCode = 200
			fakeVaultServer.SignDataResponse = []byte(signResponse)
			fakeVaultServer.SignDataReqHandler = func(code int, resp []byte) func(http.ResponseWriter, *http.Request) {
				return func(w http.ResponseWriter, r *http.Request) {
					capturedPath = r.URL.Path
					if err := json.NewDecoder(r.Body).Decode(&capturedBody); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					w.WriteHeader(code)
					_, _ = w.Write(resp)
				}
			}

			s, addr, err := fakeVaultServer.NewTLSServer()
			require.NoError(t, err)
			s.Start()
			defer s.Close()

			retry := 0
			cp := &ClientParams{
				MaxRetries:     &retry,
				VaultAddr:      fmt.Sprintf("https://%v/", addr),
				CACertPath:     testRootCert,
				ClientCertPath: testClientCert,
				ClientKeyPath:  testClientKey,
			}
			cc, err := NewClientConfig(cp, hclog.Default())
			require.NoError(t, err)

			renewCh := make(chan struct{})
			client, err := cc.NewAuthenticatedClient(CERT, renewCh)
			require.NoError(t, err)

			sig, err := client.SignData(context.Background(), "my-key", []byte("digest"), tt.hashAlgo, tt.sigAlgo)
			require.NoError(t, err)
			require.NotEmpty(t, sig)

			require.Equal(t, tt.wantPath, capturedPath)
			require.NotNil(t, capturedBody, "sign request body not captured")
			require.Equal(t, tt.wantPrehashed, capturedBody["prehashed"])

			if tt.wantMarshalingAlgo != "" {
				require.Equal(t, tt.wantMarshalingAlgo, capturedBody["marshaling_algorithm"])
			} else {
				_, hasMarshalingAlgo := capturedBody["marshaling_algorithm"]
				require.False(t, hasMarshalingAlgo, "marshaling_algorithm must be omitted for ML-DSA")
			}

			_, hasSigAlgo := capturedBody["signature_algorithm"]
			require.Equal(t, tt.wantSigAlgoInBody, hasSigAlgo,
				"signature_algorithm presence mismatch: wantInBody=%v", tt.wantSigAlgoInBody)
		})
	}
}

func newFakeVaultServer() *FakeVaultServerConfig {
	fakeVaultServer := NewFakeVaultServerConfig()
	fakeVaultServer.RenewResponseCode = 200
	fakeVaultServer.RenewResponse = []byte(testRenewResponse)
	return fakeVaultServer
}

func testClientCertificatePair() (tls.Certificate, error) {
	cert, err := os.ReadFile(testClientCert)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := os.ReadFile(testClientKey)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.X509KeyPair(cert, key)
}

func testRootCAs() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(testRootCert)
	if err != nil {
		return nil, err
	}
	ok := pool.AppendCertsFromPEM(pem)
	if !ok {
		return nil, err
	}
	return pool, nil
}
