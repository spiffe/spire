package hashicorpvault

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"text/template"
	"time"

	"github.com/hashicorp/vault/sdk/helper/consts"
	keymanagerv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/keymanager/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/spiffe/spire/pkg/server/common/vault"
	"github.com/spiffe/spire/pkg/server/plugin/keymanager"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/test/plugintest"
	"github.com/spiffe/spire/test/spiretest"
)

const (
	validServerID     = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	validServerIDFile = "test-server-id"
)

func TestPluginConfigure(t *testing.T) {
	for _, tt := range []struct {
		name                     string
		configTmpl               string
		plainConfig              string
		expectMsgPrefix          string
		expectCode               codes.Code
		wantAuth                 vault.AuthMethod
		expectNamespace          string
		envKeyVal                map[string]string
		expectToken              string
		expectCertAuthMountPoint string
		expectClientCertPath     string
		expectClientKeyPath      string
		appRoleAuthMountPoint    string
		appRoleID                string
		appRoleSecretID          string
		expectK8sAuthMountPoint  string
		expectK8sAuthRoleName    string
		expectK8sAuthTokenPath   string
		expectTransitEnginePath  string
	}{
		{
			name:                    "Configure plugin with Client Certificate authentication params given in config file",
			configTmpl:              testTokenAuthConfigTpl,
			wantAuth:                vault.TOKEN,
			expectToken:             "test-token",
			expectTransitEnginePath: "transit",
		},
		{
			name:       "Configure plugin with Token authentication params given as environment variables",
			configTmpl: testTokenAuthConfigWithEnvTpl,
			envKeyVal: map[string]string{
				vault.EnvVaultToken: "test-token",
			},
			wantAuth:                vault.TOKEN,
			expectToken:             "test-token",
			expectTransitEnginePath: "transit",
		},
		{
			name:                     "Configure plugin with Client Certificate authentication params given in config file",
			configTmpl:               testCertAuthConfigTpl,
			wantAuth:                 vault.CERT,
			expectCertAuthMountPoint: "test-cert-auth",
			expectClientCertPath:     "testdata/client-cert.pem",
			expectClientKeyPath:      "testdata/client-key.pem",
			expectTransitEnginePath:  "transit",
		},
		{
			name:       "Configure plugin with Client Certificate authentication params given as environment variables",
			configTmpl: testCertAuthConfigWithEnvTpl,
			envKeyVal: map[string]string{
				vault.EnvVaultClientCert: "testdata/client-cert.pem",
				vault.EnvVaultClientKey:  testClientKey,
			},
			wantAuth:                 vault.CERT,
			expectCertAuthMountPoint: "test-cert-auth",
			expectClientCertPath:     testClientCert,
			expectClientKeyPath:      testClientKey,
			expectTransitEnginePath:  "transit",
		},
		{
			name:                    "Configure plugin with AppRole authenticate params given in config file",
			configTmpl:              testAppRoleAuthConfigTpl,
			wantAuth:                vault.APPROLE,
			appRoleAuthMountPoint:   "test-approle-auth",
			appRoleID:               "test-approle-id",
			appRoleSecretID:         "test-approle-secret-id",
			expectTransitEnginePath: "transit",
		},
		{
			name:       "Configure plugin with AppRole authentication params given as environment variables",
			configTmpl: testAppRoleAuthConfigWithEnvTpl,
			envKeyVal: map[string]string{
				vault.EnvVaultAppRoleID:       "test-approle-id",
				vault.EnvVaultAppRoleSecretID: "test-approle-secret-id",
			},
			wantAuth:                vault.APPROLE,
			appRoleAuthMountPoint:   "test-approle-auth",
			appRoleID:               "test-approle-id",
			appRoleSecretID:         "test-approle-secret-id",
			expectTransitEnginePath: "transit",
		},
		{
			name:                    "Configure plugin with Kubernetes authentication params given in config file",
			configTmpl:              testK8sAuthConfigTpl,
			wantAuth:                vault.K8S,
			expectK8sAuthMountPoint: "test-k8s-auth",
			expectK8sAuthTokenPath:  "testdata/k8s/token",
			expectK8sAuthRoleName:   "my-role",
			expectTransitEnginePath: "transit",
		},
		{
			name:                    "Multiple authentication methods configured",
			configTmpl:              testMultipleAuthConfigsTpl,
			expectCode:              codes.InvalidArgument,
			expectMsgPrefix:         "only one authentication method can be configured",
			expectTransitEnginePath: "transit",
		},
		{
			name:                    "Configure plugin with transit engine path given in config file",
			configTmpl:              testConfigWithTransitEnginePathTpl,
			wantAuth:                vault.TOKEN,
			expectToken:             "test-token",
			expectTransitEnginePath: "test-path",
		},
		{
			name:       "Configure plugin with transit engine path given as environment variables",
			configTmpl: testConfigWithTransitEnginePathEnvTpl,
			envKeyVal: map[string]string{
				vault.EnvVaultTransitEnginePath: "test-path",
			},
			wantAuth:                vault.TOKEN,
			expectToken:             "test-token",
			expectTransitEnginePath: "test-path",
		},
		{
			name:                    "Configure plugin with namespace given in config file",
			configTmpl:              testNamespaceConfigTpl,
			wantAuth:                vault.TOKEN,
			expectNamespace:         "test-ns",
			expectTransitEnginePath: "transit",
			expectToken:             "test-token",
		},
		{
			name:       "Configure plugin with given namespace given as environment variable",
			configTmpl: testNamespaceEnvTpl,
			wantAuth:   vault.TOKEN,
			envKeyVal: map[string]string{
				vault.EnvVaultNamespace: "test-ns",
			},
			expectNamespace:         "test-ns",
			expectTransitEnginePath: "transit",
			expectToken:             "test-token",
		},
		{
			name:                    "Malformed configuration",
			plainConfig:             "invalid-config",
			expectCode:              codes.InvalidArgument,
			expectMsgPrefix:         "unable to decode configuration:",
			expectTransitEnginePath: "transit",
		},
		{
			name:                    "Required parameters are not given / k8s_auth_role_name",
			configTmpl:              testK8sAuthNoRoleNameTpl,
			wantAuth:                vault.K8S,
			expectCode:              codes.InvalidArgument,
			expectMsgPrefix:         "k8s_auth_role_name is required",
			expectTransitEnginePath: "transit",
		},
		{
			name:                    "Required parameters are not given / token_path",
			configTmpl:              testK8sAuthNoTokenPathTpl,
			wantAuth:                vault.K8S,
			expectCode:              codes.InvalidArgument,
			expectMsgPrefix:         "token_path is required",
			expectTransitEnginePath: "transit",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeVaultServer := setupSuccessFakeVaultServer(tt.expectTransitEnginePath)
			s, addr, err := fakeVaultServer.NewTLSServer()
			require.NoError(t, err)

			s.Start()
			defer s.Close()

			p := New()
			p.hooks.lookupEnv = func(s string) (string, bool) {
				if len(tt.envKeyVal) == 0 {
					return "", false
				}
				v, ok := tt.envKeyVal[s]
				return v, ok
			}

			plainConfig := tt.plainConfig
			if tt.plainConfig == "" {
				plainConfig = getTestConfigureRequest(t, fmt.Sprintf("https://%v/", addr), createKeyIdentifierFile(t), tt.configTmpl)
			}

			plugintest.Load(t, builtin(p), nil,
				plugintest.CaptureConfigureError(&err),
				plugintest.Configure(plainConfig),
				plugintest.CoreConfig(catalog.CoreConfig{
					TrustDomain: spiffeid.RequireTrustDomainFromString("localhost"),
				}),
			)

			spiretest.RequireGRPCStatusHasPrefix(t, err, tt.expectCode, tt.expectMsgPrefix)
			if tt.expectCode != codes.OK {
				return
			}

			require.NotNil(t, p.cc)
			require.NotNil(t, p.cc.ClientParams)

			switch tt.wantAuth {
			case vault.TOKEN:
				require.Equal(t, tt.expectToken, p.cc.ClientParams.Token)
			case vault.CERT:
				require.Equal(t, tt.expectCertAuthMountPoint, p.cc.ClientParams.CertAuthMountPoint)
				require.Equal(t, tt.expectClientCertPath, p.cc.ClientParams.ClientCertPath)
				require.Equal(t, tt.expectClientKeyPath, p.cc.ClientParams.ClientKeyPath)
			case vault.APPROLE:
				require.NotNil(t, p.cc.ClientParams.AppRoleAuthMountPoint)
				require.NotNil(t, p.cc.ClientParams.AppRoleID)
				require.NotNil(t, p.cc.ClientParams.AppRoleSecretID)
			case vault.K8S:
				require.Equal(t, tt.expectK8sAuthMountPoint, p.cc.ClientParams.K8sAuthMountPoint)
				require.Equal(t, tt.expectK8sAuthRoleName, p.cc.ClientParams.K8sAuthRoleName)
				require.Equal(t, tt.expectK8sAuthTokenPath, p.cc.ClientParams.K8sAuthTokenPath)
			}

			require.Equal(t, tt.expectTransitEnginePath, p.cc.ClientParams.TransitEnginePath)
			require.Equal(t, tt.expectNamespace, p.cc.ClientParams.Namespace)
		})
	}
}

func TestValidate(t *testing.T) {
	ctx := context.Background()

	for _, tt := range []struct {
		name       string
		configTmpl string
		expectResp *configv1.ValidateResponse
	}{
		{
			name:       "Valid configuration",
			configTmpl: testTokenAuthConfigTpl,
			expectResp: &configv1.ValidateResponse{
				Valid: true,
				Notes: nil,
			},
		},
		{
			name:       "Unable to parse configuration",
			configTmpl: "invalid!",
			expectResp: &configv1.ValidateResponse{
				Valid: false,
				Notes: []string{
					"unable to decode configuration: At 1:8: illegal char",
				},
			},
		},
		{
			name: "Only one key identifier is required",
			configTmpl: `
                key_identifier_value = "value"
                key_identifier_file = "{{ .KeyIdentifierFile }}"
                vault_addr  = "{{ .Addr }}"
                ca_cert_path = "testdata/root-cert.pem"
                token_auth {}
		`,
			expectResp: &configv1.ValidateResponse{
				Valid: false,
				Notes: []string{
					"only one of 'key_identifier_file' or 'key_identifier_value' should be provided",
				},
			},
		},
		{
			name: "At least one key identifier is required",
			configTmpl: `
		vault_addr  = "{{ .Addr }}"
		ca_cert_path = "testdata/root-cert.pem"
		token_auth {}
		`,
			expectResp: &configv1.ValidateResponse{
				Valid: false,
				Notes: []string{
					"one of 'key_identifier_file' or 'key_identifier_value' must be provided",
				},
			},
		},
		{
			name: "No authentication method configured",
			configTmpl: `
		key_identifier_file = "{{ .KeyIdentifierFile }}"
		vault_addr  = "{{ .Addr }}"
		ca_cert_path = "testdata/root-cert.pem"
		`,
			expectResp: &configv1.ValidateResponse{
				Valid: false,
				Notes: []string{
					"must be configured one of these authentication method 'Token, Client Certificate, AppRole or Kubernetes",
				},
			},
		},
		{
			name:       "Multiple authentication methods configured",
			configTmpl: testMultipleAuthConfigsTpl,
			expectResp: &configv1.ValidateResponse{
				Valid: false,
				Notes: []string{
					"only one authentication method can be configured",
				},
			},
		},
		{
			name:       "Kubernetes authentication without k8s_auth_role_name",
			configTmpl: testK8sAuthNoRoleNameTpl,
			expectResp: &configv1.ValidateResponse{
				Valid: false,
				Notes: []string{
					"k8s_auth_role_name is required",
				},
			},
		},
		{
			name:       "Kubernetes authentication without token_path",
			configTmpl: testK8sAuthNoTokenPathTpl,
			expectResp: &configv1.ValidateResponse{
				Valid: false,
				Notes: []string{
					"token_path is required",
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plainConfig := getTestConfigureRequest(t, "https://localhost", createKeyIdentifierFile(t), tt.configTmpl)

			req := &configv1.ValidateRequest{
				CoreConfiguration: &configv1.CoreConfiguration{
					TrustDomain: spiffeid.RequireTrustDomainFromString("localhost").Name(),
				},
				Configuration: plainConfig,
			}

			p := new(Plugin)
			resp, err := p.Validate(ctx, req)
			require.NoError(t, err)
			require.Equal(t, tt.expectResp, resp)
		})
	}
}

func TestPluginGenerateKey(t *testing.T) {
	successfulConfig := &Config{
		TransitEnginePath: "test-transit",
		CACertPath:        "testdata/root-cert.pem",
		TokenAuth: &vault.TokenAuthConfig{
			Token: "test-token",
		},
	}

	for _, tt := range []struct {
		name             string
		config           *Config
		authMethod       vault.AuthMethod
		expectCode       codes.Code
		expectMsgPrefix  string
		id               string
		keyType          keymanager.KeyType
		wantDeleteSignal bool

		fakeServer func() *FakeVaultServerConfig
	}{
		{
			name:       "Generate EC P-256 key with token auth",
			id:         "x509-CA-A",
			keyType:    keymanager.ECP256,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}

				return fakeServer
			},
		},
		{
			name:       "Generate P-384 key with token auth",
			id:         "x509-CA-A",
			keyType:    keymanager.ECP384,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseP384)

				return fakeServer
			},
		},
		{
			name:       "Generate RSA 2048 key with token auth",
			id:         "x509-CA-A",
			keyType:    keymanager.RSA2048,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseRSA2048)

				return fakeServer
			},
		},
		{
			name:       "Generate RSA 4096 key with token auth",
			id:         "x509-CA-A",
			keyType:    keymanager.RSA4096,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseRSA4096)

				return fakeServer
			},
		},
		{
			name:       "Generate key with missing id",
			keyType:    keymanager.RSA2048,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseRSA2048)

				return fakeServer
			},
			expectCode:      codes.InvalidArgument,
			expectMsgPrefix: "keymanager(hashicorp_vault): key id is required",
		},
		{
			name:       "Generate key with missing key type",
			id:         "x509-CA-A",
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseRSA2048)

				return fakeServer
			},
			expectCode:      codes.InvalidArgument,
			expectMsgPrefix: "keymanager(hashicorp_vault): key type is required",
		},
		{
			name:       "Generate key with unsupported key type",
			id:         "x509-CA-A",
			keyType:    100,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseRSA2048)

				return fakeServer
			},
			expectCode:      codes.Internal,
			expectMsgPrefix: "keymanager(hashicorp_vault): facade does not support key type \"UNKNOWN(100)\"",
		},
		{
			name:       "Malformed get key response",
			id:         "x509-CA-A",
			keyType:    keymanager.RSA2048,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte("error")

				return fakeServer
			},
			expectCode:      codes.Internal,
			expectMsgPrefix: "keymanager(hashicorp_vault): failed to get transit engine key: invalid character",
		},
		{
			name:       "Malformed create key response",
			id:         "x509-CA-A",
			keyType:    keymanager.RSA2048,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.CreateKeyResponse = []byte("error")

				return fakeServer
			},
			expectCode:      codes.Internal,
			expectMsgPrefix: "keymanager(hashicorp_vault): failed to create transit engine key: invalid character",
		},
		{
			name:       "Bad get key response code",
			id:         "x509-CA-A",
			keyType:    keymanager.RSA2048,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponseCode = 500

				return fakeServer
			},
			expectCode:      codes.Internal,
			expectMsgPrefix: "keymanager(hashicorp_vault): failed to get transit engine key: Error making API request.",
		},
		{
			name:       "Bad create key response code",
			id:         "x509-CA-A",
			keyType:    keymanager.RSA2048,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.CreateKeyResponseCode = 500

				return fakeServer
			},
			expectCode:      codes.Internal,
			expectMsgPrefix: "keymanager(hashicorp_vault): failed to create transit engine key: Error making API request.",
		},
		{
			name:       "Malformed key",
			id:         "x509-CA-A",
			keyType:    keymanager.RSA2048,
			config:     successfulConfig,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseMalformed)

				return fakeServer
			},
			expectCode:      codes.Internal,
			expectMsgPrefix: "keymanager(hashicorp_vault): unable to decode PEM key",
		},
		{
			name:             "Generate key with existing SPIRE key id",
			id:               "x509-CA-A",
			keyType:          keymanager.ECP256,
			config:           successfulConfig,
			authMethod:       vault.TOKEN,
			wantDeleteSignal: true,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("test-transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeysResponse = []byte(testGetKeysResponseOneKey)

				return fakeServer
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeVaultServer := tt.fakeServer()

			s, addr, err := fakeVaultServer.NewTLSServer()
			require.NoError(t, err)

			s.Start()
			// Register server close first so it runs last (t.Cleanup is LIFO).
			// The cancel-tasks cleanup registered below will run before this.
			t.Cleanup(s.Close)

			p := New()

			if tt.wantDeleteSignal {
				p.hooks.scheduleDeleteSignal = make(chan error, 1)
			}

			options := []plugintest.Option{
				plugintest.CaptureConfigureError(&err),
				plugintest.CoreConfig(catalog.CoreConfig{TrustDomain: spiffeid.RequireTrustDomainFromString("example.org")}),
			}

			if tt.config != nil {
				tt.config.KeyIdentifierFile = createKeyIdentifierFile(t)
				tt.config.VaultAddr = fmt.Sprintf("https://%s", addr)
				cp, err := vault.GenClientParams(tt.authMethod, &tt.config.BaseConfiguration, os.LookupEnv)
				require.NoError(t, err)
				cp.TransitEnginePath = tt.config.TransitEnginePath
				cc, err := vault.NewClientConfig(cp, p.logger)
				require.NoError(t, err)
				p.cc = cc
				options = append(options, plugintest.ConfigureJSON(tt.config))
			}
			p.authMethod = tt.authMethod

			v1 := new(keymanager.V1)
			plugintest.Load(t, builtin(p), v1,
				options...,
			)

			// Cancel background tasks before the fake server closes (LIFO order).
			t.Cleanup(func() {
				if p.cancelTasks != nil {
					p.cancelTasks()
				}
			})

			key, err := v1.GenerateKey(context.Background(), tt.id, tt.keyType)

			spiretest.RequireGRPCStatusHasPrefix(t, err, tt.expectCode, tt.expectMsgPrefix)
			if tt.expectCode != codes.OK {
				require.Nil(t, key)
				return
			}

			require.NotNil(t, key)
			require.Equal(t, tt.id, key.ID())

			if p.cc.ClientParams.Namespace != "" {
				headers := p.vc.VaultClient().Headers()
				require.Equal(t, p.cc.ClientParams.Namespace, headers.Get(consts.NamespaceHeaderName))
			}

			if tt.wantDeleteSignal {
				select {
				case err := <-p.hooks.scheduleDeleteSignal:
					require.NoError(t, err, "background key deletion failed")
				case <-time.After(10 * time.Second):
					t.Fatal("timed out waiting for background key deletion")
				}
			}
		})
	}
}

func TestPluginGetKey(t *testing.T) {
	for _, tt := range []struct {
		name            string
		config          *Config
		configTmpl      string
		authMethod      vault.AuthMethod
		expectCode      codes.Code
		expectMsgPrefix string
		id              string

		fakeServer func() *FakeVaultServerConfig
	}{
		{
			name:       "Get EC P-256 key with token auth",
			configTmpl: testTokenAuthConfigTpl,
			id:         "x509-CA-A",
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}

				return fakeServer
			},
		},
		{
			name:       "Get P-384 key with token auth",
			configTmpl: testTokenAuthConfigTpl,
			id:         "x509-CA-A",
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseP384)

				return fakeServer
			},
		},
		{
			name:       "Get RSA 2048 key with token auth",
			configTmpl: testTokenAuthConfigTpl,
			id:         "x509-CA-A",
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseRSA2048)

				return fakeServer
			},
		},
		{
			name:       "Get RSA 4096 key with token auth",
			configTmpl: testTokenAuthConfigTpl,
			id:         "x509-CA-A",
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseRSA4096)

				return fakeServer
			},
		},
		{
			name:       "Get key with missing id",
			configTmpl: testTokenAuthConfigTpl,
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseRSA2048)

				return fakeServer
			},
			expectCode:      codes.InvalidArgument,
			expectMsgPrefix: "keymanager(hashicorp_vault): key id is required",
		},
		{
			name:       "Malformed get key response",
			configTmpl: testTokenAuthConfigTpl,
			id:         "x509-CA-A",
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte("error")

				return fakeServer
			},
			expectCode:      codes.Internal,
			expectMsgPrefix: "failed to get transit engine key:",
		},
		{
			name:       "Bad get key response code",
			configTmpl: testTokenAuthConfigTpl,
			id:         "x509-CA-A",
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponseCode = 500

				return fakeServer
			},
			expectCode:      codes.Internal,
			expectMsgPrefix: "failed to get transit engine key:",
		},
		{
			name:       "Malformed key",
			configTmpl: testTokenAuthConfigTpl,
			id:         "x509-CA-A",
			authMethod: vault.TOKEN,
			fakeServer: func() *FakeVaultServerConfig {
				fakeServer := setupSuccessFakeVaultServer("transit")
				fakeServer.LookupSelfResponse = []byte(testLookupSelfResponse)
				fakeServer.CertAuthResponse = []byte{}
				fakeServer.AppRoleAuthResponse = []byte{}
				fakeServer.GetKeyResponse = []byte(testGetKeyResponseMalformed)

				return fakeServer
			},
			expectCode:      codes.Internal,
			expectMsgPrefix: "unable to decode PEM key",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeVaultServer := tt.fakeServer()

			s, addr, err := fakeVaultServer.NewTLSServer()
			require.NoError(t, err)

			s.Start()
			defer s.Close()

			p := New()
			options := []plugintest.Option{
				plugintest.CaptureConfigureError(&err),
				plugintest.Configure(getTestConfigureRequest(t, fmt.Sprintf("https://%v/", addr), createKeyIdentifierFile(t), tt.configTmpl)),
				plugintest.CoreConfig(catalog.CoreConfig{
					TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
				}),
			}

			v1 := new(keymanager.V1)
			plugintest.Load(t, builtin(p), v1,
				options...,
			)

			if err != nil {
				spiretest.RequireGRPCStatusHasPrefix(t, err, tt.expectCode, tt.expectMsgPrefix)
				return
			}

			key, err := v1.GetKey(context.Background(), tt.id)

			spiretest.RequireGRPCStatusHasPrefix(t, err, tt.expectCode, tt.expectMsgPrefix)
			if tt.expectCode != codes.OK {
				require.Nil(t, key)
				return
			}

			require.NotNil(t, key)
			require.Equal(t, tt.id, key.ID())

			if p.cc.ClientParams.Namespace != "" {
				headers := p.vc.VaultClient().Headers()
				require.Equal(t, p.cc.ClientParams.Namespace, headers.Get(consts.NamespaceHeaderName))
			}
		})
	}
}

// TODO: Should the Sign function also be tested?

func getTestConfigureRequest(t *testing.T, addr string, keyIdentifierFile string, tpl string) string {
	templ, err := template.New("plugin config").Parse(tpl)
	require.NoError(t, err)

	cp := &struct {
		Addr              string
		KeyIdentifierFile string
	}{
		Addr:              addr,
		KeyIdentifierFile: keyIdentifierFile,
	}

	var c bytes.Buffer
	err = templ.Execute(&c, cp)
	require.NoError(t, err)

	return c.String()
}

func setupSuccessFakeVaultServer(transitEnginePath string) *FakeVaultServerConfig {
	fakeVaultServer := setupFakeVaultServer()

	fakeVaultServer.CertAuthResponseCode = 200
	fakeVaultServer.CertAuthResponse = []byte(testCertAuthResponse)
	fakeVaultServer.CertAuthReqEndpoint = "/v1/auth/test-cert-auth/login"

	fakeVaultServer.AppRoleAuthResponseCode = 200
	fakeVaultServer.AppRoleAuthResponse = []byte(testAppRoleAuthResponse)
	fakeVaultServer.AppRoleAuthReqEndpoint = "/v1/auth/test-approle-auth/login"

	fakeVaultServer.K8sAuthResponseCode = 200
	fakeVaultServer.K8sAuthReqEndpoint = "/v1/auth/test-k8s-auth/login"
	fakeVaultServer.K8sAuthResponse = []byte(testK8sAuthResponse)

	fakeVaultServer.LookupSelfResponseCode = 200
	fakeVaultServer.LookupSelfResponse = []byte(testLookupSelfResponse)
	fakeVaultServer.LookupSelfReqEndpoint = "GET /v1/auth/token/lookup-self"

	fakeVaultServer.CreateKeyResponseCode = 200
	fakeVaultServer.CreateKeyReqEndpoint = fmt.Sprintf("PUT /v1/%s/keys/{id}", transitEnginePath)

	fakeVaultServer.DeleteKeyResponseCode = 204
	fakeVaultServer.DeleteKeyReqEndpoint = fmt.Sprintf("DELETE /v1/%s/keys/{id}", transitEnginePath)

	fakeVaultServer.UpdateKeyConfigurationResponseCode = 204
	fakeVaultServer.UpdateKeyConfigurationReqEndpoint = fmt.Sprintf("PUT /v1/%s/keys/{id}/config", transitEnginePath)

	fakeVaultServer.GetKeyResponseCode = 200
	fakeVaultServer.GetKeyReqEndpoint = fmt.Sprintf("GET /v1/%s/keys/{id}", transitEnginePath)
	fakeVaultServer.GetKeyResponse = []byte(testGetKeyResponseP256)

	fakeVaultServer.GetKeysResponseCode = 200
	fakeVaultServer.GetKeysReqEndpoint = fmt.Sprintf("GET /v1/%s/keys", transitEnginePath)
	fakeVaultServer.GetKeysResponse = []byte(testGetKeysResponseOneKey)

	return fakeVaultServer
}

func setupFakeVaultServer() *FakeVaultServerConfig {
	fakeVaultServer := NewFakeVaultServerConfig()
	fakeVaultServer.ServerCertificatePemPath = testServerCert
	fakeVaultServer.ServerKeyPemPath = testServerKey
	fakeVaultServer.RenewResponseCode = 200
	fakeVaultServer.RenewResponse = []byte(testRenewResponse)
	return fakeVaultServer
}

func TestAlgosForKMS(t *testing.T) {
	hashAlgo := func(h keymanagerv1.HashAlgorithm) *keymanagerv1.SignDataRequest_HashAlgorithm {
		return &keymanagerv1.SignDataRequest_HashAlgorithm{HashAlgorithm: h}
	}
	pssOpts := func(h keymanagerv1.HashAlgorithm) *keymanagerv1.SignDataRequest_PssOptions {
		return &keymanagerv1.SignDataRequest_PssOptions{PssOptions: &keymanagerv1.SignDataRequest_PSSOptions{HashAlgorithm: h}}
	}

	for _, tt := range []struct {
		name         string
		keyType      keymanagerv1.KeyType
		signerOpts   any
		wantHashAlgo vault.TransitHashAlgorithm
		wantSigAlgo  vault.TransitSignatureAlgorithm
		expectErrMsg string
	}{
		{
			name:         "EC P-256 uses sha2-256 and no signature algorithm",
			keyType:      keymanagerv1.KeyType_EC_P256,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_SHA256),
			wantHashAlgo: vault.TransitHashAlgorithmSHA256,
			wantSigAlgo:  vault.TransitSignatureAlgorithmNone,
		},
		{
			name:         "EC P-384 uses sha2-384 and no signature algorithm",
			keyType:      keymanagerv1.KeyType_EC_P384,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_SHA384),
			wantHashAlgo: vault.TransitHashAlgorithmSHA384,
			wantSigAlgo:  vault.TransitSignatureAlgorithmNone,
		},
		{
			name:         "RSA-2048 SHA-256 PKCS1v15",
			keyType:      keymanagerv1.KeyType_RSA_2048,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_SHA256),
			wantHashAlgo: vault.TransitHashAlgorithmSHA256,
			wantSigAlgo:  vault.TransitSignatureAlgorithmPKCS1v15,
		},
		{
			name:         "RSA-2048 SHA-384 PKCS1v15",
			keyType:      keymanagerv1.KeyType_RSA_2048,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_SHA384),
			wantHashAlgo: vault.TransitHashAlgorithmSHA384,
			wantSigAlgo:  vault.TransitSignatureAlgorithmPKCS1v15,
		},
		{
			name:         "RSA-2048 SHA-512 PKCS1v15",
			keyType:      keymanagerv1.KeyType_RSA_2048,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_SHA512),
			wantHashAlgo: vault.TransitHashAlgorithmSHA512,
			wantSigAlgo:  vault.TransitSignatureAlgorithmPKCS1v15,
		},
		{
			name:         "RSA-4096 SHA-256 PSS",
			keyType:      keymanagerv1.KeyType_RSA_4096,
			signerOpts:   pssOpts(keymanagerv1.HashAlgorithm_SHA256),
			wantHashAlgo: vault.TransitHashAlgorithmSHA256,
			wantSigAlgo:  vault.TransitSignatureAlgorithmPSS,
		},
		{
			name:         "RSA-4096 SHA-384 PSS",
			keyType:      keymanagerv1.KeyType_RSA_4096,
			signerOpts:   pssOpts(keymanagerv1.HashAlgorithm_SHA384),
			wantHashAlgo: vault.TransitHashAlgorithmSHA384,
			wantSigAlgo:  vault.TransitSignatureAlgorithmPSS,
		},
		{
			name:         "RSA-4096 SHA-512 PSS",
			keyType:      keymanagerv1.KeyType_RSA_4096,
			signerOpts:   pssOpts(keymanagerv1.HashAlgorithm_SHA512),
			wantHashAlgo: vault.TransitHashAlgorithmSHA512,
			wantSigAlgo:  vault.TransitSignatureAlgorithmPSS,
		},
		{
			name:         "ML-DSA-44 uses no hash algorithm and no signature algorithm",
			keyType:      keymanagerv1.KeyType_ML_DSA_44,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_UNSPECIFIED_HASH_ALGORITHM),
			wantHashAlgo: vault.TransitHashAlgorithmNone,
			wantSigAlgo:  vault.TransitSignatureAlgorithmNone,
		},
		{
			name:         "ML-DSA-65 uses no hash algorithm and no signature algorithm",
			keyType:      keymanagerv1.KeyType_ML_DSA_65,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_UNSPECIFIED_HASH_ALGORITHM),
			wantHashAlgo: vault.TransitHashAlgorithmNone,
			wantSigAlgo:  vault.TransitSignatureAlgorithmNone,
		},
		{
			name:         "ML-DSA-87 uses no hash algorithm and no signature algorithm",
			keyType:      keymanagerv1.KeyType_ML_DSA_87,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_UNSPECIFIED_HASH_ALGORITHM),
			wantHashAlgo: vault.TransitHashAlgorithmNone,
			wantSigAlgo:  vault.TransitSignatureAlgorithmNone,
		},
		{
			name:         "ML-DSA rejects non-zero hash algorithm",
			keyType:      keymanagerv1.KeyType_ML_DSA_65,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_SHA256),
			expectErrMsg: "ML-DSA keys sign the full message; hash algorithm must not be set",
		},
		{
			name:         "ML-DSA rejects PSS options",
			keyType:      keymanagerv1.KeyType_ML_DSA_65,
			signerOpts:   pssOpts(keymanagerv1.HashAlgorithm_SHA256),
			expectErrMsg: "ML-DSA keys do not support PSS options",
		},
		{
			name:         "unspecified hash algorithm returns error",
			keyType:      keymanagerv1.KeyType_EC_P256,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_UNSPECIFIED_HASH_ALGORITHM),
			expectErrMsg: "hash algorithm is required",
		},
		{
			name:         "nil PSS options returns error",
			keyType:      keymanagerv1.KeyType_RSA_2048,
			signerOpts:   &keymanagerv1.SignDataRequest_PssOptions{PssOptions: nil},
			expectErrMsg: "PSS options are required",
		},
		{
			name:         "unsupported key type returns error",
			keyType:      keymanagerv1.KeyType_UNSPECIFIED_KEY_TYPE,
			signerOpts:   hashAlgo(keymanagerv1.HashAlgorithm_SHA256),
			expectErrMsg: "unsupported combination",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hashAlgo, sigAlgo, err := algosForKMS(tt.keyType, tt.signerOpts)
			if tt.expectErrMsg != "" {
				require.ErrorContains(t, err, tt.expectErrMsg)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantHashAlgo, hashAlgo)
			require.Equal(t, tt.wantSigAlgo, sigAlgo)
		})
	}
}

func TestMLDSAGenerateAndSign(t *testing.T) {
	type storedKey struct {
		keyType string
		priv    *mldsa.PrivateKey
	}

	for _, tt := range []struct {
		name            string
		keyType         keymanager.KeyType
		wantTransitType string
		wantParams      mldsa.Parameters
		rawPublicKey    bool
	}{
		{
			name:            "ML-DSA-44 with raw base64 public key (OpenBao Transit)",
			keyType:         keymanager.MLDSA44,
			wantTransitType: "mldsa-44",
			wantParams:      mldsa.MLDSA44(),
			rawPublicKey:    true,
		},
		{
			name:            "ML-DSA-65 with raw base64 public key (OpenBao Transit)",
			keyType:         keymanager.MLDSA65,
			wantTransitType: "mldsa-65",
			wantParams:      mldsa.MLDSA65(),
			rawPublicKey:    true,
		},
		{
			name:            "ML-DSA-87 with PEM PKIX public key",
			keyType:         keymanager.MLDSA87,
			wantTransitType: "mldsa-87",
			wantParams:      mldsa.MLDSA87(),
			rawPublicKey:    false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu             sync.Mutex
				keys           = make(map[string]storedKey)
				capturedSign   map[string]any
				capturedPath   string
				createdKeyType string
			)

			fakeServer := setupSuccessFakeVaultServer("transit")
			fakeServer.GetKeysResponse = []byte(`{"data":{"keys":[]}}`)

			fakeServer.CreateKeyReqHandler = func(int, []byte) func(http.ResponseWriter, *http.Request) {
				return func(w http.ResponseWriter, r *http.Request) {
					var reqBody map[string]any
					if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					reqType, _ := reqBody["type"].(string)
					var params mldsa.Parameters
					switch reqType {
					case "mldsa-44":
						params = mldsa.MLDSA44()
					case "mldsa-65":
						params = mldsa.MLDSA65()
					case "mldsa-87":
						params = mldsa.MLDSA87()
					default:
						http.Error(w, "unsupported key type: "+reqType, http.StatusBadRequest)
						return
					}
					sk, err := mldsa.GenerateKey(params)
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					id := r.PathValue("id")
					mu.Lock()
					createdKeyType = reqType
					keys[id] = storedKey{keyType: reqType, priv: sk}
					mu.Unlock()
					w.WriteHeader(http.StatusNoContent)
				}
			}

			fakeServer.GetKeyReqHandler = func(int, []byte) func(http.ResponseWriter, *http.Request) {
				return func(w http.ResponseWriter, r *http.Request) {
					id := r.PathValue("id")
					mu.Lock()
					sk, ok := keys[id]
					mu.Unlock()
					if !ok {
						http.Error(w, "not found", http.StatusNotFound)
						return
					}

					var pubStr string
					if tt.rawPublicKey {
						pubStr = base64.StdEncoding.EncodeToString(sk.priv.PublicKey().Bytes())
					} else {
						der, err := x509.MarshalPKIXPublicKey(sk.priv.PublicKey())
						if err != nil {
							http.Error(w, err.Error(), http.StatusInternalServerError)
							return
						}
						pubStr = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
					}

					resp := map[string]any{
						"data": map[string]any{
							"name":           id,
							"type":           sk.keyType,
							"latest_version": 1,
							"keys": map[string]any{
								"1": map[string]any{
									"creation_time": "2026-12-16T00:00:00Z",
									"public_key":    pubStr,
								},
							},
						},
					}
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(resp)
				}
			}

			fakeServer.SignDataReqHandler = func(int, []byte) func(http.ResponseWriter, *http.Request) {
				return func(w http.ResponseWriter, r *http.Request) {
					id := r.PathValue("id")
					var reqBody map[string]any
					if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					inputB64, _ := reqBody["input"].(string)
					msg, err := base64.StdEncoding.DecodeString(inputB64)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}

					mu.Lock()
					sk, ok := keys[id]
					capturedSign = reqBody
					capturedPath = r.URL.Path
					mu.Unlock()
					if !ok {
						http.Error(w, "not found", http.StatusNotFound)
						return
					}

					sig, err := sk.priv.Sign(nil, msg, crypto.Hash(0))
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					resp := map[string]any{
						"data": map[string]any{
							"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig),
						},
					}
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(resp)
				}
			}

			s, addr, err := fakeServer.NewTLSServer()
			require.NoError(t, err)
			s.Start()
			defer s.Close()

			p := New()
			v1 := new(keymanager.V1)
			plugintest.Load(t, builtin(p), v1,
				plugintest.Configure(getTestConfigureRequest(t, fmt.Sprintf("https://%v/", addr), createKeyIdentifierFile(t), testTokenAuthConfigTpl)),
				plugintest.CoreConfig(catalog.CoreConfig{
					TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
				}),
			)

			ctx := context.Background()
			key, err := v1.GenerateKey(ctx, "x509-CA-A", tt.keyType)
			require.NoError(t, err)
			require.Equal(t, tt.wantTransitType, createdKeyType)

			pub, ok := key.Public().(*mldsa.PublicKey)
			require.True(t, ok, "expected *mldsa.PublicKey, got %T", key.Public())
			require.Equal(t, tt.wantParams, pub.Parameters())

			gotKey, err := v1.GetKey(ctx, "x509-CA-A")
			require.NoError(t, err)
			require.True(t, pub.Equal(gotKey.Public()))

			msg := []byte("spiffe-x509-svid-tbs-payload")
			for _, opts := range []crypto.SignerOpts{crypto.Hash(0), &mldsa.Options{}} {
				sig, err := key.Sign(nil, msg, opts)
				require.NoError(t, err)
				require.NoError(t, mldsa.Verify(pub, msg, sig, nil))

				mu.Lock()
				require.Equal(t, false, capturedSign["prehashed"])
				_, hasMarshaling := capturedSign["marshaling_algorithm"]
				require.False(t, hasMarshaling)
				_, hasSigAlgo := capturedSign["signature_algorithm"]
				require.False(t, hasSigAlgo)
				require.Contains(t, capturedPath, "/v1/transit/sign/")
				require.NotContains(t, capturedPath, "/sha2-")
				mu.Unlock()
			}
		})
	}
}

func createKeyIdentifierFile(t *testing.T) string {
	tempDir := t.TempDir()
	tempFilePath := filepath.ToSlash(filepath.Join(tempDir, validServerIDFile))
	err := os.WriteFile(tempFilePath, []byte(validServerID), 0o600)
	if err != nil {
		t.Error(err)
	}

	return tempFilePath
}
