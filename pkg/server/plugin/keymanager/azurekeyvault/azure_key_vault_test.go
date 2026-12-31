package azurekeyvault

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/andres-erbsen/clock"
	"github.com/gofrs/uuid/v5"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	keymanagerv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/keymanager/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/server/plugin/keymanager"
	keymanagertest "github.com/spiffe/spire/pkg/server/plugin/keymanager/test"
	"github.com/spiffe/spire/test/plugintest"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/spiffe/spire/test/testkey"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

const (
	validServerID       = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	validServerIDFile   = "test-server-id"
	validKeyVaultURI    = "https://spire-server.vault.azure.net/"
	validTenantID       = "fake-tenant-id"
	validSubscriptionID = "fake-subscription-id"
	validAppID          = "fake-app-id"
	validAppSecret      = "fake-app-secret"
	trustDomain         = "test.example.org"
	keyName             = "fake-key-name"
	spireKeyID          = "spireKeyID"
	testTimeout         = 60 * time.Second
)

var (
	ctx           = context.Background()
	unixEpoch     = time.Unix(0, 0)
	refreshedDate = unixEpoch.Add(6 * time.Hour)
)

type pluginTest struct {
	plugin    *Plugin
	kmsClient *kmsClientFake
	logHook   *test.Hook
	clockHook *clock.Mock
}

func TestKeyManagerContract(t *testing.T) {
	create := func(t *testing.T) keymanager.KeyManager {
		c := clock.NewMock()
		kmsClient := newKMSClientFake(t, validKeyVaultURI, trustDomain, validServerID, c)
		p := newPlugin(
			func(azcore.TokenCredential, string) (cloudKeyManagementService, error) { return kmsClient, nil },
		)
		km := new(keymanager.V1)
		keyIdentifierFile := createKeyIdentifierFile(t)

		plugintest.Load(t, builtin(p), km,
			plugintest.CoreConfig(catalog.CoreConfig{
				TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
			}),
			plugintest.Configuref(`
			key_identifier_file = %q
			key_vault_uri = "https://spire-server.vault.azure.net/"
			use_msi=true
		`, keyIdentifierFile))
		return km
	}

	unsupportedSignatureAlgorithms := map[keymanager.KeyType][]x509.SignatureAlgorithm{
		keymanager.ECP256: {x509.ECDSAWithSHA384, x509.ECDSAWithSHA512},
		keymanager.ECP384: {x509.ECDSAWithSHA256, x509.ECDSAWithSHA512},
	}

	keymanagertest.Test(t, keymanagertest.Config{
		Create:                         create,
		UnsupportedSignatureAlgorithms: unsupportedSignatureAlgorithms,
	})
}

func TestConfigure(t *testing.T) {
	for _, tt := range []struct {
		name             string
		err              string
		code             codes.Code
		configureRequest *configv1.ConfigureRequest
		fakeEntries      []fakeKeyEntry
		listKeysErr      string
		getKeyErr        string
		getPublicKeyErr  string
	}{
		{
			name:             "pass with keys",
			configureRequest: configureRequestWithDefaults(t),
			fakeEntries: []fakeKeyEntry{
				makeFakeKeyEntry(t, "key-1", trustDomain, validServerID, azkeys.KeyTypeRSA, nil, new(2048)),
				makeFakeKeyEntry(t, "key-2", trustDomain, validServerID, azkeys.KeyTypeRSA, nil, new(4096)),
				makeFakeKeyEntry(t, "key-3", trustDomain, validServerID, azkeys.KeyTypeEC, new(azkeys.CurveNameP256), nil),
				makeFakeKeyEntry(t, "key-4", trustDomain, validServerID, azkeys.KeyTypeEC, new(azkeys.CurveNameP384), nil),
			},
		},
		{
			name:             "pass without keys",
			configureRequest: configureRequestWithDefaults(t),
		},
		{
			name:             "pass with identity file",
			configureRequest: configureRequestWithVars(KeyIdentifierValue, createKeyIdentifierFile(t), validKeyVaultURI, validTenantID, validSubscriptionID, validAppID, validAppSecret),
		},
		{
			name:             "pass with identity value",
			configureRequest: configureRequestWithVars(KeyIdentifierValue, "server-id", validKeyVaultURI, validTenantID, validSubscriptionID, validAppID, validAppSecret),
		},
		{
			name:             "missing key identifier file and key identifier value",
			configureRequest: configureRequestWithVars(KeyIdentifierFile, "", validKeyVaultURI, validTenantID, validSubscriptionID, validAppID, validAppSecret),
			err:              "configuration requires a key identifier file or a key identifier value",
			code:             codes.InvalidArgument,
		},
		{
			name:             "both key identifier file and key identifier value",
			configureRequest: configureRequestWithString(fmt.Sprintf(`{"access_key_id":"access_key_id","secret_access_key":"secret_access_key","region":"region","key_identifier_file":"key_identifier_file","key_identifier_value":"key_identifier_value","key_policy_file":"","key_vault_uri":"%s"}`, validKeyVaultURI)),
			err:              "configuration can't have a key identifier file and a key identifier value at the same time",
			code:             codes.InvalidArgument,
		},
		{
			name:             "key identifier value too long",
			configureRequest: configureRequestWithVars(KeyIdentifierValue, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", validKeyVaultURI, validTenantID, validSubscriptionID, validAppID, validAppSecret),
			err:              "Key identifier must not be longer than 256 characters",
			code:             codes.InvalidArgument,
		},
		{
			name:             "missing client authentication config",
			configureRequest: configureRequestWithVars(KeyIdentifierFile, createKeyIdentifierFile(t), validKeyVaultURI, "", "", "", ""),
		},
		{
			name:             "missing Key Vault URI",
			configureRequest: configureRequestWithVars(KeyIdentifierFile, createKeyIdentifierFile(t), "", validTenantID, validSubscriptionID, validAppID, validAppSecret),
			err:              "configuration is missing the Key Vault URI",
			code:             codes.InvalidArgument,
		},
		{
			name:             "missing tenant ID",
			configureRequest: configureRequestWithVars(KeyIdentifierFile, createKeyIdentifierFile(t), validKeyVaultURI, "", validSubscriptionID, validAppID, validAppSecret),
			err:              "invalid configuration, missing tenant id",
			code:             codes.InvalidArgument,
		},
		{
			name:             "missing subscription ID ",
			configureRequest: configureRequestWithVars(KeyIdentifierFile, createKeyIdentifierFile(t), validKeyVaultURI, validTenantID, "", validAppID, validAppSecret),
			err:              "invalid configuration, missing subscription id",
			code:             codes.InvalidArgument,
		},
		{
			name:             "missing key identifier file and key identifier value",
			configureRequest: configureRequestWithVars(KeyIdentifierFile, "", validKeyVaultURI, validTenantID, validSubscriptionID, validAppID, validAppSecret),
			err:              "configuration requires a key identifier file or a key identifier value",
			code:             codes.InvalidArgument,
		},
		{
			name:             "missing application ID",
			configureRequest: configureRequestWithVars(KeyIdentifierFile, createKeyIdentifierFile(t), validKeyVaultURI, validTenantID, validSubscriptionID, "", validAppSecret),
			err:              "invalid configuration, missing application id",
			code:             codes.InvalidArgument,
		},
		{
			name:             "missing application secret",
			configureRequest: configureRequestWithVars(KeyIdentifierFile, createKeyIdentifierFile(t), validKeyVaultURI, validTenantID, validSubscriptionID, validAppID, ""),
			err:              "invalid configuration, missing app secret",
			code:             codes.InvalidArgument,
		},

		{
			name:             "decode error",
			configureRequest: configureRequestWithString("{ malformed json }"),
			err:              "unable to decode configuration: 1:11: illegal char",
			code:             codes.InvalidArgument,
		},
		{
			name:             "list keys error",
			err:              "failed while listing keys: fake list keys error",
			code:             codes.Internal,
			configureRequest: configureRequestWithDefaults(t),
			listKeysErr:      "fake list keys error",
		},
		{
			name:             "get key error",
			err:              "failed to fetch key details: get key error",
			code:             codes.Internal,
			configureRequest: configureRequestWithDefaults(t),
			fakeEntries: []fakeKeyEntry{
				makeFakeKeyEntry(t, "key-1", trustDomain, validServerID, azkeys.KeyTypeRSA, nil, new(2048)),
			},
			getKeyErr: "get key error",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.kmsClient.setEntries(tt.fakeEntries)
			ts.kmsClient.setListKeysErr(tt.listKeysErr)
			ts.kmsClient.setGetKeyErr(tt.getKeyErr)
			ts.kmsClient.setGetPublicKeyErr(tt.getPublicKeyErr)

			// exercise
			_, err := ts.plugin.Configure(ctx, tt.configureRequest)

			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestGenerateKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	for _, tt := range []struct {
		name            string
		err             string
		code            codes.Code
		logs            []spiretest.LogEntry
		waitForDelete   bool
		fakeEntries     []fakeKeyEntry
		request         *keymanagerv1.GenerateKeyRequest
		createKeyErr    string
		getPublicKeyErr string
		deleteKeyErr    error
		updateKeyErr    string
		tenantID        string
		subscriptionID  string
		appID           string
		appSecret       string
		configureReq    *configv1.ConfigureRequest
	}{
		{
			name: "success: non existing key",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
		},
		{
			name: "success: non existing key with special characters",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   "bundle-acme-foo.bar+rsa",
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
		},
		{
			name: "success: EC 384",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P384,
			},
		},
		{
			name: "success: RSA 2048",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_2048,
			},
		},
		{
			name: "success: RSA 4096",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_4096,
			},
		},
		{
			name: "missing key id",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   "",
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			err:  "key id is required",
			code: codes.InvalidArgument,
		},
		{
			name: "missing key type",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_UNSPECIFIED_KEY_TYPE,
			},
			err:  "key type is required",
			code: codes.InvalidArgument,
		},
		{
			name:         "create key error",
			err:          "failed to create key: something went wrong",
			code:         codes.Internal,
			createKeyErr: "something went wrong",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.kmsClient.setEntries(tt.fakeEntries)
			ts.kmsClient.setCreateKeyErr(tt.createKeyErr)
			ts.kmsClient.setDeleteKeyErr(tt.deleteKeyErr)
			deleteSignal := make(chan error)
			ts.plugin.hooks.scheduleDeleteSignal = deleteSignal

			configureReq := tt.configureReq
			if configureReq == nil {
				configureReq = configureRequestWithDefaults(t)
			}
			_, err := ts.plugin.Configure(ctx, configureReq)
			require.NoError(t, err)

			ts.kmsClient.setGetPublicKeyErr(tt.getPublicKeyErr)

			// exercise
			resp, err := ts.plugin.GenerateKey(ctx, tt.request)
			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, resp)

			_, err = ts.plugin.GetPublicKey(ctx, &keymanagerv1.GetPublicKeyRequest{
				KeyId: tt.request.KeyId,
			})
			require.NoError(t, err)

			if !tt.waitForDelete {
				spiretest.AssertLogsContainEntries(t, ts.logHook.AllEntries(), tt.logs)
				return
			}

			select {
			case <-deleteSignal: //nolint:errcheck // Deletion errors are checked through the expected logs below.
				// The logs emitted by the deletion goroutine and those that
				// enqueue deletion can be intermixed, so we cannot depend
				// on the exact order of the logs, so we just assert that
				// the expected log lines are present somewhere.
				spiretest.AssertLogsContainEntries(t, ts.logHook.AllEntries(), tt.logs)
			case <-ctx.Done():
				t.Fail()
			}
		})
	}
}

func TestSignData(t *testing.T) {
	sum256 := sha256.Sum256(nil)
	sum384 := sha512.Sum384(nil)
	sum512 := sha512.Sum512(nil)

	for _, tt := range []struct {
		name               string
		request            *keymanagerv1.SignDataRequest
		generateKeyRequest *keymanagerv1.GenerateKeyRequest
		err                string
		code               codes.Code
		signDataError      string
	}{
		{
			name: "pass EC SHA256",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA256,
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
		},
		{
			name: "pass EC SHA384",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum384[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA384,
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P384,
			},
		},
		{
			name: "pass RSA 2048 SHA 256",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA256,
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_2048,
			},
		},
		{
			name: "pass RSA 2048 SHA 384",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum384[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA384,
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_2048,
			},
		},
		{
			name: "pass RSA 2048 SHA 512",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum512[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA512,
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_2048,
			},
		},
		{
			name: "pass RSA PSS 2048 SHA 256",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_PssOptions{
					PssOptions: &keymanagerv1.SignDataRequest_PSSOptions{
						HashAlgorithm: keymanagerv1.HashAlgorithm_SHA256,
						SaltLength:    256,
					},
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_2048,
			},
		},
		{
			name: "pass RSA PSS 2048 SHA 384",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum384[:],
				SignerOpts: &keymanagerv1.SignDataRequest_PssOptions{
					PssOptions: &keymanagerv1.SignDataRequest_PSSOptions{
						HashAlgorithm: keymanagerv1.HashAlgorithm_SHA384,
						SaltLength:    384,
					},
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_2048,
			},
		},
		{
			name: "pass RSA PSS 2048 SHA 512",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum512[:],
				SignerOpts: &keymanagerv1.SignDataRequest_PssOptions{
					PssOptions: &keymanagerv1.SignDataRequest_PSSOptions{
						HashAlgorithm: keymanagerv1.HashAlgorithm_SHA512,
						SaltLength:    512,
					},
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_2048,
			},
		},
		{
			name: "pass RSA 4096 SHA 256",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA256,
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_4096,
			},
		},
		{
			name: "pass RSA PSS 4096 SHA 256",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_PssOptions{
					PssOptions: &keymanagerv1.SignDataRequest_PSSOptions{
						HashAlgorithm: keymanagerv1.HashAlgorithm_SHA256,
						SaltLength:    256,
					},
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_4096,
			},
		},
		{
			name: "missing key id",
			request: &keymanagerv1.SignDataRequest{
				KeyId: "",
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA256,
				},
			},
			err:  "key id is required",
			code: codes.InvalidArgument,
		},
		{
			name: "missing key signer opts",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum256[:],
			},
			err:  "signer opts is required",
			code: codes.InvalidArgument,
		},
		{
			name: "missing hash algorithm",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_UNSPECIFIED_HASH_ALGORITHM,
				},
			},
			err:  "hash algorithm is required",
			code: codes.InvalidArgument,
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
		},
		{
			name: "unsupported combination",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum512[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA512,
				},
			},
			err:  "unsupported combination of key type: EC_P256 and hashing algorithm: SHA512",
			code: codes.InvalidArgument,
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
		},
		{
			name: "non existing key",
			request: &keymanagerv1.SignDataRequest{
				KeyId: "does_not_exists",
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA256,
				},
			},
			err:  "key \"does_not_exists\" not found",
			code: codes.NotFound,
		},
		{
			name: "pss options nil",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_PssOptions{
					PssOptions: nil,
				},
			},
			err:  "PSS options are required",
			code: codes.InvalidArgument,
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_RSA_2048,
			},
		},
		{
			name:          "sign error",
			err:           "failed to sign: sign error",
			code:          codes.Internal,
			signDataError: "sign error",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA256,
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.kmsClient.setSignDataErr(tt.signDataError)
			_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
			require.NoError(t, err)
			if tt.generateKeyRequest != nil {
				_, err := ts.plugin.GenerateKey(ctx, tt.generateKeyRequest)
				require.NoError(t, err)
			}

			// exercise
			resp, err := ts.plugin.SignData(ctx, tt.request)
			spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
			if tt.code != codes.OK {
				return
			}
			require.NotNil(t, resp)
		})
	}
}

func TestGetPublicKey(t *testing.T) {
	for _, tt := range []struct {
		name           string
		err            string
		code           codes.Code
		generatedKeyID string
		queriedKeyID   string
	}{
		{
			name:           "existing key",
			generatedKeyID: spireKeyID,
			queriedKeyID:   spireKeyID,
		},
		{
			name:           "existing key with special characters",
			generatedKeyID: "bundle-acme-foo.bar+rsa",
			queriedKeyID:   "bundle-acme-foo.bar+rsa",
		},
		{
			name:           "non existing key",
			err:            "key \"some-other-id\" not found",
			code:           codes.NotFound,
			generatedKeyID: "some-id",
			queriedKeyID:   "some-other-id",
		},
		{
			name:           "missing key id",
			err:            "key id is required",
			code:           codes.InvalidArgument,
			generatedKeyID: "some-id",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)

			_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
			require.NoError(t, err)

			_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
				KeyId:   tt.generatedKeyID,
				KeyType: keymanagerv1.KeyType_RSA_4096,
			})
			require.NoError(t, err)

			// exercise
			resp, err := ts.plugin.GetPublicKey(ctx, &keymanagerv1.GetPublicKeyRequest{
				KeyId: tt.queriedKeyID,
			})
			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				return
			}
			require.NotNil(t, resp)
			require.NoError(t, err)
		})
	}
}

func TestGenerateKeyName(t *testing.T) {
	p := New()
	for _, tt := range []struct {
		name             string
		spireKeyID       string
		wantSuffix       string
		spireKeyIDInName bool
	}{
		{
			name:             "CA key id is kept as is",
			spireKeyID:       "x509-CA-A",
			wantSuffix:       "-x509-CA-A",
			spireKeyIDInName: true,
		},
		{
			name:             "JWT key id is kept as is",
			spireKeyID:       "JWT-Signer-B",
			wantSuffix:       "-JWT-Signer-B",
			spireKeyIDInName: true,
		},
		{
			name:       "ACME RSA key id has invalid characters replaced",
			spireKeyID: "bundle-acme-foo.bar+rsa",
			wantSuffix: "-bundle-acme-foo-bar-rsa",
		},
		{
			name:       "ACME EC key id has invalid characters replaced",
			spireKeyID: "bundle-acme-spire.example.org",
			wantSuffix: "-bundle-acme-spire-example-org",
		},
		{
			name:       "ACME account key id has invalid characters replaced",
			spireKeyID: "bundle-acme-acme_account+key",
			wantSuffix: "-bundle-acme-acme-account-key",
		},
		{
			name:       "ACME challenge token key id has invalid characters replaced",
			spireKeyID: "bundle-acme-spire.example.org+token",
			wantSuffix: "-bundle-acme-spire-example-org-token",
		},
		{
			name:       "long key id is truncated",
			spireKeyID: "bundle-acme-" + strings.Repeat("a", 120) + ".example.org",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			keyName, spireKeyIDInName, err := p.generateKeyName(tt.spireKeyID)
			require.NoError(t, err)
			require.Equal(t, tt.spireKeyIDInName, spireKeyIDInName)
			require.True(t, isValidKeyName(keyName), "invalid key name %q", keyName)
			require.True(t, strings.HasPrefix(keyName, keyNamePrefix+"-"))
			if tt.wantSuffix != "" {
				require.True(t, strings.HasSuffix(keyName, tt.wantSuffix), "key name %q does not end with %q", keyName, tt.wantSuffix)
			}
			if spireKeyIDInName {
				gotID, ok := spireKeyIDFromKeyName(keyName)
				require.True(t, ok)
				require.Equal(t, tt.spireKeyID, gotID)
			}
		})
	}
}

func TestGenerateKeyTooLongForTag(t *testing.T) {
	ts := setupTest(t)
	_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
	require.NoError(t, err)

	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   "bundle-acme-" + strings.Repeat("a", maxTagValueLength),
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, "is longer than 256 characters")
}

func TestSpireKeyIDFromKey(t *testing.T) {
	kid := func(name string) *azkeys.ID {
		return new(azkeys.ID(validKeyVaultURI + path.Join("keys", name, "version")))
	}
	uuidPart := getUUID(t)

	for _, tt := range []struct {
		name   string
		key    *azkeys.KeyProperties
		wantID string
		wantOK bool
	}{
		{
			name:   "from key name",
			key:    &azkeys.KeyProperties{KID: kid(keyNamePrefix + "-" + uuidPart + "-x509-CA-A")},
			wantID: "x509-CA-A",
			wantOK: true,
		},
		{
			name: "tag takes precedence over key name",
			key: &azkeys.KeyProperties{
				KID:  kid(keyNamePrefix + "-" + uuidPart + "-bundle-acme-foo-bar-rsa"),
				Tags: map[string]*string{tagNameSPIREKeyID: new("bundle-acme-foo.bar+rsa")},
			},
			wantID: "bundle-acme-foo.bar+rsa",
			wantOK: true,
		},
		{
			name: "empty tag falls back to key name",
			key: &azkeys.KeyProperties{
				KID:  kid(keyNamePrefix + "-" + uuidPart + "-x509-CA-A"),
				Tags: map[string]*string{tagNameSPIREKeyID: new("")},
			},
			wantID: "x509-CA-A",
			wantOK: true,
		},
		{
			name: "no tag and no key id",
			key:  &azkeys.KeyProperties{},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			gotID, ok := spireKeyIDFromKey(tt.key)
			require.Equal(t, tt.wantOK, ok)
			require.Equal(t, tt.wantID, gotID)
		})
	}
}

// TestACMEKeySurvivesRestart checks that a key whose SPIRE key ID can't be
// used in a Key Vault key name is found again by a new plugin instance, as
// happens when the server restarts.
func TestACMEKeySurvivesRestart(t *testing.T) {
	const acmeKeyID = "bundle-acme-spire.example.org+rsa"

	c := clock.NewMock()
	kmsClient := newKMSClientFake(t, validKeyVaultURI, trustDomain, validServerID, c)
	configureReq := configureRequestWithDefaults(t)

	loadPlugin := func() *keymanager.V1 {
		p := newPlugin(
			func(azcore.TokenCredential, string) (cloudKeyManagementService, error) { return kmsClient, nil },
		)
		// Set the clock before loading, since Configure starts the
		// background tasks that use it.
		p.hooks.clk = c
		km := new(keymanager.V1)
		plugintest.Load(t, builtin(p), km, plugintest.CoreConfig(catalog.CoreConfig{
			TrustDomain: spiffeid.RequireTrustDomainFromString(trustDomain),
		}), plugintest.Configure(configureReq.Configuration))
		return km
	}

	km := loadPlugin()
	generated, err := km.GenerateKey(ctx, acmeKeyID, keymanager.RSA2048)
	require.NoError(t, err)

	entries := kmsClient.store.fetchKeyEntries()
	require.Len(t, entries, 1)
	keyName := entries[0].KeyBundle.Key.KID.Name()
	require.True(t, isValidKeyName(keyName), "invalid key name %q", keyName)
	require.Equal(t, acmeKeyID, *entries[0].KeyBundle.Tags[tagNameSPIREKeyID])

	// A new plugin instance only knows about the key through Key Vault.
	restarted := loadPlugin()
	key, err := restarted.GetKey(ctx, acmeKeyID)
	require.NoError(t, err)
	require.Equal(t, acmeKeyID, key.ID())
	require.Equal(t, generated.Public(), key.Public())

	digest := sha256.Sum256([]byte("hello"))
	signature, err := key.Sign(nil, digest[:], crypto.SHA256)
	require.NoError(t, err)
	require.NoError(t, rsa.VerifyPKCS1v15(key.Public().(*rsa.PublicKey), crypto.SHA256, digest[:], signature))
}

func TestGetPublicKeys(t *testing.T) {
	for _, tt := range []struct {
		name            string
		err             string
		generatedKeyIds []string
	}{
		{
			name:            "existing key",
			generatedKeyIds: []string{"key-1", "key-2", "key-3"},
		},
		{
			name: "non existing keys",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)

			_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
			require.NoError(t, err)

			// Generate the keys
			for _, keyID := range tt.generatedKeyIds {
				_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
					KeyId:   keyID,
					KeyType: keymanagerv1.KeyType_RSA_4096,
				})
				require.NoError(t, err)
			}

			// exercise
			resp, err := ts.plugin.GetPublicKeys(ctx, &keymanagerv1.GetPublicKeysRequest{})

			if tt.err != "" {
				require.Error(t, err)
				require.Equal(t, err.Error(), tt.err)
				return
			}

			require.NotNil(t, resp)
			require.NoError(t, err)
			require.Len(t, resp.PublicKeys, len(tt.generatedKeyIds))
		})
	}
}

func TestRefreshKeys(t *testing.T) {
	entry1 := makeFakeKeyEntry(t, keyNamePrefix+"-"+getUUID(t)+"-spireKey1", trustDomain, validServerID, azkeys.KeyTypeRSA, nil, new(4096))
	entry2 := makeFakeKeyEntry(t, keyNamePrefix+"-"+getUUID(t)+"-spireKey2", trustDomain, "another-server-id", azkeys.KeyTypeRSA, nil, new(4096))
	entry3 := makeFakeKeyEntry(t, keyNamePrefix+"-"+getUUID(t)+"-spireKey3", "another-td", validServerID, azkeys.KeyTypeRSA, nil, new(4096))
	entry4 := makeFakeKeyEntry(t, keyNamePrefix+"-"+getUUID(t)+"-spireKey4", "another-td", "another-server-id", azkeys.KeyTypeRSA, nil, new(4096))

	for _, tt := range []struct {
		name             string
		configureRequest *configv1.ConfigureRequest
		err              string
		fakeEntries      []fakeKeyEntry
		updateKeyErr     string
	}{
		{
			name:             "refresh keys error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "update failure",
			updateKeyErr:     "update failure",
			fakeEntries: []fakeKeyEntry{
				makeFakeKeyEntry(t, keyName, trustDomain, validServerID, azkeys.KeyTypeRSA, nil, new(4096)),
			},
		},
		{
			name:             "refresh keys succeeds",
			configureRequest: configureRequestWithDefaults(t),
			fakeEntries: []fakeKeyEntry{
				entry1,
				entry2,
				entry3,
				entry4,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.kmsClient.setEntries(tt.fakeEntries)
			ts.kmsClient.setUpdateKeyErr(tt.updateKeyErr)
			refreshKeysSignal := make(chan error)
			ts.plugin.hooks.refreshKeysSignal = refreshKeysSignal

			// exercise
			_, err := ts.plugin.Configure(ctx, tt.configureRequest)
			require.NoError(t, err)

			// wait for refresh keys task to be initialized
			err = waitForSignal(t, refreshKeysSignal)
			require.NoError(t, err)
			// move the clock forward so the task is run
			ts.clockHook.Add(6 * time.Hour)
			// wait for refresh keys to be run
			err = waitForSignal(t, refreshKeysSignal)

			// assert
			if tt.updateKeyErr != "" {
				require.Error(t, err)
				require.Equal(t, tt.err, err.Error())
				return
			}

			require.NoError(t, err)
			keyEntries := ts.kmsClient.store.fakeKeys
			require.Len(t, keyEntries, len(tt.fakeEntries))

			for _, keyEntry := range keyEntries {
				tags := keyEntry.KeyBundle.Tags
				// Assert that keys belonging to the server are refreshed
				if *tags[tagNameServerTrustDomain] == trustDomain && *tags[tagNameServerID] == validServerID {
					require.Equal(t, keyEntry.KeyBundle.Attributes.Updated, &refreshedDate, keyEntry.KeyBundle.Key.KID.Name())
				} else {
					// Assert that keys not belonging to the server are not refreshed
					require.Equal(t, keyEntry.KeyBundle.Attributes.Updated, &unixEpoch, keyEntry.KeyBundle.Key.KID.Name())
				}
			}
		})
	}
}

func TestDisposeKeys(t *testing.T) {
	entry1 := makeFakeKeyEntry(t, keyName+"-1", trustDomain, "", azkeys.KeyTypeRSA, nil, new(4096))
	entry2 := makeFakeKeyEntry(t, keyName+"-2", trustDomain, validServerID, azkeys.KeyTypeRSA, nil, new(2048))
	entry3 := makeFakeKeyEntry(t, keyName+"-3", trustDomain, "another_server_id", azkeys.KeyTypeEC, new(azkeys.CurveNameP384), nil)
	entry4 := makeFakeKeyEntry(t, keyName+"-4", "another-trust-domain", validServerID, azkeys.KeyTypeRSA, nil, new(4096))
	entry5 := makeFakeKeyEntry(t, keyName+"-5", "another-trust-domain", "another_server_id", azkeys.KeyTypeEC, new(azkeys.CurveNameP256), nil)
	entry6 := makeFakeKeyEntry(t, keyName+"-6", trustDomain, "another_server_id", azkeys.KeyTypeEC, new(azkeys.CurveNameP384), nil)
	entry7 := makeFakeKeyEntry(t, keyName+"-7", trustDomain, "another_server_id", azkeys.KeyTypeEC, new(azkeys.CurveNameP256), nil)
	entry8 := makeFakeKeyEntry(t, keyName+"-8", trustDomain, "another_server_id", azkeys.KeyTypeEC, new(azkeys.CurveNameP384), nil)
	entry9 := makeFakeKeyEntry(t, keyName+"-9", "some-other-trust-domain", "another_server_id", azkeys.KeyTypeEC, new(azkeys.CurveNameP384), nil)
	for _, tt := range []struct {
		name             string
		configureRequest *configv1.ConfigureRequest
		err              string
		fakeEntries      []fakeKeyEntry
		expectedEntries  []fakeKeyEntry
		listKeysErr      string
		describeKeyErr   string
	}{
		{
			name:             "dispose keys succeeds",
			configureRequest: configureRequestWithDefaults(t),
			fakeEntries: []fakeKeyEntry{
				entry1,
				entry2,
				entry3,
				entry4,
				entry5,
				entry6,
				entry7,
				entry8,
				entry9,
			},
			expectedEntries: []fakeKeyEntry{
				{
					KeyBundle: entry2.KeyBundle,
				},
				{
					KeyBundle: entry4.KeyBundle,
				},
				{
					KeyBundle: entry5.KeyBundle,
				},
				{
					KeyBundle: entry9.KeyBundle,
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.kmsClient.setEntries(tt.fakeEntries)
			ts.kmsClient.setListKeysErr(tt.listKeysErr)
			ts.kmsClient.setGetKeyErr(tt.describeKeyErr)
			ts.kmsClient.setListKeysErr(tt.listKeysErr)
			scheduleDeleteSignal := make(chan error)
			disposeKeysSignal := make(chan error)

			ts.plugin.hooks.disposeKeysSignal = disposeKeysSignal
			ts.plugin.hooks.scheduleDeleteSignal = scheduleDeleteSignal

			// exercise
			_, err := ts.plugin.Configure(ctx, tt.configureRequest)
			require.NoError(t, err)

			// Wait for dispose disposeCryptoKeysTask to be initialized.
			err = waitForSignal(t, disposeKeysSignal)
			require.NoError(t, err)

			// Move the clock to start the task
			ts.clockHook.Add(maxStaleDuration)
			ts.clockHook.Add(1 * time.Second)
			err = waitForSignal(t, disposeKeysSignal)
			require.NoError(t, err)
			// Wait till all the keys we expect to be deleted are deleted
			// Wait for the 1st key to be deleted
			err = waitForSignal(t, scheduleDeleteSignal)
			require.NoError(t, err)
			// Wait for the 2nd key to be deleted
			err = waitForSignal(t, scheduleDeleteSignal)
			require.NoError(t, err)
			// Wait for the 3rd key to be deleted
			err = waitForSignal(t, scheduleDeleteSignal)
			require.NoError(t, err)
			// Wait for the 4th key to be deleted
			err = waitForSignal(t, scheduleDeleteSignal)
			require.NoError(t, err)
			// Wait for the 5th key to be deleted
			err = waitForSignal(t, scheduleDeleteSignal)
			require.NoError(t, err)

			// assert
			storedKeys := ts.kmsClient.store.fakeKeys
			require.Len(t, storedKeys, len(tt.expectedEntries))
			for _, expected := range tt.expectedEntries {
				_, ok := storedKeys[expected.KeyBundle.Key.KID.Name()]
				require.True(t, ok, "Expected key was not present on end result: %q", expected.KeyBundle.Key.KID.Name())
			}
		})
	}
}

func TestKeyVaultKeyToRawKey(t *testing.T) {
	ec256Key := testkey.NewEC256(t)
	ec384Key := testkey.NewEC384(t)
	rsa2048Key := testkey.NewRSA2048(t)
	rsa4096Key := testkey.NewRSA4096(t)

	keyOps := getKeyOperations()
	const fakeKID = "https://fake.vault.azure.net/keys/fake-key/version1"

	for _, tt := range []struct {
		name      string
		jwk       *azkeys.JSONWebKey
		assertKey func(t *testing.T, got any)
		expectErr string
	}{
		{
			name: "EC P-256",
			jwk:  toECKey(ec256Key.Public(), fakeKID, azkeys.CurveNameP256, keyOps),
			assertKey: func(t *testing.T, got any) {
				pub, ok := got.(*ecdsa.PublicKey)
				require.True(t, ok, "expected *ecdsa.PublicKey")
				require.Equal(t, ec256Key.Public(), pub)
			},
		},
		{
			name: "EC P-384",
			jwk:  toECKey(ec384Key.Public(), fakeKID, azkeys.CurveNameP384, keyOps),
			assertKey: func(t *testing.T, got any) {
				pub, ok := got.(*ecdsa.PublicKey)
				require.True(t, ok, "expected *ecdsa.PublicKey")
				require.Equal(t, ec384Key.Public(), pub)
			},
		},
		{
			name: "RSA 2048",
			jwk:  toRSAKey(rsa2048Key.Public(), fakeKID, keyOps),
			assertKey: func(t *testing.T, got any) {
				pub, ok := got.(*rsa.PublicKey)
				require.True(t, ok, "expected *rsa.PublicKey")
				require.Equal(t, rsa2048Key.Public(), pub)
			},
		},
		{
			name: "RSA 4096",
			jwk:  toRSAKey(rsa4096Key.Public(), fakeKID, keyOps),
			assertKey: func(t *testing.T, got any) {
				pub, ok := got.(*rsa.PublicKey)
				require.True(t, ok, "expected *rsa.PublicKey")
				require.Equal(t, rsa4096Key.Public(), pub)
			},
		},
		{
			name: "EC-HSM P-256 normalized to EC",
			jwk: func() *azkeys.JSONWebKey {
				k := toECKey(ec256Key.Public(), fakeKID, azkeys.CurveNameP256, keyOps)
				k.Kty = new(azkeys.KeyTypeECHSM)
				return k
			}(),
			assertKey: func(t *testing.T, got any) {
				pub, ok := got.(*ecdsa.PublicKey)
				require.True(t, ok, "expected *ecdsa.PublicKey")
				require.Equal(t, ec256Key.Public(), pub)
			},
		},
		{
			name: "RSA-HSM normalized to RSA",
			jwk: func() *azkeys.JSONWebKey {
				k := toRSAKey(rsa2048Key.Public(), fakeKID, keyOps)
				k.Kty = new(azkeys.KeyTypeRSAHSM)
				return k
			}(),
			assertKey: func(t *testing.T, got any) {
				pub, ok := got.(*rsa.PublicKey)
				require.True(t, ok, "expected *rsa.PublicKey")
				require.Equal(t, rsa2048Key.Public(), pub)
			},
		},
		{
			name:      "nil Kty returns error",
			jwk:       &azkeys.JSONWebKey{Kty: nil},
			expectErr: "key type is missing",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			originalKty := tt.jwk.Kty

			got, err := keyVaultKeyToRawKey(tt.jwk)

			if tt.expectErr != "" {
				require.ErrorContains(t, err, tt.expectErr)
				return
			}
			require.NoError(t, err)
			tt.assertKey(t, got)

			// Ensure the original struct was not mutated
			require.Equal(t, originalKty, tt.jwk.Kty, "original JSONWebKey.Kty must not be modified")
		})
	}
}

func TestKeyTypeFromKeySpec(t *testing.T) {
	keyOps := getKeyOperations()
	const fakeKID = "https://fake.vault.azure.net/keys/fake-key/version1"

	makeRSABundle := func(kty azkeys.KeyType, keySize int) azkeys.KeyBundle {
		return azkeys.KeyBundle{Key: &azkeys.JSONWebKey{
			Kty:    new(kty),
			N:      make([]byte, keySize/8),
			E:      []byte{1, 0, 1},
			KID:    new(azkeys.ID(fakeKID)),
			KeyOps: keyOps,
		}}
	}

	makeECBundle := func(kty azkeys.KeyType, crv azkeys.CurveName) azkeys.KeyBundle {
		return azkeys.KeyBundle{Key: &azkeys.JSONWebKey{
			Kty:    new(kty),
			Crv:    new(crv),
			KID:    new(azkeys.ID(fakeKID)),
			KeyOps: keyOps,
		}}
	}

	for _, tt := range []struct {
		name        string
		bundle      azkeys.KeyBundle
		expectType  keymanagerv1.KeyType
		expectFound bool
	}{
		{
			name:        "RSA 2048",
			bundle:      makeRSABundle(azkeys.KeyTypeRSA, 2048),
			expectType:  keymanagerv1.KeyType_RSA_2048,
			expectFound: true,
		},
		{
			name:        "RSA 4096",
			bundle:      makeRSABundle(azkeys.KeyTypeRSA, 4096),
			expectType:  keymanagerv1.KeyType_RSA_4096,
			expectFound: true,
		},
		{
			name:        "RSA-HSM 2048",
			bundle:      makeRSABundle(azkeys.KeyTypeRSAHSM, 2048),
			expectType:  keymanagerv1.KeyType_RSA_2048,
			expectFound: true,
		},
		{
			name:        "RSA-HSM 4096",
			bundle:      makeRSABundle(azkeys.KeyTypeRSAHSM, 4096),
			expectType:  keymanagerv1.KeyType_RSA_4096,
			expectFound: true,
		},
		{
			name:        "EC P-256",
			bundle:      makeECBundle(azkeys.KeyTypeEC, azkeys.CurveNameP256),
			expectType:  keymanagerv1.KeyType_EC_P256,
			expectFound: true,
		},
		{
			name:        "EC P-384",
			bundle:      makeECBundle(azkeys.KeyTypeEC, azkeys.CurveNameP384),
			expectType:  keymanagerv1.KeyType_EC_P384,
			expectFound: true,
		},
		{
			name:        "EC-HSM P-256",
			bundle:      makeECBundle(azkeys.KeyTypeECHSM, azkeys.CurveNameP256),
			expectType:  keymanagerv1.KeyType_EC_P256,
			expectFound: true,
		},
		{
			name:        "EC-HSM P-384",
			bundle:      makeECBundle(azkeys.KeyTypeECHSM, azkeys.CurveNameP384),
			expectType:  keymanagerv1.KeyType_EC_P384,
			expectFound: true,
		},
		{
			name:        "unsupported RSA key size",
			bundle:      makeRSABundle(azkeys.KeyTypeRSA, 1024),
			expectType:  keymanagerv1.KeyType_UNSPECIFIED_KEY_TYPE,
			expectFound: false,
		},
		{
			name:        "unsupported EC curve",
			bundle:      makeECBundle(azkeys.KeyTypeEC, azkeys.CurveNameP521),
			expectType:  keymanagerv1.KeyType_UNSPECIFIED_KEY_TYPE,
			expectFound: false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := keyTypeFromKeySpec(tt.bundle)
			require.Equal(t, tt.expectFound, ok)
			require.Equal(t, tt.expectType, got)
		})
	}
}

func setupTest(t *testing.T) *pluginTest {
	log, logHook := test.NewNullLogger()
	log.Level = logrus.DebugLevel

	c := clock.NewMock()
	kmsClient := newKMSClientFake(t, validKeyVaultURI, trustDomain, validServerID, c)
	p := newPlugin(
		func(azcore.TokenCredential, string) (cloudKeyManagementService, error) { return kmsClient, nil },
	)
	km := new(keymanager.V1)
	plugintest.Load(t, builtin(p), km, plugintest.Log(log))

	p.hooks.clk = c

	return &pluginTest{
		plugin:    p,
		kmsClient: kmsClient,
		logHook:   logHook,
		clockHook: c,
	}
}

func configureRequestWithDefaults(t *testing.T) *configv1.ConfigureRequest {
	return &configv1.ConfigureRequest{
		Configuration:     serializedConfiguration(KeyIdentifierFile, createKeyIdentifierFile(t), validKeyVaultURI, validTenantID, validSubscriptionID, validAppID, validAppSecret),
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: trustDomain},
	}
}

func getUUID(t *testing.T) string {
	uuid, err := uuid.NewV4()
	require.NoError(t, err)
	return uuid.String()
}

type KeyIdentifierConfigName string

const (
	KeyIdentifierFile  KeyIdentifierConfigName = "key_identifier_file"
	KeyIdentifierValue KeyIdentifierConfigName = "key_identifier_value"
)

func serializedConfiguration(keyIdentifierConfigName KeyIdentifierConfigName, keyIdentifierConfigValue, keyVaultURI, tenantID, subscriptionID, appID, appSecret string) string {
	return fmt.Sprintf(`{
		"%s":"%s",
		"key_vault_uri":"%s",
		"tenant_id":"%s",
		"subscription_id":"%s",
		"app_id":"%s",
		"app_secret":"%s",
		}`,
		keyIdentifierConfigName,
		keyIdentifierConfigValue,
		keyVaultURI,
		tenantID,
		subscriptionID,
		appID,
		appSecret)
}

func configureRequestWithVars(keyIdentifierConfigName KeyIdentifierConfigName, keyIdentifierConfigValue, keyVaultURI, tenantID, subscriptionID, appID, appSecret string) *configv1.ConfigureRequest {
	return &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: trustDomain},
		Configuration:     serializedConfiguration(keyIdentifierConfigName, keyIdentifierConfigValue, keyVaultURI, tenantID, subscriptionID, appID, appSecret),
	}
}

func configureRequestWithString(config string) *configv1.ConfigureRequest {
	return &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: trustDomain},
		Configuration:     config,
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

func makeFakeKeyEntry(t *testing.T, keyName, trustDomain, serverID string, keyType azkeys.KeyType, curveName *azkeys.CurveName, rsaKeySize *int) fakeKeyEntry {
	var publicKey *azkeys.JSONWebKey
	var privateKey crypto.Signer
	keyOperations := getKeyOperations()
	kmsKeyID := validKeyVaultURI + path.Join("keys", fmt.Sprintf("%s-%s-%s", keyNamePrefix, fmt.Sprintf("%s-%s", getUUID(t), keyName), spireKeyID))
	switch {
	case keyType == azkeys.KeyTypeEC && *curveName == azkeys.CurveNameP256:
		privateKey = testkey.NewEC256(t)
		publicKey = toECKey(privateKey.Public(), kmsKeyID, *curveName, keyOperations)
	case keyType == azkeys.KeyTypeEC && *curveName == azkeys.CurveNameP384:
		privateKey = testkey.NewEC384(t)
		publicKey = toECKey(privateKey.Public(), kmsKeyID, *curveName, keyOperations)
	case keyType == azkeys.KeyTypeRSA && *rsaKeySize == 2048:
		privateKey = testkey.NewRSA2048(t)
		publicKey = toRSAKey(privateKey.Public(), kmsKeyID, keyOperations)
	case keyType == azkeys.KeyTypeRSA && *rsaKeySize == 4096:
		privateKey = testkey.NewRSA4096(t)
		publicKey = toRSAKey(privateKey.Public(), kmsKeyID, keyOperations)
	default:
		return fakeKeyEntry{}
	}

	keyAttr := &azkeys.KeyAttributes{
		Enabled: new(true),
		Created: &unixEpoch,
		Updated: &unixEpoch,
	}

	tags := make(map[string]*string)
	tags[tagNameServerTrustDomain] = new(trustDomain)
	tags[tagNameServerID] = new(serverID)
	keyBundle := &azkeys.KeyBundle{
		Attributes: keyAttr,
		Key:        publicKey,
		Tags:       tags,
	}

	keyEntry := fakeKeyEntry{
		KeyBundle:  *keyBundle,
		PrivateKey: privateKey,
	}

	return keyEntry
}

func waitForSignal(t *testing.T, ch chan error) error {
	select {
	case err := <-ch:
		return err
	case <-time.After(testTimeout):
		t.Fail()
	}
	return nil
}
