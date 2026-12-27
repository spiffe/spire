package awskms

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	rgtatypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"
	"github.com/aws/smithy-go"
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
	// Defaults used for testing
	validAccessKeyID     = "AKIAIOSFODNN7EXAMPLE"
	validSecretAccessKey = "secret"
	validRegion          = "us-west-2"
	validServerIDFile    = "server_id_test"
	validPolicyFile      = "custom_policy_file.json"
	validServerID        = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	keyID                = "abcd-fghi"
	KeyArn               = "arn:aws:kms:region:1234:key/abcd-fghi"
	aliasName            = "alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/spireKeyID"
	spireKeyID           = "spireKeyID"
	testTimeout          = 60 * time.Second
)

var (
	ctx             = context.Background()
	isWindows       = runtime.GOOS == "windows"
	unixEpoch       = time.Unix(0, 0)
	refreshedDate   = unixEpoch.Add(6 * time.Hour)
	customPolicy    = `{custom_policy}`
	roleBasedPolicy = `
{
	"Version": "2012-10-17",
	"Statement": [
		{
			"Sid": "Allow full access to the SPIRE Server role",
			"Effect": "Allow",
			"Principal": {
				"AWS": "arn:aws:iam::example-account-id:role/example-assumed-role-name"
			},
			"Action": "kms:*",
			"Resource": "*"
		},
		{
			"Sid": "Allow KMS console to display the key and policy",
			"Effect": "Allow",
			"Principal": {
			    "AWS": "arn:aws:iam::example-account-id:root"
			},
			"Action": [
				"kms:Describe*",
				"kms:List*",
				"kms:Get*"
			],
			"Resource": "*"
		}
	]
}`
)

func TestKeyManagerContract(t *testing.T) {
	create := func(t *testing.T) keymanager.KeyManager {
		dir := spiretest.TempDir(t)
		c := clock.NewMock()
		fakeKMSClient := newKMSClientFake(t, c)
		fakeSTSClient := newSTSClientFake()
		fakeTaggingClient := newTaggingClientFake()
		p := newPlugin(
			func(aws.Config) (kmsClient, error) { return fakeKMSClient, nil },
			func(aws.Config) (taggingClient, error) { return fakeTaggingClient, nil },
			func(aws.Config) (stsClient, error) { return fakeSTSClient, nil },
		)
		km := new(keymanager.V1)
		keyIdentifierFile := filepath.Join(dir, "metadata")
		if isWindows {
			keyIdentifierFile = filepath.ToSlash(keyIdentifierFile)
		}
		plugintest.Load(t, builtin(p), km, plugintest.CoreConfig(catalog.CoreConfig{
			TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
		}),
			plugintest.Configuref(`
			region = "fake-region"
			key_identifier_file = %q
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
		SupportsMLDSA:                  true,
	})
}

type pluginTest struct {
	plugin            *Plugin
	fakeKMSClient     *kmsClientFake
	fakeSTSClient     *stsClientFake
	fakeTaggingClient *taggingClientFake
	logHook           *test.Hook
	clockHook         *clock.Mock
}

func setupTest(t *testing.T) *pluginTest {
	log, logHook := test.NewNullLogger()
	log.Level = logrus.DebugLevel

	c := clock.NewMock()
	fakeKMSClient := newKMSClientFake(t, c)
	fakeSTSClient := newSTSClientFake()
	fakeTaggingClient := newTaggingClientFake()
	p := newPlugin(
		func(aws.Config) (kmsClient, error) { return fakeKMSClient, nil },
		func(aws.Config) (taggingClient, error) { return fakeTaggingClient, nil },
		func(aws.Config) (stsClient, error) { return fakeSTSClient, nil },
	)
	km := new(keymanager.V1)
	plugintest.Load(t, builtin(p), km, plugintest.Log(log))

	p.hooks.clk = c

	return &pluginTest{
		plugin:            p,
		fakeKMSClient:     fakeKMSClient,
		fakeSTSClient:     fakeSTSClient,
		fakeTaggingClient: fakeTaggingClient,
		logHook:           logHook,
		clockHook:         c,
	}
}

func TestConfigure(t *testing.T) {
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsaPKIX, err := x509.MarshalPKIXPublicKey(mldsaKey.Public())
	require.NoError(t, err)

	for _, tt := range []struct {
		name             string
		err              string
		code             codes.Code
		configureRequest *configv1.ConfigureRequest
		fakeEntries      []fakeKeyEntry
		listAliasesErr   string
		describeKeyErr   string
		getPublicKeyErr  string
	}{
		{
			name:             "pass with keys",
			configureRequest: configureRequestWithDefaults(t),
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecRsa4096,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
				{
					AliasName: aws.String(aliasName + "01"),
					KeyID:     aws.String(keyID + "01"),
					KeySpec:   types.KeySpecRsa2048,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
				{
					AliasName: aws.String(aliasName + "02"),
					KeyID:     aws.String(keyID + "02"),
					KeySpec:   types.KeySpecRsa4096,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
				{
					AliasName: aws.String(aliasName + "03"),
					KeyID:     aws.String(keyID + "03"),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
				{
					AliasName: aws.String(aliasName + "04"),
					KeyID:     aws.String(keyID + "04"),
					KeySpec:   types.KeySpecEccNistP384,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
				{
					AliasName: aws.String("alias/SPIRE_SERVER/wrong_prefix"),
					KeyID:     aws.String("foo_id"),
					KeySpec:   types.KeySpecEccNistP384,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
		},
		{
			name:             "pass without keys",
			configureRequest: configureRequestWithDefaults(t),
		},
		{
			name:             "pass with key identifier file",
			configureRequest: configureRequestWithVars("", "secret_access_key", "region", KeyIdentifierFile, getKeyIdentifierFile(t), ""),
		},
		{
			name:             "pass with key identifier value",
			configureRequest: configureRequestWithVars("", "secret_access_key", "region", KeyIdentifierValue, "server-id", ""),
		},
		{
			name:             "missing access key id",
			configureRequest: configureRequestWithVars("", "secret_access_key", "region", KeyIdentifierFile, getKeyIdentifierFile(t), ""),
		},
		{
			name:             "missing secret access key",
			configureRequest: configureRequestWithVars("access_key", "", "region", KeyIdentifierFile, getKeyIdentifierFile(t), ""),
		},
		{
			name:             "missing region",
			configureRequest: configureRequestWithVars("access_key_id", "secret_access_key", "", KeyIdentifierFile, getKeyIdentifierFile(t), ""),
			err:              "configuration is missing a region",
			code:             codes.InvalidArgument,
		},
		{
			name:             "missing key identifier file and key identifier value",
			configureRequest: configureRequestWithVars("access_key_id", "secret_access_key", "region", KeyIdentifierFile, "", ""),
			err:              "configuration requires a key identifier file or a key identifier value",
			code:             codes.InvalidArgument,
		},
		{
			name:             "both key identifier file and key identifier value",
			configureRequest: configureRequestWithString(`{"access_key_id":"access_key_id","secret_access_key":"secret_access_key","region":"region","key_identifier_file":"key_identifier_file","key_identifier_value":"key_identifier_value","key_policy_file":""}`),
			err:              "configuration can't have a key identifier file and a key identifier value at the same time",
			code:             codes.InvalidArgument,
		},
		{
			name:             "key identifier value invalid character",
			configureRequest: configureRequestWithString(`{"access_key_id":"access_key_id","secret_access_key":"secret_access_key","region":"region","key_identifier_value":"@key_identifier_value@","key_policy_file":""}`),
			err:              "Key identifier must contain only alphanumeric characters, forward slashes (/), underscores (_), and dashes (-)",
			code:             codes.InvalidArgument,
		},
		{
			name:             "key identifier value too long",
			configureRequest: configureRequestWithString(`{"access_key_id":"access_key_id","secret_access_key":"secret_access_key","region":"region","key_identifier_value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","key_policy_file":""}`),
			err:              "Key identifier must not be longer than 256 characters",
			code:             codes.InvalidArgument,
		},
		{
			name:             "key identifier value starts with illegal alias",
			configureRequest: configureRequestWithString(`{"access_key_id":"access_key_id","secret_access_key":"secret_access_key","region":"region","key_identifier_value":"alias/aws/key_identifier_value","key_policy_file":""}`),
			err:              "Key identifier must not start with alias/aws/",
			code:             codes.InvalidArgument,
		},
		{
			name:             "custom policy file does not exists",
			configureRequest: configureRequestWithVars("access_key", "secret_access_key", "region", KeyIdentifierFile, getEmptyKeyIdentifierFile(t), "non-existent-file.json"),
			err:              fmt.Sprintf("failed to read file configured in 'key_policy_file': open non-existent-file.json: %s", spiretest.FileNotFound()),
			code:             codes.Internal,
		},
		{
			name:             "use custom policy file",
			configureRequest: configureRequestWithVars("access_key", "secret_access_key", "region", KeyIdentifierFile, getEmptyKeyIdentifierFile(t), getCustomPolicyFile(t)),
		},
		{
			name:             "new server id file path",
			configureRequest: configureRequestWithVars("access_key_id", "secret_access_key", "region", KeyIdentifierFile, getEmptyKeyIdentifierFile(t), ""),
		},
		{
			name:             "decode error",
			configureRequest: configureRequestWithString("{ malformed json }"),
			err:              "unable to decode configuration: 1:11: illegal char",
			code:             codes.InvalidArgument,
		},
		{
			name:             "list aliases error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "failed to fetch aliases: fake list aliases error",
			code:             codes.Internal,
			listAliasesErr:   "fake list aliases error",
		},
		{
			name:             "describe key error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "failed to describe key: describe key error",
			code:             codes.Internal,
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecRsa2048,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
			describeKeyErr: "describe key error",
		},
		{
			name:             "pass with ML-DSA key",
			configureRequest: configureRequestWithDefaults(t),
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecMlDsa65,
					Enabled:   true,
					PublicKey: mldsaPKIX,
				},
			},
		},
		{
			name:             "malformed ML-DSA public key",
			configureRequest: configureRequestWithDefaults(t),
			err:              "invalid public key for key",
			code:             codes.Internal,
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecMlDsa65,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
		},
		{
			name:             "unsupported key error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "unsupported key spec: unsupported key spec",
			code:             codes.Internal,
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   "unsupported key spec",
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
		},
		{
			name:             "get public key error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "failed to fetch aliases: failed to get public key: get public key error",
			code:             codes.Internal,
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecRsa4096,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
			getPublicKeyErr: "get public key error",
		},

		{
			name:             "disabled key",
			configureRequest: configureRequestWithDefaults(t),
			err:              "failed to fetch aliases: found disabled SPIRE key: \"arn:aws:kms:region:1234:key/abcd-fghi\", alias: \"arn:aws:kms:region:1234:alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/spireKeyID\"",
			code:             codes.FailedPrecondition,
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecRsa4096,
					Enabled:   false,
					PublicKey: []byte("foo"),
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)
			ts.fakeKMSClient.setListAliasesErr(tt.listAliasesErr)
			ts.fakeKMSClient.setDescribeKeyErr(tt.describeKeyErr)
			ts.fakeKMSClient.setgetPublicKeyErr(tt.getPublicKeyErr)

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
	for _, tt := range []struct {
		name                   string
		err                    string
		code                   codes.Code
		logs                   []spiretest.LogEntry
		waitForDelete          bool
		fakeEntries            []fakeKeyEntry
		request                *keymanagerv1.GenerateKeyRequest
		createKeyErr           string
		getPublicKeyErr        string
		scheduleKeyDeletionErr error
		createAliasErr         string
		updateAliasErr         string
		getCallerIdentityErr   string
		instanceAccountID      string
		instanceRoleARN        string
		expectedKeyPolicy      *string
		configureReq           *configv1.ConfigureRequest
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
			name: "success: non existing key with default SPIRE policy and assumed role",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			configureReq:      configureRequestWithVars("access_key_id", "secret_access_key", "region", KeyIdentifierFile, getEmptyKeyIdentifierFile(t), ""),
			instanceAccountID: "example-account-id",
			instanceRoleARN:   "arn:aws:sts::example-account-id:assumed-role/example-assumed-role-name/example-instance-id",
			expectedKeyPolicy: &roleBasedPolicy,
		},
		{
			name: "success: non existing key with custom policy",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			configureReq:      configureRequestWithVars("access_key_id", "secret_access_key", "region", KeyIdentifierFile, getEmptyKeyIdentifierFile(t), getCustomPolicyFile(t)),
			instanceAccountID: "example-account-id",
			instanceRoleARN:   "arn:aws:sts::example-account-id:assumed-role/example-assumed-role-name/example-instance-id",
			expectedKeyPolicy: &customPolicy,
		},
		{
			name: "success: replace old key",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            aws.String(aliasName),
					KeyID:                aws.String(keyID),
					KeySpec:              types.KeySpecEccNistP256,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					AliasLastUpdatedDate: &unixEpoch,
				},
			},
			waitForDelete: true,
			logs: []spiretest.LogEntry{
				{
					Level:   logrus.DebugLevel,
					Message: "Key deleted",
					Data: logrus.Fields{
						keyArnTag: KeyArn,
					},
				},
			},
		},
		{
			name: "success: replace old key with special characters",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   "bundle-acme-foo.bar+rsa",
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/bundle-acme-foo_2ebar_2brsa"),
					KeyID:                aws.String(keyID),
					KeySpec:              types.KeySpecEccNistP256,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					AliasLastUpdatedDate: &unixEpoch,
				},
			},
			waitForDelete: true,
			logs: []spiretest.LogEntry{
				{
					Level:   logrus.DebugLevel,
					Message: "Key deleted",
					Data: logrus.Fields{
						keyArnTag: KeyArn,
					},
				},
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
		{
			name:           "create alias error",
			err:            "failed to create alias: something went wrong",
			code:           codes.Internal,
			createAliasErr: "something went wrong",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
		},
		{
			name:           "update alias error",
			err:            "failed to update alias: something went wrong",
			code:           codes.Internal,
			updateAliasErr: "something went wrong",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
		},
		{
			name:            "get public key error",
			err:             "failed to get public key: public key error",
			code:            codes.Internal,
			getPublicKeyErr: "public key error",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
		},
		{
			name: "schedule delete not found error",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			scheduleKeyDeletionErr: &types.NotFoundException{Message: aws.String("not found")},
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
			waitForDelete: true,
			logs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Failed to schedule key deletion",
					Data: logrus.Fields{
						reasonTag: "No such key",
						keyArnTag: KeyArn,
					},
				},
			},
		},
		{
			name: "invalid arn error",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			scheduleKeyDeletionErr: &types.InvalidArnException{Message: aws.String("invalid arn")},
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
			waitForDelete: true,
			logs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Failed to schedule key deletion",
					Data: logrus.Fields{
						reasonTag: "Invalid ARN",
						keyArnTag: KeyArn,
					},
				},
			},
		},
		{
			name: "invalid key state error",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			scheduleKeyDeletionErr: &types.KMSInvalidStateException{Message: aws.String("invalid state")},
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
			waitForDelete: true,
			logs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "Failed to schedule key deletion",
					Data: logrus.Fields{
						reasonTag: "Key was on invalid state for deletion",
						keyArnTag: KeyArn,
					},
				},
			},
		},
		{
			name:                   "schedule key deletion error",
			scheduleKeyDeletionErr: errors.New("schedule key deletion error"),
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
			waitForDelete: true,
			logs: []spiretest.LogEntry{
				{
					Level:   logrus.ErrorLevel,
					Message: "It was not possible to schedule key for deletion",
					Data: logrus.Fields{
						keyArnTag: KeyArn,
						"reason":  "schedule key deletion error",
					},
				},
				{
					Level:   logrus.DebugLevel,
					Message: "Key re-enqueued for deletion",
					Data: logrus.Fields{
						keyArnTag: KeyArn,
					},
				},
			},
		},
		{
			name: "fail to get caller identity",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			configureReq:         configureRequestWithVars("access_key_id", "secret_access_key", "region", KeyIdentifierFile, getEmptyKeyIdentifierFile(t), ""),
			getCallerIdentityErr: "something went wrong",
			err:                  "cannot get caller identity: something went wrong",
			code:                 codes.Internal,
		},
		{
			name: "incomplete ARN",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			configureReq:    configureRequestWithVars("access_key_id", "secret_access_key", "region", KeyIdentifierFile, getEmptyKeyIdentifierFile(t), ""),
			instanceRoleARN: "arn:aws:sts::example-account-id",
			logs: []spiretest.LogEntry{
				{
					Level:   logrus.WarnLevel,
					Message: "In a future version of SPIRE, it will be mandatory for the SPIRE servers to assume an AWS IAM Role when using the default AWS KMS key policy. Please assign an IAM role to this SPIRE Server instance.",
					Data:    logrus.Fields{reasonTag: `incomplete resource, expected 'resource-type/resource-id' but got "example-account-id"`},
				},
			},
		},
		{
			name: "missing role in ARN",
			request: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			},
			configureReq:    configureRequestWithVars("access_key_id", "secret_access_key", "region", KeyIdentifierFile, getKeyIdentifierFile(t), ""),
			instanceRoleARN: "arn:aws:sts::example-account-id:user/development",
			logs: []spiretest.LogEntry{
				{
					Level:   logrus.WarnLevel,
					Message: "In a future version of SPIRE, it will be mandatory for the SPIRE servers to assume an AWS IAM Role when using the default AWS KMS key policy. Please assign an IAM role to this SPIRE Server instance.",
					Data:    logrus.Fields{reasonTag: `arn does not contain an assumed role: "arn:aws:sts::example-account-id:user/development"`},
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)
			ts.fakeKMSClient.setCreateKeyErr(tt.createKeyErr)
			ts.fakeKMSClient.setCreateAliasesErr(tt.createAliasErr)
			ts.fakeKMSClient.setUpdateAliasErr(tt.updateAliasErr)
			ts.fakeKMSClient.setScheduleKeyDeletionErr(tt.scheduleKeyDeletionErr)
			deleteSignal := make(chan error)
			ts.plugin.hooks.scheduleDeleteSignal = deleteSignal
			ts.fakeKMSClient.setExpectedKeyPolicy(tt.expectedKeyPolicy)
			ts.fakeSTSClient.setGetCallerIdentityErr(tt.getCallerIdentityErr)
			ts.fakeSTSClient.setGetCallerIdentityAccount(tt.instanceAccountID)
			ts.fakeSTSClient.setGetCallerIdentityArn(tt.instanceRoleARN)

			configureReq := tt.configureReq
			if configureReq == nil {
				configureReq = configureRequestWithDefaults(t)
			}
			_, err := ts.plugin.Configure(ctx, configureReq)
			require.NoError(t, err)

			ts.fakeKMSClient.setgetPublicKeyErr(tt.getPublicKeyErr)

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
			case <-time.After(testTimeout):
				t.Fail()
			}
		})
	}
}

func TestGenerateKeyFailureDeletesUnusedKey(t *testing.T) {
	newKeyArn := arnFromKeyID("0")
	accessDenied := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied"}
	alreadyExists := &types.AlreadyExistsException{Message: aws.String("alias exists")}
	existingKey := fakeKeyEntry{
		AliasName: aws.String(aliasName),
		KeyID:     aws.String(keyID),
		KeySpec:   types.KeySpecEccNistP256,
		Enabled:   true,
		PublicKey: []byte("foo"),
	}

	for _, tt := range []struct {
		name                   string
		fakeEntries            []fakeKeyEntry
		createAliasErr         error
		createAliasApplied     bool
		updateAliasErr         error
		aliasOnOtherKey        bool
		describeKeyErr         error
		getPublicKeyErr        error
		getPublicKeyMalformed  bool
		scheduleKeyDeletionErr error
		requestCanceled        bool
		expectDeleted          bool
		logs                   []spiretest.LogEntry
	}{
		{
			name:           "create alias denied",
			createAliasErr: &smithy.OperationError{ServiceID: "KMS", OperationName: "CreateAlias", Err: accessDenied},
			expectDeleted:  true,
		},
		{
			name:           "create alias target not found",
			createAliasErr: &types.NotFoundException{Message: aws.String("key not found")},
			expectDeleted:  true,
		},
		{
			name:           "create alias invalid name",
			createAliasErr: &types.InvalidAliasNameException{Message: aws.String("invalid alias name")},
			expectDeleted:  true,
		},
		{
			name:           "create alias target in invalid state",
			createAliasErr: &types.KMSInvalidStateException{Message: aws.String("invalid state")},
			expectDeleted:  true,
		},
		{
			name:           "update alias denied",
			fakeEntries:    []fakeKeyEntry{existingKey},
			updateAliasErr: accessDenied,
			expectDeleted:  true,
		},
		{
			name:           "create alias connection error",
			createAliasErr: errors.New("connection reset"),
		},
		{
			name:           "create alias throttled",
			createAliasErr: &smithy.GenericAPIError{Code: "ThrottlingException", Message: "rate exceeded"},
		},
		{
			name:           "update alias connection error",
			fakeEntries:    []fakeKeyEntry{existingKey},
			updateAliasErr: errors.New("connection reset"),
		},
		{
			name:            "alias already exists on another key",
			createAliasErr:  alreadyExists,
			aliasOnOtherKey: true,
			expectDeleted:   true,
		},
		{
			name:               "alias already exists on the new key",
			createAliasErr:     alreadyExists,
			createAliasApplied: true,
		},
		{
			name:           "alias already exists but is not visible yet",
			createAliasErr: alreadyExists,
		},
		{
			name:            "alias already exists and the alias lookup fails",
			createAliasErr:  alreadyExists,
			aliasOnOtherKey: true,
			describeKeyErr:  errors.New("describe key error"),
		},
		{
			name:            "get public key error",
			getPublicKeyErr: errors.New("public key error"),
			expectDeleted:   true,
		},
		{
			name:                  "malformed get public key response",
			getPublicKeyMalformed: true,
			expectDeleted:         true,
		},
		{
			name:            "get public key error after the request is canceled",
			getPublicKeyErr: context.Canceled,
			requestCanceled: true,
			expectDeleted:   true,
		},
		{
			name:                   "schedule key deletion error",
			createAliasErr:         accessDenied,
			scheduleKeyDeletionErr: errors.New("schedule key deletion error"),
			logs: []spiretest.LogEntry{
				{
					Level:   logrus.WarnLevel,
					Message: "Failed to schedule deletion of unused key",
					Data: logrus.Fields{
						keyArnTag: newKeyArn,
						reasonTag: "schedule key deletion error",
					},
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)
			_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
			require.NoError(t, err)

			if tt.aliasOnOtherKey {
				ts.fakeKMSClient.store.SaveKeyEntry(&fakeKeyEntry{
					KeyID:     aws.String("other"),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("bar"),
				})
				require.NoError(t, ts.fakeKMSClient.store.SaveAlias("other", aliasName))
			}

			ts.fakeKMSClient.mu.Lock()
			ts.fakeKMSClient.createAliasErr = tt.createAliasErr
			ts.fakeKMSClient.createAliasAppliedOnErr = tt.createAliasApplied
			ts.fakeKMSClient.updateAliasErr = tt.updateAliasErr
			ts.fakeKMSClient.describeKeyErr = tt.describeKeyErr
			ts.fakeKMSClient.getPublicKeyErr = tt.getPublicKeyErr
			ts.fakeKMSClient.getPublicKeyMalformed = tt.getPublicKeyMalformed
			ts.fakeKMSClient.scheduleKeyDeletionErr = tt.scheduleKeyDeletionErr
			ts.fakeKMSClient.mu.Unlock()

			requestCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			if tt.requestCanceled {
				cancel()
			}
			_, err = ts.plugin.GenerateKey(requestCtx, &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			})
			require.Error(t, err)

			resp, err := ts.plugin.GetPublicKey(ctx, &keymanagerv1.GetPublicKeyRequest{KeyId: spireKeyID})
			if len(tt.fakeEntries) == 0 {
				spiretest.RequireGRPCStatusContains(t, err, codes.NotFound, "not found")
			} else {
				require.NoError(t, err)
				require.Equal(t, existingKey.PublicKey, resp.PublicKey.PkixData)
			}

			ts.fakeKMSClient.mu.RLock()
			deleteCalls := ts.fakeKMSClient.scheduleKeyDeletionCalls
			ts.fakeKMSClient.mu.RUnlock()
			if tt.expectDeleted {
				require.Equal(t, []string{newKeyArn}, deleteCalls)
			} else {
				require.Empty(t, deleteCalls)
			}
			spiretest.AssertLogsContainEntries(t, ts.logHook.AllEntries(), tt.logs)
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
			name: "pass ML-DSA-44",
			request: &keymanagerv1.SignDataRequest{
				KeyId:      spireKeyID,
				Data:       []byte("message"),
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_ML_DSA_44,
			},
		},
		{
			name: "pass ML-DSA-65",
			request: &keymanagerv1.SignDataRequest{
				KeyId:      spireKeyID,
				Data:       []byte("message"),
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_ML_DSA_65,
			},
		},
		{
			name: "pass ML-DSA-87",
			request: &keymanagerv1.SignDataRequest{
				KeyId:      spireKeyID,
				Data:       []byte("message"),
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_ML_DSA_87,
			},
		},
		{
			name: "ML-DSA with hash algorithm",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  sum256[:],
				SignerOpts: &keymanagerv1.SignDataRequest_HashAlgorithm{
					HashAlgorithm: keymanagerv1.HashAlgorithm_SHA256,
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_ML_DSA_65,
			},
			err:  "hash algorithm must be unspecified for ML-DSA keys",
			code: codes.InvalidArgument,
		},
		{
			name: "ML-DSA with PSS options",
			request: &keymanagerv1.SignDataRequest{
				KeyId: spireKeyID,
				Data:  []byte("message"),
				SignerOpts: &keymanagerv1.SignDataRequest_PssOptions{
					PssOptions: &keymanagerv1.SignDataRequest_PSSOptions{},
				},
			},
			generateKeyRequest: &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_ML_DSA_65,
			},
			err:  "hash algorithm must be unspecified for ML-DSA keys",
			code: codes.InvalidArgument,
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
			err:  "unsupported combination of keytype: EC_P256 and hashing algorithm: SHA512",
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
			ts.fakeKMSClient.setSignDataErr(tt.signDataError)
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

func TestNewKeyEntry(t *testing.T) {
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsaPKIX, err := x509.MarshalPKIXPublicKey(mldsaKey.Public())
	require.NoError(t, err)

	var keys testkey.Keys
	ecPKIX, err := x509.MarshalPKIXPublicKey(keys.NewEC256(t).Public())
	require.NoError(t, err)

	t.Run("ML-DSA key", func(t *testing.T) {
		entry, err := newKeyEntry("arn", "alias", "id", keymanagerv1.KeyType_ML_DSA_65, mldsaPKIX)
		require.NoError(t, err)
		require.True(t, mldsaKey.PublicKey().Equal(entry.mldsaPublicKey))
		require.Equal(t, mldsaPKIX, entry.PublicKey.PkixData)
	})

	t.Run("non ML-DSA key", func(t *testing.T) {
		entry, err := newKeyEntry("arn", "alias", "id", keymanagerv1.KeyType_EC_P256, ecPKIX)
		require.NoError(t, err)
		require.Nil(t, entry.mldsaPublicKey)
	})

	t.Run("ML-DSA parameters mismatch", func(t *testing.T) {
		_, err := newKeyEntry("arn", "alias", "id", keymanagerv1.KeyType_ML_DSA_87, mldsaPKIX)
		require.ErrorContains(t, err, "do not match key type")
	})

	t.Run("ML-DSA key type with EC public key", func(t *testing.T) {
		_, err := newKeyEntry("arn", "alias", "id", keymanagerv1.KeyType_ML_DSA_65, ecPKIX)
		require.ErrorContains(t, err, "expected ML-DSA public key")
	})

	t.Run("malformed public key", func(t *testing.T) {
		_, err := newKeyEntry("arn", "alias", "id", keymanagerv1.KeyType_ML_DSA_65, []byte("bad"))
		require.ErrorContains(t, err, "unable to parse ML-DSA public key")
	})
}

func TestMLDSAKeySpecMapping(t *testing.T) {
	for keyType, keySpec := range map[keymanagerv1.KeyType]types.KeySpec{
		keymanagerv1.KeyType_ML_DSA_44: types.KeySpecMlDsa44,
		keymanagerv1.KeyType_ML_DSA_65: types.KeySpecMlDsa65,
		keymanagerv1.KeyType_ML_DSA_87: types.KeySpecMlDsa87,
	} {
		gotSpec, ok := keySpecFromKeyType(keyType)
		require.True(t, ok)
		require.Equal(t, keySpec, gotSpec)

		gotType, ok := keyTypeFromKeySpec(keySpec)
		require.True(t, ok)
		require.Equal(t, keyType, gotType)
	}
}

func TestGetPublicKey(t *testing.T) {
	for _, tt := range []struct {
		name        string
		err         string
		code        codes.Code
		fakeEntries []fakeKeyEntry

		keyID string
	}{
		{
			name:  "existing key",
			keyID: spireKeyID,
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecRsa4096,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
		},
		{
			name:  "existing key with special characters",
			keyID: "bundle-acme-foo.bar+rsa",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/bundle-acme-foo_2ebar_2brsa"),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecRsa4096,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
		},
		{
			name:  "non existing key",
			err:   "key \"spireKeyID\" not found",
			code:  codes.NotFound,
			keyID: spireKeyID,
		},
		{
			name: "missing key id",
			err:  "key id is required",
			code: codes.InvalidArgument,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)

			_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
			require.NoError(t, err)

			// exercise
			resp, err := ts.plugin.GetPublicKey(ctx, &keymanagerv1.GetPublicKeyRequest{
				KeyId: tt.keyID,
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

func TestGetPublicKeys(t *testing.T) {
	for _, tt := range []struct {
		name        string
		err         string
		fakeEntries []fakeKeyEntry
	}{
		{
			name: "existing key",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecRsa4096,
					Enabled:   true,
					PublicKey: []byte("foo"),
				},
			},
		},
		{
			name: "non existing keys",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)
			_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
			require.NoError(t, err)

			// exercise
			resp, err := ts.plugin.GetPublicKeys(ctx, &keymanagerv1.GetPublicKeysRequest{})

			if tt.err != "" {
				require.Error(t, err)
				require.Equal(t, err.Error(), tt.err)
				return
			}

			require.NotNil(t, resp)
			require.NoError(t, err)
			require.Len(t, resp.PublicKeys, len(tt.fakeEntries))
		})
	}
}

func TestRefreshAliases(t *testing.T) {
	for _, tt := range []struct {
		name             string
		configureRequest *configv1.ConfigureRequest
		err              string
		fakeEntries      []fakeKeyEntry
		expectedEntries  []fakeKeyEntry
		updateAliasErr   string
	}{
		{
			name:             "refresh aliases error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "update failure",
			updateAliasErr:   "update failure",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"),
					KeyID:                aws.String("key_id_01"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
			},
		},
		{
			name:             "refresh aliases succeeds",
			configureRequest: configureRequestWithDefaults(t),
			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"),
					KeyID:                aws.String("key_id_01"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_02"),
					KeyID:                aws.String("key_id_02"),
					KeySpec:              types.KeySpecRsa2048,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/another_server_id/id_03"),
					KeyID:                aws.String("key_id_03"),
					KeySpec:              types.KeySpecEccNistP384,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/another_td/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_04"),
					KeyID:                aws.String("key_id_04"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/another_td/another_server_id/id_05"),
					KeyID:                aws.String("key_id_05"),
					KeySpec:              types.KeySpecEccNistP384,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/unrelated"),
					KeyID:                aws.String("key_id_06"),
					KeySpec:              types.KeySpecEccNistP384,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/unrelated/unrelated/id_07"),
					KeyID:                aws.String("key_id_07"),
					KeySpec:              types.KeySpecEccNistP384,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_08"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
			},

			expectedEntries: []fakeKeyEntry{
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"),
					KeyID:                aws.String("key_id_01"),
					AliasLastUpdatedDate: &refreshedDate,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_02"),
					KeyID:                aws.String("key_id_02"),
					AliasLastUpdatedDate: &refreshedDate,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/another_server_id/id_03"),
					KeyID:                aws.String("key_id_03"),
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/another_td/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_04"),
					KeyID:                aws.String("key_id_04"),
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/another_td/another_server_id/id_05"),
					KeyID:                aws.String("key_id_05"),
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/unrelated"),
					KeyID:                aws.String("key_id_06"),
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/unrelated/unrelated/id_07"),
					KeyID:                aws.String("key_id_07"),
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_08"),
					AliasLastUpdatedDate: &unixEpoch,
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)
			ts.fakeKMSClient.setUpdateAliasErr(tt.updateAliasErr)
			refreshAliasesSignal := make(chan error)
			ts.plugin.hooks.refreshAliasesSignal = refreshAliasesSignal

			// exercise
			_, err := ts.plugin.Configure(ctx, tt.configureRequest)
			require.NoError(t, err)

			// wait for refresh alias task to be initialized
			_ = waitForSignal(t, refreshAliasesSignal)
			// move the clock forward so the task is run
			ts.clockHook.Add(6 * time.Hour)
			// wait for refresh aliases to be run
			err = waitForSignal(t, refreshAliasesSignal)

			// assert
			if tt.updateAliasErr != "" {
				require.Error(t, err)
				require.Equal(t, tt.err, err.Error())
				return
			}

			require.NoError(t, err)
			storedAliases := ts.fakeKMSClient.store.aliases
			require.Len(t, storedAliases, 7)
			storedKeys := ts.fakeKMSClient.store.keyEntries
			require.Len(t, storedKeys, len(tt.expectedEntries))
			for _, expected := range tt.expectedEntries {
				if expected.AliasName == nil {
					continue
				}
				// check aliases
				alias, ok := storedAliases[*expected.AliasName]
				require.True(t, ok, "Expected alias was not present on end result: %q", *expected.AliasName)
				require.Equal(t, expected.AliasLastUpdatedDate.String(), alias.KeyEntry.AliasLastUpdatedDate.String(), *expected.AliasName)

				// check keys
				key, ok := storedKeys[*expected.KeyID]
				require.True(t, ok, "Expected alias was not present on end result: %q", *expected.KeyID)
				require.Equal(t, expected.AliasLastUpdatedDate.String(), key.AliasLastUpdatedDate.String(), *expected.KeyID)
			}
		})
	}
}

func TestRefreshAliasesSkipsRotatedAlias(t *testing.T) {
	// This test verifies that refreshAliasesTask does not revert an alias
	// that was rotated by another replica (e.g. the leader). After configure,
	// we simulate a rotation by pointing the alias to a new key in the fake
	// store. The refresh should detect the mismatch via DescribeKey and skip
	// the UpdateAlias call, leaving the alias pointing to the new key.
	ts := setupTest(t)

	fakeEntries := []fakeKeyEntry{
		{
			AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"),
			KeyID:                aws.String("key_id_01"),
			KeySpec:              types.KeySpecEccNistP256,
			Enabled:              true,
			PublicKey:            []byte("foo"),
			CreationDate:         &unixEpoch,
			AliasLastUpdatedDate: &unixEpoch,
		},
	}
	ts.fakeKMSClient.setEntries(fakeEntries)

	refreshAliasesSignal := make(chan error)
	ts.plugin.hooks.refreshAliasesSignal = refreshAliasesSignal

	_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
	require.NoError(t, err)

	// Wait for refresh alias task to be initialized
	_ = waitForSignal(t, refreshAliasesSignal)

	// Simulate a rotation by another replica: create a new key and point
	// the alias to it. The plugin's in-memory cache still has key_id_01.
	rotatedEntry := fakeKeyEntry{
		KeyID:                aws.String("key_id_rotated"),
		KeySpec:              types.KeySpecEccNistP256,
		Enabled:              true,
		PublicKey:            []byte("bar"),
		CreationDate:         &unixEpoch,
		AliasLastUpdatedDate: &unixEpoch,
	}
	ts.fakeKMSClient.store.SaveKeyEntry(&rotatedEntry)
	err = ts.fakeKMSClient.store.SaveAlias(*rotatedEntry.KeyID, "alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01")
	require.NoError(t, err)

	// Record the alias state before refresh
	aliasBefore := ts.fakeKMSClient.store.aliases["alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"]
	require.Equal(t, "key_id_rotated", *aliasBefore.KeyEntry.KeyID)

	// Trigger refreshAliasesTask
	ts.clockHook.Add(6 * time.Hour)
	err = waitForSignal(t, refreshAliasesSignal)
	require.NoError(t, err)

	// Assert: the alias must still point to the rotated key, not reverted
	aliasAfter := ts.fakeKMSClient.store.aliases["alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"]
	require.Equal(t, "key_id_rotated", *aliasAfter.KeyEntry.KeyID, "alias should not have been reverted to the stale cached key")
}

func TestRefreshAliasesDescribeKeyError(t *testing.T) {
	ts := setupTest(t)

	fakeEntries := []fakeKeyEntry{
		{
			AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"),
			KeyID:                aws.String("key_id_01"),
			KeySpec:              types.KeySpecEccNistP256,
			Enabled:              true,
			PublicKey:            []byte("foo"),
			CreationDate:         &unixEpoch,
			AliasLastUpdatedDate: &unixEpoch,
		},
	}
	ts.fakeKMSClient.setEntries(fakeEntries)

	refreshAliasesSignal := make(chan error)
	ts.plugin.hooks.refreshAliasesSignal = refreshAliasesSignal

	_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
	require.NoError(t, err)

	// Wait for refresh alias task to be initialized
	_ = waitForSignal(t, refreshAliasesSignal)

	// Inject a DescribeKey error after configure
	ts.fakeKMSClient.setDescribeKeyErr("describe key failure")

	// Trigger refreshAliasesTask
	ts.clockHook.Add(6 * time.Hour)
	err = waitForSignal(t, refreshAliasesSignal)

	require.Error(t, err)
	require.Equal(t, "describe key failure", err.Error())
}

func TestRefreshAliasesMalformedDescribeKeyResponse(t *testing.T) {
	ts := setupTest(t)

	fakeEntries := []fakeKeyEntry{
		{
			AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"),
			KeyID:                aws.String("key_id_01"),
			KeySpec:              types.KeySpecEccNistP256,
			Enabled:              true,
			PublicKey:            []byte("foo"),
			CreationDate:         &unixEpoch,
			AliasLastUpdatedDate: &unixEpoch,
		},
	}
	ts.fakeKMSClient.setEntries(fakeEntries)

	refreshAliasesSignal := make(chan error)
	ts.plugin.hooks.refreshAliasesSignal = refreshAliasesSignal

	_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
	require.NoError(t, err)

	// Wait for refresh alias task to be initialized
	_ = waitForSignal(t, refreshAliasesSignal)

	// Force DescribeKey to return a successful response with nil KeyMetadata
	ts.fakeKMSClient.setDescribeKeyMalformed(true)

	// Trigger refreshAliasesTask
	ts.clockHook.Add(6 * time.Hour)
	err = waitForSignal(t, refreshAliasesSignal)

	require.Error(t, err)
	require.Equal(t, `malformed describe key response for alias "alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"`, err.Error())
}

func TestDisposeAliases(t *testing.T) {
	for _, tt := range []struct {
		name             string
		configureRequest *configv1.ConfigureRequest
		err              string
		fakeEntries      []fakeKeyEntry
		expectedEntries  []fakeKeyEntry
		listAliasesErr   string
		describeKeyErr   string
		deleteAliasErr   string
	}{
		{
			name:             "dispose aliases succeeds",
			configureRequest: configureRequestWithDefaults(t),

			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"),
					KeyID:                aws.String("key_id_01"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_02"),
					KeyID:                aws.String("key_id_02"),
					KeySpec:              types.KeySpecRsa2048,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/another_server_id/id_03"),
					KeyID:                aws.String("key_id_03"),
					KeySpec:              types.KeySpecEccNistP384,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/another_td/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_04"),
					KeyID:                aws.String("key_id_04"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/another_td/another_server/id_05"),
					KeyID:                aws.String("key_id_05"),
					KeySpec:              types.KeySpecEccNistP256,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/unrelated"),
					KeyID:                aws.String("key_id_06"),
					KeySpec:              types.KeySpecEccNistP256,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/unrelated/unrelated/id_07"),
					KeyID:                aws.String("key_id_07"),
					KeySpec:              types.KeySpecEccNistP256,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_08"),
					KeySpec:              types.KeySpecEccNistP256,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/another_server_id/id_09"),
					KeyID:                aws.String("key_id_09"),
					KeySpec:              types.KeySpecEccNistP384,
					Enabled:              false,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
			},

			expectedEntries: []fakeKeyEntry{
				{
					AliasName: aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"),
					KeyID:     aws.String("key_id_01"),
				},
				{
					AliasName: aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_02"),
					KeyID:     aws.String("key_id_02"),
				},
				{
					AliasName: aws.String("alias/SPIRE_SERVER/another_td/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_04"),
					KeyID:     aws.String("key_id_04"),
				},
				{
					AliasName: aws.String("alias/SPIRE_SERVER/another_td/another_server/id_05"),
					KeyID:     aws.String("key_id_05"),
				},
				{
					AliasName: aws.String("alias/SPIRE_SERVER/unrelated"),
					KeyID:     aws.String("key_id_06"),
				},
				{
					AliasName: aws.String("alias/SPIRE_SERVER/unrelated/unrelated/id_07"),
					KeyID:     aws.String("key_id_07"),
				},
				{
					AliasName: aws.String("alias/SPIRE_SERVER/test_example_org/another_server_id/id_09"),
					KeyID:     aws.String("key_id_09"),
				},
			},
		},
		{
			name:             "list aliases error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "list aliases failure",
			listAliasesErr:   "list aliases failure",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"),
					KeyID:                aws.String("key_id_01"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
			},
		},
		{
			name:             "describe key error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "describe key failure",
			describeKeyErr:   "describe key failure",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/another_server/id_01"),
					KeyID:                aws.String("key_id_01"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
			},
		},
		{
			name:             "delete alias error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "delete alias failure",
			deleteAliasErr:   "delete alias failure",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/another_server/id_01"),
					KeyID:                aws.String("key_id_01"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)
			// this is so dispose keys blocks on init and allows to test dispose aliases isolated
			ts.plugin.hooks.disposeKeysSignal = make(chan error)
			disposeAliasesSignal := make(chan error)
			ts.plugin.hooks.disposeAliasesSignal = disposeAliasesSignal
			deleteSignal := make(chan error)
			ts.plugin.hooks.scheduleDeleteSignal = deleteSignal

			// exercise
			_, err := ts.plugin.Configure(ctx, tt.configureRequest)
			require.NoError(t, err)

			ts.fakeKMSClient.setListAliasesErr(tt.listAliasesErr)
			ts.fakeKMSClient.setDescribeKeyErr(tt.describeKeyErr)
			ts.fakeKMSClient.setDeleteAliasErr(tt.deleteAliasErr)

			// wait for dispose aliases task to be initialized
			_ = waitForSignal(t, disposeAliasesSignal)
			// move the clock forward so the task is run
			ts.clockHook.Add(aliasThreshold)
			// wait for dispose aliases to be run
			// first run at 24hs won't dispose keys due to threshold being two weeks
			_ = waitForSignal(t, disposeAliasesSignal)
			// wait for dispose aliases to be run
			err = waitForSignal(t, disposeAliasesSignal)
			// assert errors
			if tt.err != "" {
				require.Error(t, err)
				require.Equal(t, tt.err, err.Error())
				return
			}
			// wait for schedule delete to be run
			_ = waitForSignal(t, deleteSignal)
			// assert end result
			require.NoError(t, err)
			storedAliases := ts.fakeKMSClient.store.aliases
			require.Len(t, storedAliases, 7)
			storedKeys := ts.fakeKMSClient.store.keyEntries
			require.Len(t, storedKeys, 8)

			for _, expected := range tt.expectedEntries {
				if expected.AliasName == nil {
					continue
				}
				// check aliases
				_, ok := storedAliases[*expected.AliasName]
				require.True(t, ok, "Expected alias was not present on end result: %q", *expected.AliasName)
				// check keys
				_, ok = storedKeys[*expected.KeyID]
				require.True(t, ok, "Expected alias was not present on end result: %q", *expected.KeyID)
			}
		})
	}
}

func TestDisposeKeys(t *testing.T) {
	for _, tt := range []struct {
		name             string
		configureRequest *configv1.ConfigureRequest
		err              string
		fakeEntries      []fakeKeyEntry
		expectedEntries  []fakeKeyEntry
		listKeysErr      string
		describeKeyErr   string
		listAliasesErr   string
	}{
		{
			name:             "dispose keys succeeds",
			configureRequest: configureRequestWithDefaults(t),

			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_01"),
					Description:          aws.String("SPIRE_SERVER_KEY/test_example_org"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_02"),
					KeyID:                aws.String("key_id_02"),
					Description:          aws.String("SPIRE_SERVER_KEY/test_example_org"),
					KeySpec:              types.KeySpecRsa2048,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/another_server_id/id_03"),
					KeyID:                aws.String("key_id_03"),
					Description:          aws.String("SPIRE_SERVER_KEY/test_example_org"),
					KeySpec:              types.KeySpecEccNistP384,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/another_td/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_04"),
					KeyID:                aws.String("key_id_04"),
					Description:          aws.String("SPIRE_SERVER_KEY/another_td"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/another_td/another_server_id/id_05"),
					KeyID:                aws.String("key_id_05"),
					Description:          aws.String("SPIRE_SERVER_KEY/another_td"),
					KeySpec:              types.KeySpecEccNistP256,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/unrelated"),
					KeyID:                aws.String("key_id_06"),
					Description:          nil,
					KeySpec:              types.KeySpecEccNistP256,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/unrelated/unrelated/id_07"),
					KeyID:                aws.String("key_id_07"),
					Description:          nil,
					KeySpec:              types.KeySpecEccNistP384,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_08"),
					Description:          nil,
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            aws.String("alias/SPIRE_SERVER/test_example_org/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/id_01"),
					KeyID:                aws.String("key_id_09"),
					Description:          aws.String("SPIRE_SERVER_KEY/test_example_org"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_10"),
					Description:          aws.String("SPIRE_SERVER_KEY/another_td"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_11"),
					Description:          aws.String("SPIRE_SERVER_KEY/"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_12"),
					Description:          aws.String("SPIRE_SERVER_KEY"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_13"),
					Description:          aws.String("test_example_org"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_14"),
					Description:          aws.String("unrelated"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_15"),
					Description:          aws.String("disabled key"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              false,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_16"),
					Description:          aws.String("SPIRE_SERVER_KEY/test_example_org/extra"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
			},

			// key_id_01 and key_id_16 should be deleted
			expectedEntries: []fakeKeyEntry{
				{
					KeyID: aws.String("key_id_02"),
				},
				{
					KeyID: aws.String("key_id_03"),
				},
				{
					KeyID: aws.String("key_id_04"),
				},
				{
					KeyID: aws.String("key_id_05"),
				},
				{
					KeyID: aws.String("key_id_06"),
				},
				{
					KeyID: aws.String("key_id_07"),
				},
				{
					KeyID: aws.String("key_id_08"),
				},
				{
					KeyID: aws.String("key_id_09"),
				},
				{
					KeyID: aws.String("key_id_10"),
				},
				{
					KeyID: aws.String("key_id_11"),
				},
				{
					KeyID: aws.String("key_id_12"),
				},
				{
					KeyID: aws.String("key_id_13"),
				},
				{
					KeyID: aws.String("key_id_14"),
				},
				{
					KeyID: aws.String("key_id_15"),
				},
			},
		},
		{
			name:             "list keys error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "list keys failure",
			listKeysErr:      "list keys failure",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_01"),
					Description:          aws.String("SPIRE_SERVER_KEY/test_example_org"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
			},
		},
		{
			name:             "list aliases error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "list aliases failure",
			listAliasesErr:   "list aliases failure",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_01"),
					Description:          aws.String("SPIRE_SERVER_KEY/test_example_org"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
			},
		},
		{
			name:             "describe key error",
			configureRequest: configureRequestWithDefaults(t),
			err:              "describe key failure",
			describeKeyErr:   "describe key failure",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName:            nil,
					KeyID:                aws.String("key_id_01"),
					Description:          aws.String("SPIRE_SERVER_KEY/test_example_org"),
					KeySpec:              types.KeySpecRsa4096,
					Enabled:              true,
					PublicKey:            []byte("foo"),
					CreationDate:         &unixEpoch,
					AliasLastUpdatedDate: &unixEpoch,
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// setup
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)

			// this is so dispose aliases blocks on init and allows to test dispose keys isolated
			ts.plugin.hooks.disposeAliasesSignal = make(chan error)
			disposeKeysSignal := make(chan error)
			ts.plugin.hooks.disposeKeysSignal = disposeKeysSignal
			deleteSignal := make(chan error)
			ts.plugin.hooks.scheduleDeleteSignal = deleteSignal

			// exercise
			_, err := ts.plugin.Configure(ctx, tt.configureRequest)
			require.NoError(t, err)

			ts.fakeKMSClient.setListKeysErr(tt.listKeysErr)
			ts.fakeKMSClient.setDescribeKeyErr(tt.describeKeyErr)
			ts.fakeKMSClient.setListAliasesErr(tt.listAliasesErr)

			// wait for dispose keys task to be initialized
			_ = waitForSignal(t, disposeKeysSignal)
			// move the clock forward so the task is run
			ts.clockHook.Add(48 * time.Hour)
			// wait for dispose keys to be run
			err = waitForSignal(t, disposeKeysSignal)
			// assert errors
			if tt.err != "" {
				require.Error(t, err)
				require.Equal(t, tt.err, err.Error())
				return
			}
			// Wait for schedule delete to be run.
			// Both key_id_01 and key_id_16 should be deleted,
			// so we need to wait for 2 delete signals.
			_ = waitForSignal(t, deleteSignal)
			_ = waitForSignal(t, deleteSignal)

			// assert
			storedKeys := ts.fakeKMSClient.store.ListKeyEntries()
			require.Len(t, storedKeys, len(tt.expectedEntries))

			storedKeysMap := make(map[string]bool, len(storedKeys))
			for _, key := range storedKeys {
				storedKeysMap[*key.KeyID] = true
			}

			for _, expected := range tt.expectedEntries {
				_, ok := storedKeysMap[*expected.KeyID]
				require.True(t, ok, "Expected key was not present on end result: %q", *expected.KeyID)
			}
		})
	}
}

func TestConfigureWithTags(t *testing.T) {
	for _, tt := range []struct {
		name             string
		err              string
		code             codes.Code
		configureRequest *configv1.ConfigureRequest
	}{
		{
			name: "valid tags",
			configureRequest: configureRequestWithString(`{
				"access_key_id":"access_key_id",
				"secret_access_key":"secret_access_key",
				"region":"us-west-2",
				"key_identifier_value":"test-server",
				"key_tags":{
					"Environment":"production",
					"Team":"security"
				}
			}`),
		},
		{
			name: "no tags (backward compatibility)",
			configureRequest: configureRequestWithString(`{
				"access_key_id":"access_key_id",
				"secret_access_key":"secret_access_key",
				"region":"us-west-2",
				"key_identifier_value":"test-server"
			}`),
		},
		{
			name: "tag key with aws prefix",
			configureRequest: configureRequestWithString(`{
				"access_key_id":"access_key_id",
				"secret_access_key":"secret_access_key",
				"region":"us-west-2",
				"key_identifier_value":"test-server",
				"key_tags":{
					"aws:Environment":"production"
				}
			}`),
			err:  "invalid configuration for key tags: tag key \"aws:Environment\" uses reserved prefix 'aws:'",
			code: codes.InvalidArgument,
		},
		{
			name: "tag key with spire prefix",
			configureRequest: configureRequestWithString(`{
				"access_key_id":"access_key_id",
				"secret_access_key":"secret_access_key",
				"region":"us-west-2",
				"key_identifier_value":"test-server",
				"key_tags":{
					"spire-internal":"value"
				}
			}`),
			err:  "invalid configuration for key tags: tag key \"spire-internal\" uses reserved prefix 'spire-'",
			code: codes.InvalidArgument,
		},
		{
			name: "tag key too long",
			configureRequest: configureRequestWithString(fmt.Sprintf(`{
				"access_key_id":"access_key_id",
				"secret_access_key":"secret_access_key",
				"region":"us-west-2",
				"key_identifier_value":"test-server",
				"key_tags":{
					"%s":"value"
				}
			}`, strings.Repeat("a", 129))),
			err:  "exceeds maximum length of 128 characters",
			code: codes.InvalidArgument,
		},
		{
			name: "tag value too long",
			configureRequest: configureRequestWithString(fmt.Sprintf(`{
				"access_key_id":"access_key_id",
				"secret_access_key":"secret_access_key",
				"region":"us-west-2",
				"key_identifier_value":"test-server",
				"key_tags":{
					"Environment":"%s"
				}
			}`, strings.Repeat("a", 257))),
			err:  "invalid configuration for key tags: tag value for key \"Environment\" exceeds maximum length of 256 characters",
			code: codes.InvalidArgument,
		},
		{
			name: "too many tags",
			configureRequest: func() *configv1.ConfigureRequest {
				tags := make(map[string]string)
				for i := range 51 {
					tags[fmt.Sprintf("Tag%d", i)] = fmt.Sprintf("Value%d", i)
				}
				tagsJSON, _ := json.Marshal(tags)
				config := fmt.Sprintf(`{
					"access_key_id":"access_key_id",
					"secret_access_key":"secret_access_key",
					"region":"us-west-2",
					"key_identifier_value":"test-server",
					"key_tags":%s
				}`, string(tagsJSON))
				return configureRequestWithString(config)
			}(),
			err:  "invalid configuration for key tags: too many tags",
			code: codes.InvalidArgument,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := setupTest(t)
			_, err := ts.plugin.Configure(ctx, tt.configureRequest)

			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestValidateTags(t *testing.T) {
	for _, tt := range []struct {
		name string
		tags map[string]string
		err  string
	}{
		{
			name: "valid tags",
			tags: map[string]string{
				"Environment": "production",
				"Team":        "security",
			},
		},
		{
			name: "empty tags",
			tags: map[string]string{},
		},
		{
			name: "tags with special characters",
			tags: map[string]string{
				"Tag+With-Special.Characters": "Value with spaces_and:symbols@example.com",
			},
		},
		{
			name: "empty tag key",
			tags: map[string]string{
				"": "value",
			},
			err: "tag key cannot be empty",
		},
		{
			name: "empty tag value (valid per AWS standards)",
			tags: map[string]string{
				"Key": "",
			},
		},
		{
			name: "aws prefix",
			tags: map[string]string{
				"aws:tag": "value",
			},
			err: "tag key \"aws:tag\" uses reserved prefix 'aws:'",
		},
		{
			name: "AWS prefix uppercase",
			tags: map[string]string{
				"AWS:Tag": "value",
			},
			err: "tag key \"AWS:Tag\" uses reserved prefix 'aws:'",
		},
		{
			name: "mixed case aws prefix (AwS)",
			tags: map[string]string{
				"AwS:tag": "value",
			},
			err: "tag key \"AwS:tag\" uses reserved prefix 'aws:'",
		},
		{
			name: "mixed case aws prefix (aWs)",
			tags: map[string]string{
				"aWs:tag": "value",
			},
			err: "tag key \"aWs:tag\" uses reserved prefix 'aws:'",
		},
		{
			name: "spire prefix lowercase",
			tags: map[string]string{
				"spire-tag": "value",
			},
			err: "tag key \"spire-tag\" uses reserved prefix 'spire-'",
		},
		{
			name: "spire prefix uppercase",
			tags: map[string]string{
				"SPIRE-Tag": "value",
			},
			err: "tag key \"SPIRE-Tag\" uses reserved prefix 'spire-'",
		},
		{
			name: "mixed case spire prefix (Spire)",
			tags: map[string]string{
				"Spire-tag": "value",
			},
			err: "tag key \"Spire-tag\" uses reserved prefix 'spire-'",
		},
		{
			name: "mixed case spire prefix (sPiRe)",
			tags: map[string]string{
				"sPiRe-Tag": "value",
			},
			err: "tag key \"sPiRe-Tag\" uses reserved prefix 'spire-'",
		},
		{
			name: "invalid characters in key",
			tags: map[string]string{
				"Invalid<>Key": "value",
			},
			err: "contains invalid characters",
		},
		{
			name: "invalid characters in value",
			tags: map[string]string{
				"Key": "Invalid<>Value",
			},
			err: "contains invalid characters",
		},
		{
			name: "unicode in key (French)",
			tags: map[string]string{
				"Équipe": "security",
			},
		},
		{
			name: "unicode in value (French)",
			tags: map[string]string{
				"Description": "Clé KMS créée et gérée par SPIRE",
			},
		},
		{
			name: "unicode in value (emoji)",
			tags: map[string]string{
				"Active": "✅",
			},
			err: "contains invalid characters",
		},
		{
			name: "leading whitespace in key",
			tags: map[string]string{
				" Environment": "production",
			},
		},
		{
			name: "trailing whitespace in key",
			tags: map[string]string{
				"Environment ": "production",
			},
		},
		{
			name: "leading whitespace in value",
			tags: map[string]string{
				"Environment": " production",
			},
		},
		{
			name: "trailing whitespace in value",
			tags: map[string]string{
				"Environment": "production ",
			},
		},
		{
			name: "too many tags",
			tags: func() map[string]string {
				tags := make(map[string]string)
				for i := range 51 {
					tags[fmt.Sprintf("Tag%d", i)] = fmt.Sprintf("Value%d", i)
				}
				return tags
			}(),
			err: "too many tags",
		},
		{
			name: "exactly 50 tags (boundary)",
			tags: func() map[string]string {
				tags := make(map[string]string)
				for i := range 50 {
					tags[fmt.Sprintf("Tag%d", i)] = "value"
				}
				return tags
			}(),
		},
		{
			name: "tag key too long",
			tags: map[string]string{
				strings.Repeat("a", 129): "value",
			},
			err: "exceeds maximum length of 128 characters",
		},
		{
			name: "exactly 128 character key (boundary)",
			tags: map[string]string{
				strings.Repeat("a", 128): "value",
			},
		},
		{
			name: "tag value too long",
			tags: map[string]string{
				"Key": strings.Repeat("a", 257),
			},
			err: "exceeds maximum length of 256 characters",
		},
		{
			name: "exactly 256 character value (boundary)",
			tags: map[string]string{
				"Key": strings.Repeat("a", 256),
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := validateTags(tt.tags)
			if tt.err != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestBuildKeyTags(t *testing.T) {
	tags := map[string]string{
		"Environment": "production",
		"Team":        "security",
	}

	keyTags := buildKeyTags(tags)

	require.Len(t, keyTags, 2)

	hasEnvironment := false
	hasTeam := false

	for _, tag := range keyTags {
		require.NotNil(t, tag.TagKey)
		require.NotNil(t, tag.TagValue)

		switch *tag.TagKey {
		case "Environment":
			require.Equal(t, "production", *tag.TagValue)
			hasEnvironment = true
		case "Team":
			require.Equal(t, "security", *tag.TagValue)
			hasTeam = true
		}
	}

	require.True(t, hasEnvironment, "Environment tag missing")
	require.True(t, hasTeam, "Team tag missing")
}

func TestBuildKeyTagsEmpty(t *testing.T) {
	tags := buildKeyTags(map[string]string{})
	require.Empty(t, tags)
}

func configureRequestWithString(config string) *configv1.ConfigureRequest {
	return &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "test.example.org"},
		Configuration:     config,
	}
}

type KeyIdentifierConfigName string

const (
	KeyIdentifierFile  KeyIdentifierConfigName = "key_identifier_file"
	KeyIdentifierValue KeyIdentifierConfigName = "key_identifier_value"
)

func configureRequestWithVars(accessKeyID, secretAccessKey, region, keyIdentifierConfigName KeyIdentifierConfigName, keyIdentifierConfigValue, keyPolicyFile string) *configv1.ConfigureRequest {
	return &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "test.example.org"},
		Configuration: fmt.Sprintf(`{
			"access_key_id": "%s",
			"secret_access_key": "%s",
			"region":"%s",
			"%s":"%s",
			"key_policy_file":"%s"
			}`,
			accessKeyID,
			secretAccessKey,
			region,
			keyIdentifierConfigName,
			keyIdentifierConfigValue,
			keyPolicyFile),
	}
}

func configureRequestWithDefaults(t *testing.T) *configv1.ConfigureRequest {
	return &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "test.example.org"},
		Configuration:     serializedConfiguration(validAccessKeyID, validSecretAccessKey, validRegion, KeyIdentifierFile, getKeyIdentifierFile(t)),
	}
}

func serializedConfiguration(accessKeyID, secretAccessKey, region string, keyIdentifierConfigName KeyIdentifierConfigName, keyIdentifierConfigValue string) string {
	return fmt.Sprintf(`{
		"access_key_id": "%s",
		"secret_access_key": "%s",
		"region":"%s",
		"%s":"%s"
		}`,
		accessKeyID,
		secretAccessKey,
		region,
		keyIdentifierConfigName,
		keyIdentifierConfigValue)
}

func getKeyIdentifierFile(t *testing.T) string {
	tempDir := t.TempDir()
	tempFilePath := path.Join(tempDir, validServerIDFile)
	err := os.WriteFile(tempFilePath, []byte(validServerID), 0o600)
	if err != nil {
		t.Error(err)
	}
	if isWindows {
		tempFilePath = filepath.ToSlash(tempFilePath)
	}
	return tempFilePath
}

func getEmptyKeyIdentifierFile(t *testing.T) string {
	tempDir := t.TempDir()
	keyIdentifierFile := path.Join(tempDir, validServerIDFile)
	if isWindows {
		keyIdentifierFile = filepath.ToSlash(keyIdentifierFile)
	}
	return keyIdentifierFile
}

func getCustomPolicyFile(t *testing.T) string {
	tempDir := t.TempDir()
	tempFilePath := path.Join(tempDir, validPolicyFile)
	err := os.WriteFile(tempFilePath, []byte(customPolicy), 0o600)
	if err != nil {
		t.Error(err)
	}
	if isWindows {
		tempFilePath = filepath.ToSlash(tempFilePath)
	}
	return tempFilePath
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

// configureTagBasedRequest returns a ConfigureRequest with tag-based key
// discovery enabled, using the validServerID file for the server identifier.
func configureTagBasedRequest(t *testing.T) *configv1.ConfigureRequest {
	return &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "test.example.org"},
		Configuration: fmt.Sprintf(`{
			"access_key_id": %q,
			"secret_access_key": %q,
			"region": %q,
			"key_identifier_file": %q,
			"enable_tag_based_key_discovery": true
		}`, validAccessKeyID, validSecretAccessKey, validRegion, getKeyIdentifierFile(t)),
	}
}

// makeTaggedResource builds a ResourceTagMapping representing a KMS key that
// is actively managed by the given server, with spire-key-id set.
func makeTaggedResource(keyArn, spireKeyID string) rgtatypes.ResourceTagMapping {
	return rgtatypes.ResourceTagMapping{
		ResourceARN: aws.String(keyArn),
		Tags: []rgtatypes.Tag{
			{Key: aws.String(tagKeyServerTD), Value: aws.String("test.example.org")},
			{Key: aws.String(tagKeyServerID), Value: aws.String(validServerID)},
			{Key: aws.String(tagKeyActive), Value: aws.String("true")},
			{Key: aws.String(tagKeySPIREKeyID), Value: aws.String(spireKeyID)},
		},
	}
}

func TestConfigureWithTagBasedDiscovery(t *testing.T) {
	const (
		tagKeyID    = "tag-key-01"
		tagKeyArn   = fakeKeyArnPrefix + tagKeyID
		tagSpireKey = "x509-CA-A"
	)

	for _, tt := range []struct {
		name                   string
		err                    string
		code                   codes.Code
		fakeEntries            []fakeKeyEntry
		taggedResources        []rgtatypes.ResourceTagMapping
		getResourcesErr        error
		tagResourceErr         string
		expectEntryCount       int
		expectTagResourceCalls int
	}{
		{
			name: "load keys via tag-based discovery",
			fakeEntries: []fakeKeyEntry{
				{
					KeyID:     aws.String(tagKeyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("fake-public-key"),
				},
			},
			taggedResources: []rgtatypes.ResourceTagMapping{
				makeTaggedResource(tagKeyArn, tagSpireKey),
			},
			expectEntryCount:       1,
			expectTagResourceCalls: 0,
		},
		{
			name: "migrate legacy keys to tag-based discovery",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("fake-public-key"),
				},
			},
			// tagging fake returns empty — key has no SPIRE tags yet
			expectEntryCount:       1,
			expectTagResourceCalls: 1,
		},
		{
			name: "deduplicate key found via both tag and alias",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("fake-public-key"),
				},
			},
			// tagging fake already has the key — no migration needed
			taggedResources: []rgtatypes.ResourceTagMapping{
				makeTaggedResource(KeyArn, spireKeyID),
			},
			expectEntryCount:       1,
			expectTagResourceCalls: 0,
		},
		{
			name: "migration: tag resource error is non-fatal",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("fake-public-key"),
				},
			},
			tagResourceErr:   "tag resource failed",
			expectEntryCount: 1,
		},
		{
			// A key found via tags but disabled or pending deletion (e.g.
			// scheduled for deletion by the legacy alias path, which does not
			// clear SPIRE tags) is skipped rather than failing startup.
			name: "skips disabled key found via tags",
			fakeEntries: []fakeKeyEntry{
				{
					KeyID:     aws.String(tagKeyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   false,
					PublicKey: []byte("fake-public-key"),
				},
			},
			taggedResources: []rgtatypes.ResourceTagMapping{
				makeTaggedResource(tagKeyArn, tagSpireKey),
			},
			expectEntryCount:       0,
			expectTagResourceCalls: 0,
		},
		{
			name:            "GetResources error fails configure",
			getResourcesErr: errors.New("tagging API unavailable"),
			err:             "failed to fetch keys by tags: tagging API unavailable",
			code:            codes.Internal,
		},
		{
			name: "GetResources access denied returns actionable error",
			getResourcesErr: &smithy.GenericAPIError{
				Code:    "AccessDeniedException",
				Message: "User is not authorized to perform: tag:GetResources",
			},
			err:  `tag-based key discovery requires the "tag:GetResources" permission`,
			code: codes.FailedPrecondition,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)
			ts.fakeTaggingClient.setResources(tt.taggedResources)
			ts.fakeTaggingClient.setErr(tt.getResourcesErr)
			ts.fakeKMSClient.setTagResourceErr(tt.tagResourceErr)

			_, err := ts.plugin.Configure(ctx, configureTagBasedRequest(t))

			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, tt.code, tt.err)
				return
			}
			require.NoError(t, err)

			ts.plugin.mu.RLock()
			entryCount := len(ts.plugin.entries)
			ts.plugin.mu.RUnlock()
			require.Equal(t, tt.expectEntryCount, entryCount)

			ts.fakeKMSClient.mu.RLock()
			tagCalls := len(ts.fakeKMSClient.tagResourceCalls)
			ts.fakeKMSClient.mu.RUnlock()
			require.Equal(t, tt.expectTagResourceCalls, tagCalls)
		})
	}
}

// TestGenerateKeyTagBased verifies that keys created while tag-based discovery
// is enabled are stamped at creation with the SPIRE discovery tags, including
// spire-last-update, so they are immediately eligible for staleness evaluation
// and never left undisposable if the server dies before keepActiveKeys runs.
func TestGenerateKeyTagBased(t *testing.T) {
	ts := setupTest(t)

	_, err := ts.plugin.Configure(ctx, configureTagBasedRequest(t))
	require.NoError(t, err)

	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   spireKeyID,
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	require.NoError(t, err)

	ts.fakeKMSClient.mu.RLock()
	createCalls := ts.fakeKMSClient.createKeyCalls
	ts.fakeKMSClient.mu.RUnlock()
	require.Len(t, createCalls, 1)

	tags := make(map[string]string, len(createCalls[0].Tags))
	for _, tag := range createCalls[0].Tags {
		require.NotNil(t, tag.TagKey)
		require.NotNil(t, tag.TagValue)
		tags[*tag.TagKey] = *tag.TagValue
	}

	require.Equal(t, "test.example.org", tags[tagKeyServerTD])
	require.Equal(t, validServerID, tags[tagKeyServerID])
	require.Equal(t, "true", tags[tagKeyActive])
	require.Equal(t, spireKeyID, tags[tagKeySPIREKeyID])
	require.Equal(t, strconv.FormatInt(ts.clockHook.Now().Unix(), 10), tags[tagKeyLastUpdate])
}

func TestGenerateKeyMultiRegion(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	for _, regions := range [][]string{{}, {replicaRegion}} {
		t.Run(fmt.Sprintf("replica_regions=%v", regions), func(t *testing.T) {
			ts, _ := setupReplicaTest(t, regions...)
			req := configureRequestWithDefaults(t)
			if len(regions) > 0 {
				req = configureReplicaRequest(t, regions...)
			}
			_, err := ts.plugin.Configure(ctx, req)
			require.NoError(t, err)

			_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			})
			require.NoError(t, err)

			ts.fakeKMSClient.mu.RLock()
			defer ts.fakeKMSClient.mu.RUnlock()
			require.Len(t, ts.fakeKMSClient.createKeyCalls, 1)
			require.Equal(t, len(regions) > 0, aws.ToBool(ts.fakeKMSClient.createKeyCalls[0].MultiRegion))
		})
	}
}

// setupReplicaTest builds a plugin whose KMS clients are dispatched by region,
// so the primary and each replica region are backed by distinct fakes. This
// mirrors AWS, where a replica is a separate key resource in another region.
func setupReplicaTest(t *testing.T, replicaRegions ...string) (*pluginTest, map[string]*kmsClientFake) {
	log, logHook := test.NewNullLogger()
	log.Level = logrus.DebugLevel

	c := clock.NewMock()
	primary := newKMSClientFake(t, c)
	replicas := make(map[string]*kmsClientFake, len(replicaRegions))
	for _, region := range replicaRegions {
		replica := newKMSClientFake(t, c)
		replicas[region] = replica
		primary.setPeer(region, replica)
	}

	fakeSTSClient := newSTSClientFake()
	fakeTaggingClient := newTaggingClientFake()
	p := newPlugin(
		func(cfg aws.Config) (kmsClient, error) {
			if replica, ok := replicas[cfg.Region]; ok {
				return replica, nil
			}
			return primary, nil
		},
		func(aws.Config) (taggingClient, error) { return fakeTaggingClient, nil },
		func(aws.Config) (stsClient, error) { return fakeSTSClient, nil },
	)
	km := new(keymanager.V1)
	plugintest.Load(t, builtin(p), km, plugintest.Log(log))

	p.hooks.clk = c
	p.hooks.replicateSignal = make(chan error, 10)

	return &pluginTest{
		plugin:            p,
		fakeKMSClient:     primary,
		fakeSTSClient:     fakeSTSClient,
		fakeTaggingClient: fakeTaggingClient,
		logHook:           logHook,
		clockHook:         c,
	}, replicas
}

func configureReplicaRequest(t *testing.T, replicaRegions ...string) *configv1.ConfigureRequest {
	return configureReplicaRequestWithKeyPolicy(t, "", replicaRegions...)
}

func configureReplicaRequestWithKeyPolicy(t *testing.T, keyPolicyFile string, replicaRegions ...string) *configv1.ConfigureRequest {
	regions, err := json.Marshal(replicaRegions)
	require.NoError(t, err)

	return &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "test.example.org"},
		HclConfiguration: fmt.Sprintf(`{
			"access_key_id": %q,
			"secret_access_key": %q,
			"region": %q,
			"key_identifier_file": %q,
			"key_policy_file": %q,
			"enable_tag_based_key_discovery": true,
			"replica_regions": %s
		}`, validAccessKeyID, validSecretAccessKey, validRegion, getKeyIdentifierFile(t), keyPolicyFile, regions),
	}
}

// TestReplicateKey covers the happy path: a new key is replicated into every
// configured region and given an alias there, since AWS copies neither aliases
// nor tags to a replica.
func TestReplicateKey(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, replicas := setupReplicaTest(t, replicaRegion)

	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, replicaRegion))
	require.NoError(t, err)

	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   spireKeyID,
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	require.NoError(t, err)
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	ts.fakeKMSClient.mu.RLock()
	replicateCalls := ts.fakeKMSClient.replicateKeyCalls
	ts.fakeKMSClient.mu.RUnlock()
	require.Len(t, replicateCalls, 1)
	require.Equal(t, replicaRegion, *replicateCalls[0].ReplicaRegion)

	// The replica must carry the SPIRE tags, including spire-key-id. Without
	// it the replica satisfies the tag-discovery filter but cannot be mapped
	// back to a SPIRE key, so it is found and then discarded.
	tags := make(map[string]string, len(replicateCalls[0].Tags))
	for _, tag := range replicateCalls[0].Tags {
		tags[*tag.TagKey] = *tag.TagValue
	}
	require.Equal(t, spireKeyID, tags[tagKeySPIREKeyID])
	require.Equal(t, "test.example.org", tags[tagKeyServerTD])
	require.Equal(t, "true", tags[tagKeyActive])

	// The alias must exist in the replica region, or a server running there
	// cannot discover the key.
	replicaAliases := replicas[replicaRegion].store.ListAliases()
	require.Len(t, replicaAliases, 1)
	require.Equal(t, aliasName, *replicaAliases[0].AliasName)
}

// TestReplicateKeyDeletesSupersededReplica verifies that rotation cleans up the
// replica it displaced. AWS will not finish deleting a multi-Region primary
// while any replica of it survives, so skipping this leaks a key per rotation.
func TestReplicateKeyDeletesSupersededReplica(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, replicas := setupReplicaTest(t, replicaRegion)

	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, replicaRegion))
	require.NoError(t, err)

	generate := func() {
		_, err := ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
			KeyId:   spireKeyID,
			KeyType: keymanagerv1.KeyType_EC_P256,
		})
		require.NoError(t, err)
		require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))
	}

	generate()
	generate()

	replica := replicas[replicaRegion]
	replica.mu.RLock()
	deletions := replica.scheduleKeyDeletionCalls
	replica.mu.RUnlock()
	require.Len(t, deletions, 1, "the superseded replica should be scheduled for deletion exactly once")

	// The alias in the replica region must point at the surviving key, never
	// at one pending deletion, which would fail plugin configuration there.
	replicaAliases := replica.store.ListAliases()
	require.Len(t, replicaAliases, 1)
	require.NotEqual(t, deletions[0], *replicaAliases[0].KeyEntry.KeyID)
}

func TestTagDiscoveryPrefersAliasedMultiRegionReplica(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, replicas := setupReplicaTest(t, replicaRegion)
	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, replicaRegion))
	require.NoError(t, err)
	defer ts.plugin.cancelTasks()

	generate := func() {
		_, err := ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
			KeyId:   spireKeyID,
			KeyType: keymanagerv1.KeyType_EC_P256,
		})
		require.NoError(t, err)
	}

	generate()
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))
	replica := replicas[replicaRegion]
	oldKey, err := replica.store.FetchKeyEntry(aliasName)
	require.NoError(t, err)
	replica.setScheduleKeyDeletionErr(errors.New("replica deletion interrupted"))
	generate()
	require.ErrorContains(t, waitForSignal(t, ts.plugin.hooks.replicateSignal), "replica deletion interrupted")

	newKey, err := replica.store.FetchKeyEntry(aliasName)
	require.NoError(t, err)
	require.NotEqual(t, oldKey.KeyID, newKey.KeyID)
	require.Len(t, replica.store.ListKeyEntries(), 2)

	ts.fakeTaggingClient.setResources([]rgtatypes.ResourceTagMapping{
		makeTaggedResource(*oldKey.Arn, spireKeyID),
		makeTaggedResource(*newKey.Arn, spireKeyID),
	})
	fetcher := &keyFetcher{
		log:           ts.plugin.log,
		kmsClient:     replica,
		taggingClient: ts.fakeTaggingClient,
		serverID:      validServerID,
		trustDomain:   "test.example.org",
	}
	entries, err := fetcher.fetchKeyEntriesWithMigration(ctx, nil, "")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, *newKey.Arn, entries[0].Arn)
}

func TestDeleteSupersededReplicaRetriesWhileCreating(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	const replicaKeyArn = fakeKeyArnPrefix + keyID
	ts, replicas := setupReplicaTest(t, replicaRegion)
	replica := replicas[replicaRegion]
	replica.store.SaveKeyEntry(&fakeKeyEntry{
		KeyID:    aws.String(keyID),
		KeyState: types.KeyStateCreating,
	})

	err := ts.plugin.deleteSupersededReplica(ctx, replicaKeyArn, keyID, replicaRegion, replica)
	var invalidState *types.KMSInvalidStateException
	require.ErrorAs(t, err, &invalidState)

	replica.setKeyState(keyID, types.KeyStateEnabled)
	require.NoError(t, ts.plugin.deleteSupersededReplica(ctx, replicaKeyArn, keyID, replicaRegion, replica))
	require.NoError(t, ts.plugin.deleteSupersededReplica(ctx, replicaKeyArn, keyID, replicaRegion, replica))
}

func TestReplicateKeyDeletesReplicaSkippedByRotation(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, replicas := setupReplicaTest(t, replicaRegion)

	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, replicaRegion))
	require.NoError(t, err)

	generate := func() string {
		_, err := ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
			KeyId:   spireKeyID,
			KeyType: keymanagerv1.KeyType_EC_P256,
		})
		require.NoError(t, err)

		ts.plugin.mu.RLock()
		keyArn := ts.plugin.entries[spireKeyID].Arn
		ts.plugin.mu.RUnlock()
		keyID, ok := parseKeyIDFromArn(keyArn)
		require.True(t, ok)
		return keyID
	}

	firstKeyID := generate()
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	ts.fakeKMSClient.setReplicateKeyErr(errors.New("replica region unreachable"))
	secondKeyID := generate()
	require.Error(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	thirdKeyID := generate()
	ts.fakeKMSClient.setReplicateKeyErr(nil)
	ts.clockHook.Add(time.Second)
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	replicaAliases := replicas[replicaRegion].store.ListAliases()
	require.Len(t, replicaAliases, 1)
	require.Equal(t, thirdKeyID, *replicaAliases[0].KeyEntry.KeyID)

	replicas[replicaRegion].mu.RLock()
	deletions := append([]string(nil), replicas[replicaRegion].scheduleKeyDeletionCalls...)
	replicas[replicaRegion].mu.RUnlock()
	require.ElementsMatch(t, []string{firstKeyID, secondKeyID}, deletions)
}

func TestConfigureReconcilesExistingMultiRegionKeys(t *testing.T) {
	const firstRegion, newRegion = "ap-northeast-1", "eu-west-1"
	ts, replicas := setupReplicaTest(t, firstRegion, newRegion)

	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, firstRegion))
	require.NoError(t, err)
	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   spireKeyID,
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	require.NoError(t, err)
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))
	replicas[firstRegion].store.DeleteAlias(aliasName)

	_, err = ts.plugin.Configure(ctx, configureReplicaRequest(t, firstRegion, newRegion))
	require.NoError(t, err)
	for range 2 {
		require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))
	}
	require.Len(t, replicas[firstRegion].store.ListAliases(), 1)
	require.Len(t, replicas[newRegion].store.ListAliases(), 1)
}

func TestReplicaRefreshWorker(t *testing.T) {
	const replicaRegion = "ap-northeast-1"

	for _, tagBased := range []bool{false, true} {
		t.Run(fmt.Sprintf("tag-based=%v", tagBased), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ts, replicas := setupReplicaTest(t, replicaRegion)
				req := configureReplicaRequest(t, replicaRegion)
				if !tagBased {
					req.HclConfiguration = strings.Replace(req.HclConfiguration, `"enable_tag_based_key_discovery": true`, `"enable_tag_based_key_discovery": false`, 1)
				}
				_, err := ts.plugin.Configure(ctx, req)
				require.NoError(t, err)
				defer ts.plugin.cancelTasks()

				_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
					KeyId:   spireKeyID,
					KeyType: keymanagerv1.KeyType_EC_P256,
				})
				require.NoError(t, err)
				require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

				replica := replicas[replicaRegion]
				refreshedAt := ts.clockHook.Now().Add(refreshAliasesFrequency)
				ts.clockHook.Add(refreshAliasesFrequency)
				synctest.Wait()
				aliases := replica.store.ListAliases()
				require.Len(t, aliases, 1)
				require.Equal(t, refreshedAt, *aliases[0].KeyEntry.AliasLastUpdatedDate)

				replica.mu.RLock()
				calls := append([]kms.TagResourceInput(nil), replica.tagResourceCalls...)
				replica.mu.RUnlock()
				if tagBased {
					require.Len(t, calls, 1)
					require.Equal(t, aliases[0].KeyEntry.Arn, calls[0].KeyId)
					require.Equal(t, []types.Tag{{
						TagKey:   aws.String(tagKeyLastUpdate),
						TagValue: aws.String(strconv.FormatInt(refreshedAt.Unix(), 10)),
					}}, calls[0].Tags)
				} else {
					require.Empty(t, calls)
				}
			})
		})
	}
}

func TestRefreshReplicaMetadataSkipsAliasPointingAtAnotherKey(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, replicas := setupReplicaTest(t, replicaRegion)
	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, replicaRegion))
	require.NoError(t, err)
	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   spireKeyID,
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	require.NoError(t, err)
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	replica := replicas[replicaRegion]
	const otherKeyID = "another-key"
	replica.store.SaveKeyEntry(&fakeKeyEntry{KeyID: aws.String(otherKeyID)})
	require.NoError(t, replica.store.SaveAlias(otherKeyID, aliasName))
	before := ts.clockHook.Now()
	ts.clockHook.Add(time.Hour)
	ts.plugin.refreshReplicaMetadata(ctx, replicaRegion, replica)

	aliases := replica.store.ListAliases()
	require.Len(t, aliases, 1)
	require.Equal(t, otherKeyID, *aliases[0].KeyEntry.KeyID)
	require.Equal(t, before, *aliases[0].KeyEntry.AliasLastUpdatedDate)
	require.Empty(t, replica.tagResourceCalls)
}

func TestConfigureDoesNotReconcileSingleRegionKeys(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, _ := setupReplicaTest(t, replicaRegion)

	_, err := ts.plugin.Configure(ctx, configureRequestWithDefaults(t))
	require.NoError(t, err)
	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   spireKeyID,
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	require.NoError(t, err)

	_, err = ts.plugin.Configure(ctx, configureReplicaRequest(t, replicaRegion))
	require.NoError(t, err)

	require.Never(t, func() bool {
		ts.fakeKMSClient.mu.RLock()
		defer ts.fakeKMSClient.mu.RUnlock()
		return len(ts.fakeKMSClient.replicateKeyCalls) > 0
	}, 100*time.Millisecond, time.Millisecond)
}

func TestConfigureDoesNotReconcileReplicaKeys(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, _ := setupReplicaTest(t, replicaRegion)
	ts.fakeKMSClient.setEntries([]fakeKeyEntry{
		{
			AliasName:          aws.String(aliasName),
			KeyID:              aws.String(keyID),
			KeySpec:            types.KeySpecEccNistP256,
			Enabled:            true,
			PublicKey:          []byte("public key"),
			MultiRegion:        true,
			MultiRegionKeyType: types.MultiRegionKeyTypeReplica,
		},
	})

	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, replicaRegion))
	require.NoError(t, err)

	require.Never(t, func() bool {
		ts.fakeKMSClient.mu.RLock()
		defer ts.fakeKMSClient.mu.RUnlock()
		return len(ts.fakeKMSClient.replicateKeyCalls) > 0
	}, 100*time.Millisecond, time.Millisecond)
}

func TestReplicateKeyPreservesPolicyAndDescription(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	for _, tt := range []struct {
		name             string
		configureRequest func(*testing.T) *configv1.ConfigureRequest
		account          string
		roleARN          string
		policy           string
	}{
		{
			name: "generated policy",
			configureRequest: func(t *testing.T) *configv1.ConfigureRequest {
				return configureReplicaRequest(t, replicaRegion)
			},
			account: "example-account-id",
			roleARN: "arn:aws:sts::example-account-id:assumed-role/example-assumed-role-name/example-instance-id",
			policy:  roleBasedPolicy,
		},
		{
			name: "configured policy",
			configureRequest: func(t *testing.T) *configv1.ConfigureRequest {
				return configureReplicaRequestWithKeyPolicy(t, getCustomPolicyFile(t), replicaRegion)
			},
			policy: customPolicy,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts, _ := setupReplicaTest(t, replicaRegion)
			ts.fakeSTSClient.setGetCallerIdentityAccount(tt.account)
			ts.fakeSTSClient.setGetCallerIdentityArn(tt.roleARN)
			ts.fakeKMSClient.setExpectedKeyPolicy(aws.String(tt.policy))

			_, err := ts.plugin.Configure(ctx, tt.configureRequest(t))
			require.NoError(t, err)
			_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
				KeyId:   spireKeyID,
				KeyType: keymanagerv1.KeyType_EC_P256,
			})
			require.NoError(t, err)
			require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

			ts.fakeKMSClient.mu.RLock()
			replicateCalls := append([]kms.ReplicateKeyInput(nil), ts.fakeKMSClient.replicateKeyCalls...)
			ts.fakeKMSClient.mu.RUnlock()
			require.Len(t, replicateCalls, 1)
			replicateCall := replicateCalls[0]
			require.Equal(t, tt.policy, aws.ToString(replicateCall.Policy))
			require.Equal(t, ts.plugin.descriptionFromSpireKeyID(spireKeyID), aws.ToString(replicateCall.Description))
		})
	}
}

func TestReplicateKeyWaitsUntilReplicaIsEnabled(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, replicas := setupReplicaTest(t, replicaRegion)

	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, replicaRegion))
	require.NoError(t, err)
	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   spireKeyID,
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	require.NoError(t, err)
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	firstAliases := replicas[replicaRegion].store.ListAliases()
	require.Len(t, firstAliases, 1)
	firstKeyID := *firstAliases[0].KeyEntry.KeyID

	ts.fakeKMSClient.setReplicateKeyState(types.KeyStateCreating)
	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   spireKeyID,
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	require.NoError(t, err)
	require.ErrorIs(t, waitForSignal(t, ts.plugin.hooks.replicateSignal), errReplicaCreating)
	for _, entry := range ts.logHook.AllEntries() {
		require.NotEqual(t, logrus.ErrorLevel, entry.Level, entry.Message)
	}

	ts.plugin.mu.RLock()
	secondKeyArn := ts.plugin.entries[spireKeyID].Arn
	ts.plugin.mu.RUnlock()
	secondKeyID, ok := parseKeyIDFromArn(secondKeyArn)
	require.True(t, ok)

	aliasesWhileCreating := replicas[replicaRegion].store.ListAliases()
	require.Len(t, aliasesWhileCreating, 1)
	require.Equal(t, firstKeyID, *aliasesWhileCreating[0].KeyEntry.KeyID)
	require.Empty(t, replicas[replicaRegion].scheduleKeyDeletionCalls)

	replicas[replicaRegion].setKeyState(secondKeyID, types.KeyStateEnabled)
	ts.clockHook.Add(time.Second)
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	ts.fakeKMSClient.mu.RLock()
	require.Len(t, ts.fakeKMSClient.replicateKeyCalls, 2, "polling must use DescribeKey")
	ts.fakeKMSClient.mu.RUnlock()

	enabledAliases := replicas[replicaRegion].store.ListAliases()
	require.Len(t, enabledAliases, 1)
	require.Equal(t, secondKeyID, *enabledAliases[0].KeyEntry.KeyID)
	require.Equal(t, []string{firstKeyID}, replicas[replicaRegion].scheduleKeyDeletionCalls)
}

// TestReplicateKeyRetries verifies that a failing region is retried rather than
// dropped: the alternative is a silently stale replica until the next rotation.
func TestReplicateKeyRetries(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, replicas := setupReplicaTest(t, replicaRegion)

	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, replicaRegion))
	require.NoError(t, err)

	ts.fakeKMSClient.setReplicateKeyErr(errors.New("replica region unreachable"))

	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   spireKeyID,
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	require.NoError(t, err, "replication failure must not fail key generation")

	err = waitForSignal(t, ts.plugin.hooks.replicateSignal)
	require.Error(t, err)
	require.Contains(t, err.Error(), "replica region unreachable")

	// Recover, then let the retry through.
	ts.fakeKMSClient.setReplicateKeyErr(nil)
	ts.clockHook.Add(time.Second)
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	require.Len(t, replicas[replicaRegion].store.ListAliases(), 1)
}

// TestReplicateKeyDiscardsSupersededRequest verifies that a request left over
// from an earlier rotation is dropped rather than replicated. Replaying it
// would repoint the replica alias back at a key that has since been superseded.
func TestReplicateKeyDiscardsSupersededRequest(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, replicas := setupReplicaTest(t, replicaRegion)

	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, replicaRegion))
	require.NoError(t, err)

	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   spireKeyID,
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	require.NoError(t, err)
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	ts.plugin.mu.RLock()
	supersededArn := ts.plugin.entries[spireKeyID].Arn
	ts.plugin.mu.RUnlock()

	// Rotate, so the first key is no longer current.
	_, err = ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
		KeyId:   spireKeyID,
		KeyType: keymanagerv1.KeyType_EC_P256,
	})
	require.NoError(t, err)
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	ts.fakeKMSClient.mu.RLock()
	callsBefore := len(ts.fakeKMSClient.replicateKeyCalls)
	ts.fakeKMSClient.mu.RUnlock()

	currentAliases := replicas[replicaRegion].store.ListAliases()
	require.Len(t, currentAliases, 1)
	currentTarget := *currentAliases[0].KeyEntry.KeyID

	// Replay the request belonging to the superseded key.
	ts.plugin.replicate[replicaRegion].add(replicateRequest{
		spireKeyID: spireKeyID,
		keyArn:     supersededArn,
		aliasName:  aliasName,
	})
	require.NoError(t, waitForSignal(t, ts.plugin.hooks.replicateSignal))

	ts.fakeKMSClient.mu.RLock()
	callsAfter := len(ts.fakeKMSClient.replicateKeyCalls)
	ts.fakeKMSClient.mu.RUnlock()
	require.Equal(t, callsBefore, callsAfter, "a superseded request must not be replicated")

	aliasesAfter := replicas[replicaRegion].store.ListAliases()
	require.Len(t, aliasesAfter, 1)
	require.Equal(t, currentTarget, *aliasesAfter[0].KeyEntry.KeyID, "the replica alias must still point at the current key")
}

// TestReplicateKeyIsolatesFailingRegion is the reason replication uses a queue
// per region. A region that cannot be reached must not hold up the others: with
// a single shared queue, the retries for the failing region would starve every
// later key, so the healthy region would never see the second key.
func TestReplicateKeyIsolatesFailingRegion(t *testing.T) {
	const healthyRegion, failingRegion = "eu-west-1", "ap-northeast-1"
	ts, replicas := setupReplicaTest(t, healthyRegion, failingRegion)

	_, err := ts.plugin.Configure(ctx, configureReplicaRequest(t, healthyRegion, failingRegion))
	require.NoError(t, err)

	replicas[failingRegion].setCreateAliasesErr("region unreachable")

	generate := func() {
		_, err := ts.plugin.GenerateKey(ctx, &keymanagerv1.GenerateKeyRequest{
			KeyId:   spireKeyID,
			KeyType: keymanagerv1.KeyType_EC_P256,
		})
		require.NoError(t, err, "an unreachable replica region must not fail key generation")
	}

	generate()
	require.Eventually(t, func() bool {
		return len(replicas[healthyRegion].store.ListAliases()) == 1
	}, testTimeout, time.Millisecond, "the healthy region should replicate the first key")

	// Rotate. The failing region is still retrying the first key; the healthy
	// region must nonetheless pick this one up.
	generate()

	ts.plugin.mu.RLock()
	currentArn := ts.plugin.entries[spireKeyID].Arn
	ts.plugin.mu.RUnlock()
	currentKeyID, ok := parseKeyIDFromArn(currentArn)
	require.True(t, ok)

	require.Eventually(t, func() bool {
		aliases := replicas[healthyRegion].store.ListAliases()
		return len(aliases) == 1 && *aliases[0].KeyEntry.KeyID == currentKeyID
	}, testTimeout, time.Millisecond, "the healthy region should not be starved by the failing one")

	require.Empty(t, replicas[failingRegion].store.ListAliases(), "the failing region should still have no alias")
}

// TestConfigureReplicaRegions covers validation of the replica region list.
func TestConfigureReplicaRegions(t *testing.T) {
	for _, tt := range []struct {
		name    string
		regions []string
		err     string
	}{
		{
			name:    "valid",
			regions: []string{"ap-northeast-1", "eu-west-1"},
		},
		{
			name: "none configured",
		},
		{
			name:    "duplicated region",
			regions: []string{"ap-northeast-1", "ap-northeast-1"},
			err:     `replica region "ap-northeast-1" is duplicated`,
		},
		{
			name:    "same as primary region",
			regions: []string{validRegion},
			err:     fmt.Sprintf("replica region %q must be different from the configured region", validRegion),
		},
		{
			name:    "empty region",
			regions: []string{""},
			err:     "replica_regions must not contain an empty region",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := setupTest(t)

			configuredRegions := tt.regions
			if configuredRegions == nil {
				configuredRegions = []string{}
			}
			regions, err := json.Marshal(configuredRegions)
			require.NoError(t, err)

			_, err = ts.plugin.Configure(ctx, configureRequestWithString(fmt.Sprintf(`{
				"access_key_id": %q,
				"secret_access_key": %q,
				"region": %q,
				"key_identifier_file": %q,
				"replica_regions": %s
			}`, validAccessKeyID, validSecretAccessKey, validRegion, getKeyIdentifierFile(t), regions)))

			if tt.err != "" {
				spiretest.RequireGRPCStatusContains(t, err, codes.InvalidArgument, tt.err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestConfigureReplicaRegionsInYAML(t *testing.T) {
	const replicaRegion = "ap-northeast-1"
	ts, _ := setupReplicaTest(t, replicaRegion)
	_, err := ts.plugin.Configure(ctx, &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "test.example.org"},
		ConfigFormat:      configv1.ConfigFormat_CONFIG_FORMAT_YAML,
		Configuration: fmt.Sprintf("region: %s\nkey_identifier_value: %s\nreplica_regions:\n  - %s\n",
			validRegion, validServerID, replicaRegion),
	})
	require.NoError(t, err)
	require.Contains(t, ts.plugin.replicate, replicaRegion)
}

// TestFetchKeyEntryDetailsFromArn covers the defensive error branches of
// tag-based key detail retrieval that are not exercised by the higher-level
// Configure tests.
func TestFetchKeyEntryDetailsFromArn(t *testing.T) {
	const (
		fdKeyID  = "fd-key-01"
		fdKeyArn = fakeKeyArnPrefix + fdKeyID
	)

	for _, tt := range []struct {
		name              string
		fakeEntries       []fakeKeyEntry
		describeKeyErr    string
		describeMalformed bool
		getPublicKeyErr   string
		expectErr         string
		expectNilEntry    bool
	}{
		{
			name:           "describe key error",
			describeKeyErr: "describe boom",
			expectErr:      "failed to describe key: describe boom",
		},
		{
			name:              "malformed describe response",
			describeMalformed: true,
			expectErr:         "malformed describe key response",
		},
		{
			name: "disabled key is skipped",
			fakeEntries: []fakeKeyEntry{
				{KeyID: aws.String(fdKeyID), KeySpec: types.KeySpecEccNistP256, Enabled: false, PublicKey: []byte("fake-public-key")},
			},
			expectNilEntry: true,
		},
		{
			name: "unsupported key spec",
			fakeEntries: []fakeKeyEntry{
				{KeyID: aws.String(fdKeyID), KeySpec: types.KeySpec("BOGUS_SPEC"), Enabled: true, PublicKey: []byte("fake-public-key")},
			},
			expectErr: "unsupported key spec",
		},
		{
			name: "get public key error",
			fakeEntries: []fakeKeyEntry{
				{KeyID: aws.String(fdKeyID), KeySpec: types.KeySpecEccNistP256, Enabled: true, PublicKey: []byte("fake-public-key")},
			},
			getPublicKeyErr: "getpub boom",
			expectErr:       "failed to get public key: getpub boom",
		},
		{
			name: "malformed get public key response",
			fakeEntries: []fakeKeyEntry{
				{KeyID: aws.String(fdKeyID), KeySpec: types.KeySpecEccNistP256, Enabled: true, PublicKey: nil},
			},
			expectErr: "malformed get public key response",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)
			ts.fakeKMSClient.setDescribeKeyErr(tt.describeKeyErr)
			ts.fakeKMSClient.setDescribeKeyMalformed(tt.describeMalformed)
			ts.fakeKMSClient.setgetPublicKeyErr(tt.getPublicKeyErr)

			kf := &keyFetcher{
				log:         ts.plugin.log,
				kmsClient:   ts.fakeKMSClient,
				serverID:    validServerID,
				trustDomain: "test.example.org",
			}

			entry, err := kf.fetchKeyEntryDetailsFromArn(ctx, fdKeyArn, spireKeyID)
			if tt.expectErr != "" {
				require.ErrorContains(t, err, tt.expectErr)
				require.Nil(t, entry)
				return
			}
			require.NoError(t, err)
			if tt.expectNilEntry {
				require.Nil(t, entry)
				return
			}
			require.NotNil(t, entry)
		})
	}
}

func TestKeepActiveKeys(t *testing.T) {
	for _, tt := range []struct {
		name           string
		err            string
		fakeEntries    []fakeKeyEntry
		tagResourceErr string
	}{
		{
			name: "updates spire-last-update tag on all managed entries",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("fake-public-key"),
				},
				{
					AliasName: aws.String(aliasName + "01"),
					KeyID:     aws.String(keyID + "01"),
					KeySpec:   types.KeySpecEccNistP384,
					Enabled:   true,
					PublicKey: []byte("fake-public-key"),
				},
			},
		},
		{
			name: "tag update errors are returned",
			fakeEntries: []fakeKeyEntry{
				{
					AliasName: aws.String(aliasName),
					KeyID:     aws.String(keyID),
					KeySpec:   types.KeySpecEccNistP256,
					Enabled:   true,
					PublicKey: []byte("fake-public-key"),
				},
			},
			tagResourceErr: "tag update failed",
			err:            "tag update failed",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := setupTest(t)
			ts.fakeKMSClient.setEntries(tt.fakeEntries)

			keepActiveKeysSignal := make(chan error)
			ts.plugin.hooks.keepActiveKeysSignal = keepActiveKeysSignal

			_, err := ts.plugin.Configure(ctx, configureTagBasedRequest(t))
			require.NoError(t, err)

			// Wait for initial signal (no-op before the first tick)
			_ = waitForSignal(t, keepActiveKeysSignal)

			// Reset calls accumulated during Configure's migration path.
			ts.fakeKMSClient.mu.Lock()
			ts.fakeKMSClient.tagResourceCalls = nil
			ts.fakeKMSClient.mu.Unlock()

			ts.fakeKMSClient.setTagResourceErr(tt.tagResourceErr)

			ts.clockHook.Add(keepActiveKeysFrequency)
			err = waitForSignal(t, keepActiveKeysSignal)

			if tt.err != "" {
				require.EqualError(t, err, tt.err)
				return
			}
			require.NoError(t, err)

			// One TagResource call per entry with spire-last-update
			ts.fakeKMSClient.mu.RLock()
			calls := ts.fakeKMSClient.tagResourceCalls
			ts.fakeKMSClient.mu.RUnlock()
			require.Len(t, calls, len(tt.fakeEntries))

			expectedTime := strconv.FormatInt(ts.clockHook.Now().Unix(), 10)
			for _, call := range calls {
				require.Len(t, call.Tags, 1)
				require.Equal(t, tagKeyLastUpdate, *call.Tags[0].TagKey)
				require.Equal(t, expectedTime, *call.Tags[0].TagValue)
			}
		})
	}
}

func TestDisposeKeysViaTags(t *testing.T) {
	const (
		otherServerID  = "other-server-id"
		otherKeyArn    = fakeKeyArnPrefix + "other-server-key"
		staleTimestamp = int64(0) // Unix epoch — always older than the 2-week threshold
	)

	for _, tt := range []struct {
		name                   string
		err                    string
		taggedResources        []rgtatypes.ResourceTagMapping
		getResourcesErr        error
		useRecentTimestamp     bool
		expectDeleteCount      int
		expectInactiveTagCount int
	}{
		{
			name: "disposes stale key from another server",
			taggedResources: []rgtatypes.ResourceTagMapping{
				{
					ResourceARN: aws.String(otherKeyArn),
					Tags: []rgtatypes.Tag{
						{Key: aws.String(tagKeyServerTD), Value: aws.String("test.example.org")},
						{Key: aws.String(tagKeyServerID), Value: aws.String(otherServerID)},
						{Key: aws.String(tagKeyActive), Value: aws.String("true")},
						{Key: aws.String(tagKeyLastUpdate), Value: aws.String(strconv.FormatInt(staleTimestamp, 10))},
					},
				},
			},
			expectDeleteCount:      1,
			expectInactiveTagCount: 1,
		},
		{
			name: "skips key belonging to this server",
			taggedResources: []rgtatypes.ResourceTagMapping{
				{
					ResourceARN: aws.String(otherKeyArn),
					Tags: []rgtatypes.Tag{
						{Key: aws.String(tagKeyServerTD), Value: aws.String("test.example.org")},
						{Key: aws.String(tagKeyServerID), Value: aws.String(validServerID)},
						{Key: aws.String(tagKeyActive), Value: aws.String("true")},
						{Key: aws.String(tagKeyLastUpdate), Value: aws.String(strconv.FormatInt(staleTimestamp, 10))},
					},
				},
			},
			expectDeleteCount:      0,
			expectInactiveTagCount: 0,
		},
		{
			// Every key managed by the plugin is stamped with spire-last-update
			// at creation and migration, so an active key from another server
			// that lacks the tag is treated as abandoned and disposed.
			name: "disposes key with no spire-last-update tag",
			taggedResources: []rgtatypes.ResourceTagMapping{
				{
					ResourceARN: aws.String(otherKeyArn),
					Tags: []rgtatypes.Tag{
						{Key: aws.String(tagKeyServerTD), Value: aws.String("test.example.org")},
						{Key: aws.String(tagKeyServerID), Value: aws.String(otherServerID)},
						{Key: aws.String(tagKeyActive), Value: aws.String("true")},
						// no spire-last-update tag
					},
				},
			},
			expectDeleteCount:      1,
			expectInactiveTagCount: 1,
		},
		{
			name: "skips key with malformed spire-last-update tag",
			taggedResources: []rgtatypes.ResourceTagMapping{
				{
					ResourceARN: aws.String(otherKeyArn),
					Tags: []rgtatypes.Tag{
						{Key: aws.String(tagKeyServerTD), Value: aws.String("test.example.org")},
						{Key: aws.String(tagKeyServerID), Value: aws.String(otherServerID)},
						{Key: aws.String(tagKeyActive), Value: aws.String("true")},
						{Key: aws.String(tagKeyLastUpdate), Value: aws.String("not-a-number")},
					},
				},
			},
			expectDeleteCount:      0,
			expectInactiveTagCount: 0,
		},
		{
			name:                   "skips recently updated key",
			useRecentTimestamp:     true,
			expectDeleteCount:      0,
			expectInactiveTagCount: 0,
		},
		{
			name:            "GetResources error is returned",
			getResourcesErr: errors.New("tagging API error"),
			err:             "tagging API error",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := setupTest(t)

			taggedResources := tt.taggedResources
			if tt.useRecentTimestamp {
				// After advancing by keyThresholdForTagDiscovery, staleThreshold = epoch.
				// Use epoch+1 so the key is strictly newer than the threshold.
				recentTimestamp := ts.clockHook.Now().Unix() + 1
				taggedResources = []rgtatypes.ResourceTagMapping{
					{
						ResourceARN: aws.String(otherKeyArn),
						Tags: []rgtatypes.Tag{
							{Key: aws.String(tagKeyServerTD), Value: aws.String("test.example.org")},
							{Key: aws.String(tagKeyServerID), Value: aws.String(otherServerID)},
							{Key: aws.String(tagKeyActive), Value: aws.String("true")},
							{Key: aws.String(tagKeyLastUpdate), Value: aws.String(strconv.FormatInt(recentTimestamp, 10))},
						},
					},
				}
			}

			ts.fakeKMSClient.setEntries([]fakeKeyEntry{{
				KeyID: aws.String("other-server-key"),
			}})
			ts.fakeTaggingClient.setResources(taggedResources)

			// Block dispose-aliases task so it does not interfere
			ts.plugin.hooks.disposeAliasesSignal = make(chan error)
			disposeKeysSignal := make(chan error)
			ts.plugin.hooks.disposeKeysSignal = disposeKeysSignal

			_, err := ts.plugin.Configure(ctx, configureTagBasedRequest(t))
			require.NoError(t, err)

			// Consume initial (no-op) signal before Configure returns.
			_ = waitForSignal(t, disposeKeysSignal)

			// Set the error after Configure so Configure itself succeeds.
			ts.fakeTaggingClient.setErr(tt.getResourcesErr)

			// Advance far enough that the stale threshold (now - 2 weeks) reaches
			// epoch, making keys with lastUpdate=0 eligible for disposal.
			ts.clockHook.Add(keyThresholdForTagDiscovery)
			// Consume the first tick (early clock time, no keys stale yet).
			_ = waitForSignal(t, disposeKeysSignal)
			// Second tick runs with clk.Now() at the full advance.
			err = waitForSignal(t, disposeKeysSignal)

			if tt.err != "" {
				require.EqualError(t, err, tt.err)
				return
			}
			require.NoError(t, err)

			ts.fakeKMSClient.mu.RLock()
			deleteCalls := ts.fakeKMSClient.scheduleKeyDeletionCalls
			tagCalls := ts.fakeKMSClient.tagResourceCalls
			ts.fakeKMSClient.mu.RUnlock()

			// Disposal schedules deletion synchronously, one call per stale key.
			require.Len(t, deleteCalls, tt.expectDeleteCount)

			// Verify spire-active=false was set for each disposed key.
			var inactiveTagCount int
			for _, call := range tagCalls {
				for _, tag := range call.Tags {
					if tag.TagKey != nil && *tag.TagKey == tagKeyActive &&
						tag.TagValue != nil && *tag.TagValue == "false" {
						inactiveTagCount++
					}
				}
			}
			require.Equal(t, tt.expectInactiveTagCount, inactiveTagCount)
		})
	}
}

// TestDisposeKeysViaTagsScheduleDeletionError verifies that when scheduling a
// stale key for deletion fails, the key is left spire-active=true (not marked
// inactive) so it is retried on the next cycle. Marking it inactive first would
// drop it from the GetResources(active=true) filter without it ever being
// scheduled for deletion, and tag mode has no creation-date sweeper to reclaim
// it.
func TestDisposeKeysViaTagsScheduleDeletionError(t *testing.T) {
	ts := setupTest(t)
	ts.plugin.kmsClient = ts.fakeKMSClient
	ts.plugin.taggingClient = ts.fakeTaggingClient
	ts.plugin.serverID = validServerID
	ts.plugin.trustDomain = "test.example.org"

	// Make ScheduleKeyDeletion fail so the key is not marked inactive.
	ts.fakeKMSClient.setScheduleKeyDeletionErr(errors.New("schedule deletion failed"))

	staleKeyArn := fakeKeyArnPrefix + "stale-key"
	ts.fakeTaggingClient.setResources([]rgtatypes.ResourceTagMapping{
		{
			ResourceARN: aws.String(staleKeyArn),
			Tags: []rgtatypes.Tag{
				{Key: aws.String(tagKeyServerTD), Value: aws.String("test.example.org")},
				{Key: aws.String(tagKeyServerID), Value: aws.String("other-server-id")},
				{Key: aws.String(tagKeyActive), Value: aws.String("true")},
				{Key: aws.String(tagKeyLastUpdate), Value: aws.String("0")},
			},
		},
	})

	// Advance so staleThreshold (now - 2 weeks) reaches the Unix epoch, making
	// the lastUpdate=0 key eligible for disposal.
	ts.clockHook.Add(keyThresholdForTagDiscovery)

	err := ts.plugin.disposeKeysViaTags(ctx)
	require.Error(t, err)

	// The key must not be marked inactive, since scheduling deletion failed.
	ts.fakeKMSClient.mu.RLock()
	calls := ts.fakeKMSClient.tagResourceCalls
	ts.fakeKMSClient.mu.RUnlock()
	for _, call := range calls {
		for _, tag := range call.Tags {
			if tag.TagKey != nil && *tag.TagKey == tagKeyActive {
				require.Fail(t, "stale key should not be marked inactive when scheduling deletion fails")
			}
		}
	}
}
