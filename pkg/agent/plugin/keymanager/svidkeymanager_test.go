package keymanager_test

import (
	"context"
	"testing"

	"github.com/spiffe/spire/pkg/agent/plugin/keymanager"
	"github.com/spiffe/spire/test/fakes/fakeagentkeymanager"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSVIDKeyManager(t *testing.T) {
	km := fakeagentkeymanager.New(t, "")

	svidKM := keymanager.ForSVID(km)

	// Assert that there are no keys
	keys, err := svidKM.GetKeys(context.Background())
	require.NoError(t, err)
	assert.Empty(t, keys)

	// Generate key (without previous key)
	keyA, err := svidKM.GenerateKey(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, "agent-svid-A", keyA.ID(), "key ID does not match the A SVID key ID")

	// Assert that the generated key exists
	keys, err = svidKM.GetKeys(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []keymanager.Key{keyA}, keys)

	// Generate B key (passing A key)
	keyB, err := svidKM.GenerateKey(context.Background(), keyA)
	require.NoError(t, err)
	assert.Equal(t, "agent-svid-B", keyB.ID(), "key ID does not match the B SVID key ID")

	// Assert that both keys are listed
	keys, err = svidKM.GetKeys(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []keymanager.Key{keyA, keyB}, keys)

	// Regenerate the A key (passing the B key)
	keyA, err = svidKM.GenerateKey(context.Background(), keyB)
	require.NoError(t, err)
	assert.Equal(t, "agent-svid-A", keyA.ID(), "key ID does not match the A SVID key ID")
}

func TestSVIDKeyManagerWithKeyType(t *testing.T) {
	for _, tt := range []struct {
		name    string
		keyType keymanager.KeyType
	}{
		{name: "default (ECP256)", keyType: keymanager.KeyTypeUnset},
		{name: "ECP256", keyType: keymanager.ECP256},
		{name: "ECP384", keyType: keymanager.ECP384},
		{name: "RSA2048", keyType: keymanager.RSA2048},
		{name: "RSA4096", keyType: keymanager.RSA4096},
		{name: "MLDSA44", keyType: keymanager.MLDSA44},
		{name: "MLDSA65", keyType: keymanager.MLDSA65},
		{name: "MLDSA87", keyType: keymanager.MLDSA87},
	} {
		t.Run(tt.name, func(t *testing.T) {
			km := fakeagentkeymanager.New(t, "")
			svidKM := keymanager.ForSVID(km, tt.keyType)

			key, err := svidKM.GenerateKey(context.Background(), nil)
			require.NoError(t, err)
			require.Equal(t, "agent-svid-A", key.ID())
			require.NotNil(t, key.Public())
		})
	}
}

func TestKeyTypeFromString(t *testing.T) {
	for _, tt := range []struct {
		name          string
		keyType       string
		expectKeyType keymanager.KeyType
		errMsg        string
	}{
		{name: "RSA 2048", keyType: "rsa-2048", expectKeyType: keymanager.RSA2048},
		{name: "RSA 4096", keyType: "rsa-4096", expectKeyType: keymanager.RSA4096},
		{name: "EC 256", keyType: "ec-p256", expectKeyType: keymanager.ECP256},
		{name: "EC 384", keyType: "ec-p384", expectKeyType: keymanager.ECP384},
		{name: "ML-DSA-44", keyType: "ml-dsa-44", expectKeyType: keymanager.MLDSA44},
		{name: "ML-DSA-65", keyType: "ml-dsa-65", expectKeyType: keymanager.MLDSA65},
		{name: "ML-DSA-87", keyType: "ml-dsa-87", expectKeyType: keymanager.MLDSA87},
		{
			name:          "unsupported type",
			keyType:       "Unsupported",
			expectKeyType: keymanager.KeyTypeUnset,
			errMsg:        "key type \"Unsupported\" is unknown; must be one of [rsa-2048, rsa-4096, ec-p256, ec-p384, ml-dsa-44, ml-dsa-65, ml-dsa-87]",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			keyType, err := keymanager.KeyTypeFromString(tt.keyType)
			require.Equal(t, tt.expectKeyType, keyType)
			if tt.errMsg != "" {
				require.EqualError(t, err, tt.errMsg)
				return
			}
			require.NoError(t, err)
		})
	}
}
