package client

import (
	"testing"

	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdditionalAttributesFromProto(t *testing.T) {
	for _, tt := range []struct {
		name     string
		input    *types.Entry_AdditionalAttributes
		expected *common.RegistrationEntry_AdditionalAttributes
	}{
		{
			name:     "nil",
			input:    nil,
			expected: nil,
		},
		{
			name:     "empty",
			input:    &types.Entry_AdditionalAttributes{},
			expected: &common.RegistrationEntry_AdditionalAttributes{},
		},
		{
			name: "disable x509 svid prefetch",
			input: &types.Entry_AdditionalAttributes{
				DisableX509SvidPrefetch: true,
			},
			expected: &common.RegistrationEntry_AdditionalAttributes{
				DisableX509SvidPrefetch: true,
			},
		},
		{
			name: "jwt svid include jti",
			input: &types.Entry_AdditionalAttributes{
				JwtSvidIncludeJti: true,
			},
			expected: &common.RegistrationEntry_AdditionalAttributes{
				JwtSvidIncludeJti: true,
			},
		},
		{
			name: "all fields",
			input: &types.Entry_AdditionalAttributes{
				DisableX509SvidPrefetch: true,
				JwtSvidIncludeJti:       true,
			},
			expected: &common.RegistrationEntry_AdditionalAttributes{
				DisableX509SvidPrefetch: true,
				JwtSvidIncludeJti:       true,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, additionalAttributesFromProto(tt.input))
		})
	}
}

func TestSlicedEntryFromProtoPreservesAdditionalAttributes(t *testing.T) {
	entry, err := slicedEntryFromProto(&types.Entry{
		Id:        "entry-id",
		SpiffeId:  &types.SPIFFEID{TrustDomain: "example.org", Path: "/workload"},
		Selectors: []*types.Selector{{Type: "unix", Value: "uid:501"}},
		AdditionalAttributes: &types.Entry_AdditionalAttributes{
			DisableX509SvidPrefetch: true,
			JwtSvidIncludeJti:       true,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, &common.RegistrationEntry_AdditionalAttributes{
		DisableX509SvidPrefetch: true,
		JwtSvidIncludeJti:       true,
	}, entry.AdditionalAttributes)
}
