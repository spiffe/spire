package jwtsvid

import (
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

func TestParseAllowedSignatureAlgorithms(t *testing.T) {
	for _, tt := range []struct {
		name     string
		names    []string
		expected []jose.SignatureAlgorithm
		err      string
	}{
		{
			name:     "empty list returns all supported algorithms",
			names:    nil,
			expected: AllowedSignatureAlgorithms,
		},
		{
			name:     "subset of supported algorithms",
			names:    []string{"ES256", "ES384"},
			expected: []jose.SignatureAlgorithm{jose.ES256, jose.ES384},
		},
		{
			name:     "ML-DSA algorithms",
			names:    []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"},
			expected: []jose.SignatureAlgorithm{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87},
		},
		{
			name:     "duplicates are dropped",
			names:    []string{"RS256", "ES256", "RS256"},
			expected: []jose.SignatureAlgorithm{jose.RS256, jose.ES256},
		},
		{
			name:  "unsupported algorithm",
			names: []string{"ES256", "HS256"},
			err:   `unsupported signature algorithm "HS256"`,
		},
		{
			name:  "unknown algorithm",
			names: []string{"EdDSA"},
			err:   `unsupported signature algorithm "EdDSA"`,
		},
		{
			name:  "names are case sensitive",
			names: []string{"es256"},
			err:   `unsupported signature algorithm "es256"`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			algorithms, err := ParseAllowedSignatureAlgorithms(tt.names)
			if tt.err != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.expected, algorithms)
		})
	}
}
