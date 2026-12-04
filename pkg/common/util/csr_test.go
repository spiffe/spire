package util_test

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"net/url"
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/common/util"
	"github.com/spiffe/spire/test/testkey"
	"github.com/stretchr/testify/require"
)

func TestMakeCSR(t *testing.T) {
	spiffeID := spiffeid.RequireFromString("spiffe://example.org/workload")

	mldsa44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	for _, tt := range []struct {
		name string
		key  crypto.Signer
	}{
		{name: "RSA2048", key: testkey.NewRSA2048(t)},
		{name: "RSA4096", key: testkey.NewRSA4096(t)},
		{name: "EC256", key: testkey.NewEC256(t)},
		{name: "EC384", key: testkey.NewEC384(t)},
		{name: "MLDSA44", key: mldsa44},
		{name: "MLDSA65", key: mldsa65},
		{name: "MLDSA87", key: mldsa87},
	} {
		t.Run(tt.name, func(t *testing.T) {
			csrBytes, err := util.MakeCSR(tt.key, spiffeID)
			require.NoError(t, err)
			csr, err := x509.ParseCertificateRequest(csrBytes)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())
			require.Equal(t, []*url.URL{spiffeID.URL()}, csr.URIs)

			csrWithoutSANBytes, err := util.MakeCSRWithoutURISAN(tt.key)
			require.NoError(t, err)
			csrWithoutSAN, err := x509.ParseCertificateRequest(csrWithoutSANBytes)
			require.NoError(t, err)
			require.NoError(t, csrWithoutSAN.CheckSignature())
			require.Empty(t, csrWithoutSAN.URIs)
		})
	}
}
