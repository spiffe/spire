//go:build windows

package x509

import (
	"github.com/spiffe/spire/test/clitest"
)

var (
	expectedUsage = `Usage of x509 mint:
  -dns value
    	DNS name that will be included in SVID. Can be used more than once.
  -keyType string
    	Key type of the X509-SVID private key (rsa-2048, rsa-4096, ec-p256, ec-p384, ml-dsa-44, ml-dsa-65, ml-dsa-87) (default "ec-p384")` + clitest.AddrOutputForCasesWhereOptionsStartWithS +
		`  -spiffeID string
    	SPIFFE ID of the X509-SVID
  -ttl duration
    	TTL of the X509-SVID
  -write string
    	Directory to write output to instead of stdout
`
)
