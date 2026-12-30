package jwtsvid

import (
	"fmt"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"
)

// AllowedSignatureAlgorithms is the full set of signature algorithms that
// SPIRE supports for JWT-SVIDs and WIT-SVIDs. It is the set of algorithms
// accepted when parsing tokens unless a component is configured with a more
// restrictive set (see ParseAllowedSignatureAlgorithms).
var AllowedSignatureAlgorithms = []jose.SignatureAlgorithm{
	jose.ES256,
	jose.ES384,
	jose.ES512,
	jose.RS256,
	jose.RS384,
	jose.RS512,
	jose.PS256,
	jose.PS384,
	jose.PS512,
	jose.MLDSA44,
	jose.MLDSA65,
	jose.MLDSA87,
}

// ParseAllowedSignatureAlgorithms converts a list of signature algorithm
// names, as used in configuration (e.g. "ES256" or "ML-DSA-44"), into the
// corresponding set of signature algorithms. Every name must belong to the
// set of algorithms supported by SPIRE (AllowedSignatureAlgorithms);
// duplicate names are dropped. If names is empty, the full set of supported
// algorithms is returned.
func ParseAllowedSignatureAlgorithms(names []string) ([]jose.SignatureAlgorithm, error) {
	if len(names) == 0 {
		return slices.Clone(AllowedSignatureAlgorithms), nil
	}

	algorithms := make([]jose.SignatureAlgorithm, 0, len(names))
	for _, name := range names {
		algorithm := jose.SignatureAlgorithm(name)
		if !slices.Contains(AllowedSignatureAlgorithms, algorithm) {
			return nil, fmt.Errorf("unsupported signature algorithm %q: must be one of %s", name, strings.Join(SupportedSignatureAlgorithmNames(), ", "))
		}
		if !slices.Contains(algorithms, algorithm) {
			algorithms = append(algorithms, algorithm)
		}
	}
	return algorithms, nil
}

// SupportedSignatureAlgorithmNames returns the names of the signature
// algorithms supported by SPIRE, as they are spelled in configuration.
func SupportedSignatureAlgorithmNames() []string {
	names := make([]string, 0, len(AllowedSignatureAlgorithms))
	for _, algorithm := range AllowedSignatureAlgorithms {
		names = append(names, string(algorithm))
	}
	return names
}

// SignatureAlgorithmsOrDefault returns algorithms, or the full set of
// supported algorithms if algorithms is empty.
func SignatureAlgorithmsOrDefault(algorithms []jose.SignatureAlgorithm) []jose.SignatureAlgorithm {
	if len(algorithms) == 0 {
		return AllowedSignatureAlgorithms
	}
	return algorithms
}
