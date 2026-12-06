// keytype validates an X509-SVID or a JWT-SVID and prints the type of its key,
// using the names of the SPIRE key type configurables (e.g. "ec-p256"). It is
// used by integration tests to assert on key types without depending on the
// ML-DSA support of the openssl found on the host.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

const usage = `usage:
  keytype ca -bundle <PEM file> -id <trust domain SPIFFE ID>
      Verifies that the bundle holds a single X509 authority, which is a
      self-signed CA certificate for the trust domain, then prints its key
      type.
  keytype x509 -bundle <PEM file> -id <SPIFFE ID> [-key <file>] < X509-SVID
      Reads an X509-SVID from stdin, which is either PEM or base64 encoded DER
      and holds the leaf certificate followed by any intermediates. Verifies
      that it chains up to the X509 authorities in the bundle and that it is
      for the SPIFFE ID, then prints the key type of the leaf certificate.
      With -key, also verifies that the base64 encoded PKCS #8 private key in
      the file belongs to the leaf certificate.
  keytype jwt -bundle <JWKS file> -id <SPIFFE ID> -audience <audience> < JWT-SVID
      Reads a JWT-SVID from stdin. Verifies its signature with the key in the
      bundle that it names, that it has not expired, and that it is for the
      SPIFFE ID and the audience, then prints the type of the signing key.`

func main() {
	keyType, err := run(os.Args[1:], os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(keyType)
}

func run(args []string, stdin io.Reader) (string, error) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return "", errors.New("missing command")
	}

	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, usage) }
	bundlePath := fs.String("bundle", "", "")
	idString := fs.String("id", "", "")
	keyPath := fs.String("key", "", "")
	audience := fs.String("audience", "", "")
	if err := fs.Parse(args[1:]); err != nil {
		return "", err
	}

	id, err := spiffeid.FromString(*idString)
	if err != nil {
		return "", fmt.Errorf("invalid -id: %w", err)
	}
	bundle, err := os.ReadFile(*bundlePath)
	if err != nil {
		return "", fmt.Errorf("failed to read -bundle: %w", err)
	}
	input, err := io.ReadAll(stdin)
	if err != nil {
		return "", err
	}

	switch args[0] {
	case "ca":
		return validateX509Authority(bundle, id)
	case "x509":
		return validateX509SVID(input, bundle, id, *keyPath)
	case "jwt":
		return validateJWTSVID(input, bundle, id, *audience)
	default:
		fmt.Fprintln(os.Stderr, usage)
		return "", fmt.Errorf("unknown command %q", args[0])
	}
}

func validateX509Authority(bundlePEM []byte, id spiffeid.ID) (string, error) {
	certs, err := parseCertificates(bundlePEM)
	if err != nil {
		return "", err
	}
	if len(certs) != 1 {
		return "", fmt.Errorf("expected one X509 authority in the bundle, got %d", len(certs))
	}
	ca := certs[0]

	switch {
	case !ca.BasicConstraintsValid || !ca.IsCA:
		return "", errors.New("X509 authority is not a CA certificate")
	case ca.KeyUsage&x509.KeyUsageCertSign == 0:
		return "", errors.New("X509 authority is not allowed to sign certificates")
	case len(ca.URIs) != 1 || ca.URIs[0].String() != id.String():
		return "", fmt.Errorf("X509 authority is for %v instead of %q", ca.URIs, id)
	}
	if err := ca.CheckSignatureFrom(ca); err != nil {
		return "", fmt.Errorf("X509 authority is not self-signed: %w", err)
	}
	return publicKeyType(ca.PublicKey)
}

func validateX509SVID(input, bundlePEM []byte, id spiffeid.ID, keyPath string) (string, error) {
	certs, err := parseCertificates(input)
	if err != nil {
		return "", err
	}

	bundle, err := x509bundle.Parse(id.TrustDomain(), bundlePEM)
	if err != nil {
		return "", fmt.Errorf("failed to parse bundle: %w", err)
	}
	svidID, _, err := x509svid.Verify(certs, bundle)
	if err != nil {
		return "", fmt.Errorf("failed to verify X509-SVID: %w", err)
	}
	if svidID != id {
		return "", fmt.Errorf("X509-SVID is for %q instead of %q", svidID, id)
	}

	if keyPath != "" {
		if err := checkPrivateKey(keyPath, certs[0].PublicKey); err != nil {
			return "", err
		}
	}
	return publicKeyType(certs[0].PublicKey)
}

func parseCertificates(input []byte) ([]*x509.Certificate, error) {
	var der []byte
	if block, rest := pem.Decode(input); block != nil {
		for ; block != nil; block, rest = pem.Decode(rest) {
			der = append(der, block.Bytes...)
		}
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(string(bytes.TrimSpace(input)))
		if err != nil {
			return nil, fmt.Errorf("input is neither PEM nor base64 encoded DER: %w", err)
		}
	}

	certs, err := x509.ParseCertificates(der)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificates: %w", err)
	}
	if len(certs) == 0 {
		return nil, errors.New("input holds no certificate")
	}
	return certs, nil
}

func checkPrivateKey(keyPath string, publicKey crypto.PublicKey) error {
	keyBase64, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("failed to read -key: %w", err)
	}
	keyDER, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(keyBase64)))
	if err != nil {
		return fmt.Errorf("private key is not base64 encoded: %w", err)
	}
	key, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return fmt.Errorf("failed to parse private key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return fmt.Errorf("unsupported private key type %T", key)
	}
	keyPublic, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !keyPublic.Equal(publicKey) {
		return errors.New("private key does not belong to the X509-SVID")
	}
	return nil
}

func validateJWTSVID(input, bundleJWKS []byte, id spiffeid.ID, audience string) (string, error) {
	if audience == "" {
		return "", errors.New("missing -audience")
	}
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(bundleJWKS, &jwks); err != nil {
		return "", fmt.Errorf("failed to parse bundle: %w", err)
	}

	token, err := jwt.ParseSigned(strings.TrimSpace(string(input)), []jose.SignatureAlgorithm{
		jose.RS256, jose.ES256, jose.ES384, jose.MLDSA44, jose.MLDSA65, jose.MLDSA87,
	})
	if err != nil {
		return "", fmt.Errorf("failed to parse JWT-SVID: %w", err)
	}
	if len(token.Headers) != 1 {
		return "", fmt.Errorf("expected a JWT-SVID with one signature, got %d", len(token.Headers))
	}

	keyID := token.Headers[0].KeyID
	keys := jwks.Key(keyID)
	if len(keys) != 1 {
		return "", fmt.Errorf("expected one key with ID %q in the bundle, got %d", keyID, len(keys))
	}
	var claims jwt.Claims
	if err := token.Claims(keys[0].Key, &claims); err != nil {
		return "", fmt.Errorf("failed to verify JWT-SVID: %w", err)
	}
	if claims.Expiry == nil {
		return "", errors.New("JWT-SVID has no expiry")
	}
	if err := claims.Validate(jwt.Expected{
		Subject:     id.String(),
		AnyAudience: jwt.Audience{audience},
		Time:        time.Now(),
	}); err != nil {
		return "", fmt.Errorf("JWT-SVID is not valid: %w", err)
	}
	return publicKeyType(keys[0].Key)
}

func publicKeyType(publicKey crypto.PublicKey) (string, error) {
	switch publicKey := publicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("rsa-%d", publicKey.N.BitLen()), nil
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ec-p%d", publicKey.Curve.Params().BitSize), nil
	case *mldsa.PublicKey:
		switch publicKey.Parameters() {
		case mldsa.MLDSA44():
			return "ml-dsa-44", nil
		case mldsa.MLDSA65():
			return "ml-dsa-65", nil
		case mldsa.MLDSA87():
			return "ml-dsa-87", nil
		}
	}
	return "", fmt.Errorf("unsupported public key type %T", publicKey)
}
