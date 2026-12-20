package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/gorilla/handlers"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/common/bundleutil"
	"github.com/spiffe/spire/pkg/common/cryptoutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
)

const (
	keyUse = "sig"

	// defaultSPIFFEBundleRefreshHint is the refresh hint served by the SPIFFE
	// bundle endpoint when the source does not provide one.
	defaultSPIFFEBundleRefreshHint = 5 * time.Minute
)

// defaultIDTokenSigningAlgValuesSupported is the set of signing algorithms
// advertised in the discovery document when no signing algorithms are
// configured.
var defaultIDTokenSigningAlgValuesSupported = []string{"RS256", "ES256", "ES384", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}

type Handler struct {
	source              JWKSSource
	domainPolicy        DomainPolicy
	allowInsecureScheme bool
	setKeyUse           bool
	log                 logrus.FieldLogger
	jwtIssuer           *url.URL
	jwksURI             *url.URL
	serverPathPrefix    string

	idTokenSigningAlgValuesSupported []string

	http.Handler
}

func NewHandler(log logrus.FieldLogger, domainPolicy DomainPolicy, source JWKSSource, allowInsecureScheme, setKeyUse bool, jwtIssuer, jwksURI *url.URL, serverPathPrefix string, spiffeBundleEnabled bool, signingAlgorithms []string) (*Handler, error) {
	if serverPathPrefix == "" {
		serverPathPrefix = "/"
	}

	// Only advertise the configured signing algorithms, keeping the order
	// of the default set. If none are configured, advertise them all.
	advertisedAlgorithms := defaultIDTokenSigningAlgValuesSupported
	if len(signingAlgorithms) > 0 {
		advertisedAlgorithms = slices.DeleteFunc(slices.Clone(defaultIDTokenSigningAlgValuesSupported), func(alg string) bool {
			return !slices.Contains(signingAlgorithms, alg)
		})
	}

	h := &Handler{
		domainPolicy:        domainPolicy,
		source:              source,
		allowInsecureScheme: allowInsecureScheme,
		setKeyUse:           setKeyUse,
		log:                 log,
		jwtIssuer:           jwtIssuer,
		jwksURI:             jwksURI,
		serverPathPrefix:    serverPathPrefix,

		idTokenSigningAlgValuesSupported: advertisedAlgorithms,
	}

	mux := http.NewServeMux()
	wkPath, err := url.JoinPath(serverPathPrefix, "/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	jwksPath, err := url.JoinPath(serverPathPrefix, "/keys")
	if err != nil {
		return nil, err
	}

	mux.Handle(wkPath, handlers.ProxyHeaders(http.HandlerFunc(h.serveWellKnown)))
	mux.Handle(jwksPath, http.HandlerFunc(h.serveKeys))

	// The SPIFFE bundle endpoint is opt-in. When it is not enabled the path
	// is not registered at all, so requests for it are answered with a 404.
	if spiffeBundleEnabled {
		spiffeBundlePath, err := url.JoinPath(serverPathPrefix, "/spiffe/bundle")
		if err != nil {
			return nil, err
		}
		mux.Handle(spiffeBundlePath, http.HandlerFunc(h.serveSPIFFEBundle))
	}

	h.Handler = mux
	return h, nil
}

func (h *Handler) serveWellKnown(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	urlScheme := "https"
	if h.allowInsecureScheme && r.TLS == nil && r.URL.Scheme != "https" {
		urlScheme = "http"
	}

	issuerURL := h.jwtIssuer
	if h.jwtIssuer == nil {
		issuerURL = &url.URL{
			Scheme: urlScheme,
			Host:   r.Host,
		}
		if h.serverPathPrefix != "/" {
			issuerURL.Path = h.serverPathPrefix
		}
	}

	var jwksURI *url.URL
	switch {
	case h.jwksURI != nil:
		jwksURI = h.jwksURI
	case h.jwtIssuer != nil:
		// If jwksIsser is set but not jwksURI, fall back to 1.11.1 behavior until we can remove jwksIssuer leaking into jwksURI in 1.13.0
		keysPath, err := url.JoinPath(h.jwtIssuer.Path, "keys")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		jwksURI = &url.URL{
			Scheme: h.jwtIssuer.Scheme,
			Host:   h.jwtIssuer.Host,
			Path:   keysPath,
		}
	default:
		keysPath, err := url.JoinPath(h.serverPathPrefix, "keys")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		jwksURI = &url.URL{
			Scheme: urlScheme,
			Host:   r.Host,
			Path:   keysPath,
		}
	}

	if err := h.verifyHost(r.Host); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	doc := struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`

		// The following are required fields that we'll just hardcode response
		// to based on SPIRE capabilities, etc.
		AuthorizationEndpoint            string   `json:"authorization_endpoint"`
		ResponseTypesSupported           []string `json:"response_types_supported"`
		SubjectTypesSupported            []string `json:"subject_types_supported"`
		IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	}{
		Issuer:  issuerURL.String(),
		JWKSURI: jwksURI.String(),

		AuthorizationEndpoint:            "",
		ResponseTypesSupported:           []string{"id_token"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: h.idTokenSigningAlgValuesSupported,
	}

	docBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		http.Error(w, "failed to marshal document", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	_, _ = w.Write(docBytes)
}

func (h *Handler) serveKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	jwks, modTime, ok := h.source.FetchKeySet()
	if !ok {
		http.Error(w, "document not available", http.StatusInternalServerError)
		return
	}

	if len(jwks.Keys) == 0 {
		http.Error(w, "jwt not supported/enabled in this service", http.StatusNotImplemented)
		return
	}

	// The source returns the same key set to every caller, so enrich a copy
	// of the keys rather than writing to the shared set.
	keys := h.enrichJwksKeys(slices.Clone(jwks.Keys))

	jwksBytes, err := json.MarshalIndent(jose.JSONWebKeySet{Keys: keys}, "", "  ")
	if err != nil {
		http.Error(w, "failed to marshal JWKS", http.StatusInternalServerError)
		return
	}

	// Disable caching
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	http.ServeContent(w, r, "keys", modTime, bytes.NewReader(jwksBytes))
}

// serveSPIFFEBundle serves the full trust bundle in the SPIFFE bundle format,
// i.e. both the X.509 and JWT authorities, tagged with their SPIFFE use.
// Unlike the keys endpoint, the document is suitable for consumption by a
// SPIRE Server configured to federate with this trust domain.
func (h *Handler) serveSPIFFEBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	bundle, modTime, ok := h.source.FetchBundle()
	if !ok {
		http.Error(w, "document not available", http.StatusInternalServerError)
		return
	}

	if bundle.Empty() {
		http.Error(w, "no keys available in this service", http.StatusNotImplemented)
		return
	}

	// The refresh hint conveyed by the source is used when it provides one,
	// otherwise a default is served.
	refreshHint, ok := bundle.RefreshHint()
	if !ok || refreshHint <= 0 {
		refreshHint = defaultSPIFFEBundleRefreshHint
	}

	bundleBytes, err := bundleutil.Marshal(bundle, bundleutil.OverrideRefreshHint(refreshHint))
	if err != nil {
		http.Error(w, "failed to marshal bundle", http.StatusInternalServerError)
		return
	}

	// Disable caching
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")

	w.Header().Set("Content-Type", "application/json")
	http.ServeContent(w, r, "bundle", modTime, bytes.NewReader(bundleBytes))
}

func (h *Handler) verifyHost(host string) error {
	// Obtain the domain name from the host value, which comes from the
	// request, or is pulled from the X-Forwarded-Host header (via the
	// ProxyHeaders middleware). The value may be in host or host:port form.
	domain, _, err := net.SplitHostPort(host)
	if err != nil {
		// `Host` was not in the host:port form.
		domain = host
	}
	return h.domainPolicy(domain)
}

func (h *Handler) enrichJwksKeys(jwkKeys []jose.JSONWebKey) []jose.JSONWebKey {
	if h.setKeyUse {
		for i := range jwkKeys {
			jwkKeys[i].Use = keyUse
		}
	}
	for i, k := range jwkKeys {
		alg, err := cryptoutil.JoseAlgFromPublicKey(k.Key)
		if err != nil {
			h.log.WithFields(logrus.Fields{
				telemetry.Kid: k.KeyID,
			}).WithError(err).Errorf("Failed to get public key algorithm")
		}
		jwkKeys[i].Algorithm = string(alg)
	}
	return jwkKeys
}
