package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/common/bundleutil"
	"github.com/spiffe/spire/pkg/common/pemutil"
	"github.com/spiffe/spire/pkg/common/tlspolicy"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/spiffe/spire/test/fakes/fakedatastore"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestBundleUpdaterRequirePQKEM(t *testing.T) {
	required := tlspolicy.Policy{RequirePQKEM: true}
	listenerOnly := tlspolicy.Policy{TLSCfg: &tlspolicy.ParsedTLSConfig{CurvePreferences: []tls.CurveID{tls.CurveP256}}}
	for _, profile := range []EndpointProfileInfo{HTTPSWebProfile{}, HTTPSSPIFFEProfile{EndpointSPIFFEID: serverID}} {
		for _, tt := range []struct {
			name        string
			policy      tlspolicy.Policy
			curve       tls.CurveID
			wantFailure bool
		}{
			{"default", tlspolicy.Policy{}, tls.X25519, false},
			{"opportunistic", tlspolicy.Policy{}, tls.X25519MLKEM768, false},
			{"listener curves ignored", listenerOnly, tls.X25519, false},
			{"compatible", required, tls.X25519MLKEM768, false},
			{"classical only", required, tls.X25519, true},
		} {
			t.Run(profile.Name()+"/"+tt.name, func(t *testing.T) {
				ds := fakedatastore.New(t)
				endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = io.WriteString(w, `{"spiffe_sequence": 42}`)
				}))
				endpoint.Config.ErrorLog = log.New(io.Discard, "", 0)
				endpoint.TLS = &tls.Config{
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tt.curve},
				}
				if _, ok := profile.(HTTPSSPIFFEProfile); ok {
					cert, key := createServerCertificate(t, serverID)
					endpoint.TLS.Certificates = []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}}
					_, err := ds.CreateBundle(t.Context(), bundleutil.BundleProtoFromRootCA(trustDomain.IDString(), cert))
					require.NoError(t, err)
				}
				endpoint.StartTLS()
				defer endpoint.Close()

				config := BundleUpdaterConfig{
					TrustDomain:       trustDomain,
					DataStore:         ds,
					TLSPolicy:         tt.policy,
					TrustDomainConfig: TrustDomainConfig{EndpointURL: endpoint.URL, EndpointProfile: profile},
				}
				if _, ok := profile.(HTTPSWebProfile); ok {
					// Trust the test endpoint without changing the client's TLS policy or hostname verification.
					config.newClientHook = func(c ClientConfig) (Client, error) {
						c.mutateTransportHook = func(tr *http.Transport) {
							tr.TLSClientConfig.RootCAs = x509.NewCertPool()
							tr.TLSClientConfig.RootCAs.AddCert(endpoint.Certificate())
						}
						return NewClient(c)
					}
				}
				_, fetched, err := NewBundleUpdater(config).UpdateBundle(t.Context())
				if tt.wantFailure {
					require.ErrorContains(t, err, "handshake failure")
					require.Nil(t, fetched)
					return
				}
				require.NoError(t, err)
				require.NotNil(t, fetched)
				sequence, ok := fetched.SequenceNumber()
				require.True(t, ok)
				require.Equal(t, uint64(42), sequence)
			})
		}
	}
}

func TestBundleUpdaterUpdateBundle(t *testing.T) {
	bundle1 := spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{createCACertificate(t, "bundle1")})
	bundle1.SetRefreshHint(0)
	bundle1.SetSequenceNumber(42)
	bundle2 := spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{createCACertificate(t, "bundle2")})
	bundle2.SetRefreshHint(time.Minute)
	bundle2.SetSequenceNumber(77)

	testCases := []struct {
		// name of the test
		name string
		// trust domain
		trustDomain spiffeid.TrustDomain
		// the bundle prepopulated in the datastore and returned from Update()
		localBundle *spiffebundle.Bundle
		// the expected endpoint bundle returned from Update()
		endpointBundle *spiffebundle.Bundle
		// the bundle in the datastore after Update()
		storedBundle *spiffebundle.Bundle
		// the fake endpoint client
		client fakeClient
		// optional bootstrap bundle path
		bootstrapPath string
		// if set, the SPIFFE auth roots passed to the client must be this cert
		wantRootCA *x509.Certificate
		// the expected error returned from Update()
		err string
	}{
		{
			name:        "providing no bundle",
			trustDomain: trustDomain,
			err:         "local copy of bundle not found",
		},
		{
			name:           "bootstraps first fetch when local bundle is missing",
			trustDomain:    trustDomain,
			bootstrapPath:  writeBootstrapPEM(t, bundle1.X509Authorities()[0]),
			wantRootCA:     bundle1.X509Authorities()[0],
			endpointBundle: bundle2,
			storedBundle:   bundle2,
			client: fakeClient{
				bundle: bundle2,
			},
		},
		{
			name:          "bootstrap path is ignored when local bundle exists",
			trustDomain:   trustDomain,
			localBundle:   bundle1,
			bootstrapPath: filepath.Join(t.TempDir(), "missing.pem"),
			storedBundle:  bundle1,
			client: fakeClient{
				bundle: bundle1,
			},
		},
		{
			name:          "missing bootstrap file",
			trustDomain:   trustDomain,
			bootstrapPath: filepath.Join(t.TempDir(), "missing.pem"),
			err:           "failed to load bootstrap bundle",
		},
		{
			name:           "bundle has no changes",
			trustDomain:    trustDomain,
			localBundle:    bundle1,
			endpointBundle: nil,
			storedBundle:   bundle1,
			client: fakeClient{
				bundle: bundle1,
			},
		},
		{
			name:           "bundle changed",
			trustDomain:    trustDomain,
			localBundle:    bundle1,
			endpointBundle: bundle2,
			storedBundle:   bundle2,
			client: fakeClient{
				bundle: bundle2,
			},
		},
		{
			name:           "bundle fails to download",
			trustDomain:    trustDomain,
			localBundle:    bundle1,
			endpointBundle: nil,
			storedBundle:   bundle1,
			client: fakeClient{
				err: errors.New("ohno"),
			},
			err: "ohno",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			ds := fakedatastore.New(t)

			if testCase.localBundle != nil {
				localBundleProto, err := bundleutil.SPIFFEBundleToProto(testCase.localBundle)
				require.NoError(t, err)
				_, err = ds.CreateBundle(context.Background(), localBundleProto)
				require.NoError(t, err)
			}

			updater := NewBundleUpdater(BundleUpdaterConfig{
				DataStore:   ds,
				TrustDomain: testCase.trustDomain,
				TrustDomainConfig: TrustDomainConfig{
					EndpointURL: "ENDPOINT_ADDRESS",
					EndpointProfile: HTTPSSPIFFEProfile{
						EndpointSPIFFEID: trustDomain.ID(),
					},
					BootstrapBundlePath: testCase.bootstrapPath,
				},
				newClientHook: func(client ClientConfig) (Client, error) {
					if testCase.wantRootCA != nil {
						require.NotNil(t, client.SPIFFEAuth)
						require.Len(t, client.SPIFFEAuth.RootCAs, 1)
						require.Equal(t, testCase.wantRootCA.Raw, client.SPIFFEAuth.RootCAs[0].Raw)
					}
					return testCase.client, nil
				},
			})

			localBundle, endpointBundle, err := updater.UpdateBundle(context.Background())
			if testCase.err != "" {
				require.ErrorContains(t, err, testCase.err)
				return
			}
			require.NoError(t, err)
			if testCase.localBundle != nil {
				require.NotNil(t, localBundle)
				localBundleProto, err := bundleutil.SPIFFEBundleToProto(testCase.localBundle)
				require.NoError(t, err)
				localBundleResultProto, err := bundleutil.SPIFFEBundleToProto(localBundle)
				require.NoError(t, err)
				spiretest.RequireProtoEqual(t, localBundleProto, localBundleResultProto)
			} else {
				require.Nil(t, localBundle)
			}

			if testCase.endpointBundle != nil {
				require.NotNil(t, endpointBundle)
				endpointBundleProto, err := bundleutil.SPIFFEBundleToProto(testCase.endpointBundle)
				require.NoError(t, err)
				endpointBundleResultProto, err := bundleutil.SPIFFEBundleToProto(endpointBundle)
				require.NoError(t, err)
				spiretest.RequireProtoEqual(t, endpointBundleProto, endpointBundleResultProto)
			} else {
				require.Nil(t, endpointBundle)
			}

			bundle, err := ds.FetchBundle(context.Background(), testCase.trustDomain.IDString())
			require.NoError(t, err)
			if testCase.storedBundle != nil {
				require.NotNil(t, bundle)
				storedBundleProto, err := bundleutil.SPIFFEBundleToProto(testCase.storedBundle)
				require.NoError(t, err)
				spiretest.RequireProtoEqual(t, storedBundleProto, bundle)
			} else {
				require.Nil(t, bundle)
			}
		})
	}
}

func TestBundleUpdaterBootstrapCreateOnly(t *testing.T) {
	bootstrapCA := createCACertificate(t, "bootstrap")
	fetched := spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{createCACertificate(t, "fetched")})
	changed := spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{createCACertificate(t, "changed")})
	current := fetched

	ds := &countingDataStore{DataStore: fakedatastore.New(t)}
	updater := NewBundleUpdater(BundleUpdaterConfig{
		DataStore:   ds,
		TrustDomain: trustDomain,
		TrustDomainConfig: TrustDomainConfig{
			EndpointURL: "ENDPOINT_ADDRESS",
			EndpointProfile: HTTPSSPIFFEProfile{
				EndpointSPIFFEID: trustDomain.ID(),
			},
			BootstrapBundlePath: writeBootstrapPEM(t, bootstrapCA),
		},
		newClientHook: func(ClientConfig) (Client, error) {
			return fakeClient{bundle: current}, nil
		},
	})

	_, endpointBundle, err := updater.UpdateBundle(context.Background())
	require.NoError(t, err)
	require.NotNil(t, endpointBundle)
	require.Equal(t, 1, ds.creates)
	require.Equal(t, 0, ds.sets)

	current = changed
	_, endpointBundle, err = updater.UpdateBundle(context.Background())
	require.NoError(t, err)
	require.NotNil(t, endpointBundle)
	require.Equal(t, 1, ds.creates)
	require.Equal(t, 1, ds.sets)
}

type countingDataStore struct {
	datastore.DataStore
	creates int
	sets    int
}

func (d *countingDataStore) CreateBundle(ctx context.Context, b *common.Bundle) (*common.Bundle, error) {
	d.creates++
	return d.DataStore.CreateBundle(ctx, b)
}

func (d *countingDataStore) SetBundle(ctx context.Context, b *common.Bundle) (*common.Bundle, error) {
	d.sets++
	return d.DataStore.SetBundle(ctx, b)
}

func TestBundleUpdaterBootstrapCreateAlreadyExists(t *testing.T) {
	fetched := spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{createCACertificate(t, "fetched")})
	ds := &alreadyExistsDataStore{}
	updater := NewBundleUpdater(BundleUpdaterConfig{
		DataStore:   ds,
		TrustDomain: trustDomain,
		TrustDomainConfig: TrustDomainConfig{
			EndpointURL: "ENDPOINT_ADDRESS",
			EndpointProfile: HTTPSSPIFFEProfile{
				EndpointSPIFFEID: trustDomain.ID(),
			},
			BootstrapBundlePath: writeBootstrapPEM(t, createCACertificate(t, "bootstrap")),
		},
		newClientHook: func(ClientConfig) (Client, error) {
			return fakeClient{bundle: fetched}, nil
		},
	})

	localBundle, endpointBundle, err := updater.UpdateBundle(context.Background())
	require.ErrorContains(t, err, "failed to store fetched federated bundle")
	require.Nil(t, localBundle)
	require.Nil(t, endpointBundle)
	require.Equal(t, 1, ds.creates)
	require.Equal(t, 0, ds.sets)
}

func TestBundleUpdaterBootstrapDoesNotOverwriteIfBundleAppears(t *testing.T) {
	stored := spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{createCACertificate(t, "stored")})
	storedProto, err := bundleutil.SPIFFEBundleToProto(stored)
	require.NoError(t, err)
	fetched := spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{createCACertificate(t, "fetched")})

	ds := &authMissThenPresentDataStore{present: storedProto}
	updater := NewBundleUpdater(BundleUpdaterConfig{
		DataStore:   ds,
		TrustDomain: trustDomain,
		TrustDomainConfig: TrustDomainConfig{
			EndpointURL: "ENDPOINT_ADDRESS",
			EndpointProfile: HTTPSSPIFFEProfile{
				EndpointSPIFFEID: trustDomain.ID(),
			},
			BootstrapBundlePath: writeBootstrapPEM(t, createCACertificate(t, "bootstrap")),
		},
		newClientHook: func(ClientConfig) (Client, error) {
			return fakeClient{bundle: fetched}, nil
		},
	})

	localBundle, endpointBundle, err := updater.UpdateBundle(context.Background())
	require.NoError(t, err)
	require.NotNil(t, localBundle)
	require.Nil(t, endpointBundle)
	require.Equal(t, 1, ds.creates)
	require.Equal(t, 0, ds.sets)
	require.Equal(t, storedProto, ds.present)
}

func TestBundleUpdaterBootstrapRequiresSelfServingEndpoint(t *testing.T) {
	other := spiffeid.RequireTrustDomainFromString("other.test")
	ds := fakedatastore.New(t)
	updater := NewBundleUpdater(BundleUpdaterConfig{
		DataStore:   ds,
		TrustDomain: trustDomain,
		TrustDomainConfig: TrustDomainConfig{
			EndpointURL: "ENDPOINT_ADDRESS",
			EndpointProfile: HTTPSSPIFFEProfile{
				EndpointSPIFFEID: other.ID(),
			},
			BootstrapBundlePath: writeBootstrapPEM(t, createCACertificate(t, "bootstrap")),
		},
		newClientHook: func(ClientConfig) (Client, error) {
			t.Fatal("client must not be created when bootstrap is not self-serving")
			return nil, errors.New("unreachable")
		},
	})

	_, _, err := updater.UpdateBundle(context.Background())
	require.ErrorContains(t, err, "bootstrap bundle cannot be used because the endpoint SPIFFE ID is in a different trust domain")
}

func TestBundleUpdaterHTTPSWebFirstStoreUsesSet(t *testing.T) {
	fetched := spiffebundle.FromX509Authorities(trustDomain, []*x509.Certificate{createCACertificate(t, "fetched")})
	ds := &countingDataStore{DataStore: fakedatastore.New(t)}
	updater := NewBundleUpdater(BundleUpdaterConfig{
		DataStore:   ds,
		TrustDomain: trustDomain,
		TrustDomainConfig: TrustDomainConfig{
			EndpointURL:     "ENDPOINT_ADDRESS",
			EndpointProfile: HTTPSWebProfile{},
		},
		newClientHook: func(ClientConfig) (Client, error) {
			return fakeClient{bundle: fetched}, nil
		},
	})

	_, endpointBundle, err := updater.UpdateBundle(context.Background())
	require.NoError(t, err)
	require.NotNil(t, endpointBundle)
	require.Equal(t, 0, ds.creates)
	require.Equal(t, 1, ds.sets)
}

type alreadyExistsDataStore struct {
	datastore.DataStore
	creates int
	sets    int
}

func (d *alreadyExistsDataStore) FetchBundle(context.Context, string) (*common.Bundle, error) {
	return nil, nil
}

func (d *alreadyExistsDataStore) CreateBundle(context.Context, *common.Bundle) (*common.Bundle, error) {
	d.creates++
	return nil, status.Error(codes.AlreadyExists, "already exists")
}

func (d *alreadyExistsDataStore) SetBundle(context.Context, *common.Bundle) (*common.Bundle, error) {
	d.sets++
	return nil, errors.New("SetBundle must not run")
}

type authMissThenPresentDataStore struct {
	datastore.DataStore
	present *common.Bundle
	fetches int
	creates int
	sets    int
}

func (d *authMissThenPresentDataStore) FetchBundle(context.Context, string) (*common.Bundle, error) {
	d.fetches++
	if d.fetches == 1 {
		return nil, nil
	}
	return d.present, nil
}

func (d *authMissThenPresentDataStore) CreateBundle(context.Context, *common.Bundle) (*common.Bundle, error) {
	d.creates++
	return nil, status.Error(codes.AlreadyExists, "already exists")
}

func (d *authMissThenPresentDataStore) SetBundle(context.Context, *common.Bundle) (*common.Bundle, error) {
	d.sets++
	return nil, errors.New("SetBundle must not run")
}

func TestBundleUpdaterConfiguration(t *testing.T) {
	configs := []TrustDomainConfig{
		{
			EndpointURL:     "https://some-domain.test/webA",
			EndpointProfile: HTTPSWebProfile{},
		},
		{
			EndpointURL:     "https://some-domain.test/webB",
			EndpointProfile: HTTPSWebProfile{},
		},
		{
			EndpointURL: "https://some-domain.test/spiffeA",
			EndpointProfile: HTTPSSPIFFEProfile{
				EndpointSPIFFEID: spiffeid.RequireFromString("spiffe://some-domain.test/spiffeA"),
			},
		},
		{
			EndpointURL: "https://some-domain.test/spiffeB",
			EndpointProfile: HTTPSSPIFFEProfile{
				EndpointSPIFFEID: spiffeid.RequireFromString("spiffe://some-domain.test/spiffeB"),
			},
		},
	}

	updater := NewBundleUpdater(BundleUpdaterConfig{})

	for _, config := range configs {
		assert.True(t, updater.SetTrustDomainConfig(config), "config should have changed")
		assert.False(t, updater.SetTrustDomainConfig(config), "config should not have changed")
	}
}

type fakeClient struct {
	bundle *spiffebundle.Bundle
	err    error
}

func (c fakeClient) FetchBundle(context.Context) (*spiffebundle.Bundle, error) {
	return c.bundle, c.err
}

func writeBootstrapPEM(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bootstrap.pem")
	require.NoError(t, os.WriteFile(path, pemutil.EncodeCertificate(cert), 0600))
	return path
}

func createCACertificate(t *testing.T, cn string) *x509.Certificate {
	now := time.Now()
	cert, _ := spiretest.SelfSignCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    now,
		NotAfter:     now.Add(time.Hour),
		IsCA:         true,
		Subject:      pkix.Name{CommonName: cn},
	})
	return cert
}
