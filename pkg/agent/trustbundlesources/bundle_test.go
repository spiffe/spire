package trustbundlesources

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/spire/pkg/agent/storage"
	"github.com/spiffe/spire/pkg/common/pemutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/test/fakes/fakeworkloadapi"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/spiffe/spire/test/util"
	"github.com/stretchr/testify/require"
)

func TestGetBundle(t *testing.T) {
	testTrustBundlePath := path.Join(util.ProjectRoot(), "conf/agent/dummy_root_ca.crt")
	testTBSPIFFE := `{
    "keys": [
        {
            "use": "x509-svid",
            "kty": "EC",
            "crv": "P-384",
            "x": "WjB-nSGSxIYiznb84xu5WGDZj80nL7W1c3zf48Why0ma7Y7mCBKzfQkrgDguI4j0",
            "y": "Z-0_tDH_r8gtOtLLrIpuMwWHoe4vbVBFte1vj6Xt6WeE8lXwcCvLs_mcmvPqVK9j",
            "x5c": [
                "MIIBzDCCAVOgAwIBAgIJAJM4DhRH0vmuMAoGCCqGSM49BAMEMB4xCzAJBgNVBAYTAlVTMQ8wDQYDVQQKDAZTUElGRkUwHhcNMTgwNTEzMTkzMzQ3WhcNMjMwNTEyMTkzMzQ3WjAeMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGU1BJRkZFMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEWjB+nSGSxIYiznb84xu5WGDZj80nL7W1c3zf48Why0ma7Y7mCBKzfQkrgDguI4j0Z+0/tDH/r8gtOtLLrIpuMwWHoe4vbVBFte1vj6Xt6WeE8lXwcCvLs/mcmvPqVK9jo10wWzAdBgNVHQ4EFgQUh6XzV6LwNazA+GTEVOdu07o5yOgwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwGQYDVR0RBBIwEIYOc3BpZmZlOi8vbG9jYWwwCgYIKoZIzj0EAwQDZwAwZAIwE4Me13qMC9i6Fkx0h26y09QZIbuRqA9puLg9AeeAAyo5tBzRl1YL0KNEp02VKSYJAjBdeJvqjJ9wW55OGj1JQwDFD7kWeEB6oMlwPbI/5hEY3azJi16I0uN1JSYTSWGSqWc="
            ]
        }
    ]
}`
	cases := []struct {
		msg                          string
		insecureBootstrap            bool
		error                        bool
		trustBundlePath              string
		trustBundleFormat            string
		trustBundleURL               bool
		trustBundleSocket            string
		trustBundleWorkloadAPI       bool
		workloadAPIServedTrustDomain string
		trustBundleWorkloadAPIAddr   string
	}{
		{
			msg:               "insecure mode",
			insecureBootstrap: true,
			error:             false,
		},
		{
			msg:               "from file",
			insecureBootstrap: false,
			error:             false,
			trustBundlePath:   testTrustBundlePath,
			trustBundleFormat: BundleFormatPEM,
		},
		{
			msg:               "from file wrong format",
			insecureBootstrap: false,
			error:             true,
			trustBundlePath:   testTrustBundlePath,
			trustBundleFormat: BundleFormatSPIFFE,
		},
		{
			msg:               "from file that doesn't exist",
			insecureBootstrap: false,
			error:             true,
			trustBundlePath:   "doesnotexist",
			trustBundleFormat: BundleFormatPEM,
		},
		{
			msg:               "from url ok",
			insecureBootstrap: false,
			error:             false,
			trustBundleURL:    true,
			trustBundleFormat: BundleFormatSPIFFE,
		},
		{
			msg:               "from url socket, fail",
			insecureBootstrap: false,
			error:             true,
			trustBundleURL:    true,
			trustBundleFormat: BundleFormatSPIFFE,
			trustBundleSocket: "doesnotexist",
		},
		{
			msg:                          "from spiffe workload api ok",
			insecureBootstrap:            false,
			error:                        false,
			trustBundleWorkloadAPI:       true,
			workloadAPIServedTrustDomain: "example.org",
		},
		{
			msg:                          "from spiffe workload api wrong trust domain",
			insecureBootstrap:            false,
			error:                        true,
			trustBundleWorkloadAPI:       true,
			workloadAPIServedTrustDomain: "otherdomain.test",
		},
		{
			msg:                        "from spiffe workload api that doesn't exist",
			insecureBootstrap:          false,
			error:                      true,
			trustBundleWorkloadAPIAddr: "unix:///doesnotexist",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.msg, func(t *testing.T) {
			var err error
			c := Config{
				InsecureBootstrap:     testCase.insecureBootstrap,
				TrustBundlePath:       testCase.trustBundlePath,
				TrustBundleFormat:     testCase.trustBundleFormat,
				TrustBundleUnixSocket: testCase.trustBundleSocket,
			}
			testServer := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, testTBSPIFFE)
				}))
			if testCase.trustBundleURL {
				c.TrustBundleURL = testServer.URL
			}
			if testCase.trustBundleWorkloadAPI {
				certs, err := pemutil.LoadCertificates(testTrustBundlePath)
				require.NoError(t, err)
				var bundleDER []byte
				for _, cert := range certs {
					bundleDER = append(bundleDER, cert.Raw...)
				}
				wlAPI := fakeworkloadapi.New(t, &fakeworkloadapi.FakeRequest{
					Req: &workload.X509BundlesRequest{},
					Resp: &workload.X509BundlesResponse{
						Bundles: map[string][]byte{testCase.workloadAPIServedTrustDomain: bundleDER},
					},
				})
				c.TrustBundleSpiffeWorkloadAPI = getWorkloadAPITestAddress(wlAPI.Addr().String())
			}
			if testCase.trustBundleWorkloadAPIAddr != "" {
				c.TrustBundleSpiffeWorkloadAPI = testCase.trustBundleWorkloadAPIAddr
			}
			if c.TrustBundleSpiffeWorkloadAPI != "" {
				c.TrustDomain = "example.org"
			}
			log, _ := test.NewNullLogger()
			tbs := New(&c, log)
			dir := spiretest.TempDir(t)
			sto := openStorage(t, dir)
			tbs.SetMetrics(&telemetry.Blackhole{})
			err = tbs.SetStorage(sto)
			require.NoError(t, err)

			trustBundle, insecureBootstrap, err := tbs.GetBundle()
			if testCase.error {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.Equal(t, insecureBootstrap, testCase.insecureBootstrap)
				if testCase.trustBundlePath != "" {
					require.Len(t, trustBundle, 1)
				}
			}
		})
	}
}

func TestDownloadTrustBundle(t *testing.T) {
	testTB, _ := os.ReadFile(path.Join(util.ProjectRoot(), "conf/agent/dummy_root_ca.crt"))
	testTBSPIFFE := `{
    "keys": [
        {
            "use": "x509-svid",
            "kty": "EC",
            "crv": "P-384",
            "x": "WjB-nSGSxIYiznb84xu5WGDZj80nL7W1c3zf48Why0ma7Y7mCBKzfQkrgDguI4j0",
            "y": "Z-0_tDH_r8gtOtLLrIpuMwWHoe4vbVBFte1vj6Xt6WeE8lXwcCvLs_mcmvPqVK9j",
            "x5c": [
                "MIIBzDCCAVOgAwIBAgIJAJM4DhRH0vmuMAoGCCqGSM49BAMEMB4xCzAJBgNVBAYTAlVTMQ8wDQYDVQQKDAZTUElGRkUwHhcNMTgwNTEzMTkzMzQ3WhcNMjMwNTEyMTkzMzQ3WjAeMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGU1BJRkZFMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEWjB+nSGSxIYiznb84xu5WGDZj80nL7W1c3zf48Why0ma7Y7mCBKzfQkrgDguI4j0Z+0/tDH/r8gtOtLLrIpuMwWHoe4vbVBFte1vj6Xt6WeE8lXwcCvLs/mcmvPqVK9jo10wWzAdBgNVHQ4EFgQUh6XzV6LwNazA+GTEVOdu07o5yOgwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwGQYDVR0RBBIwEIYOc3BpZmZlOi8vbG9jYWwwCgYIKoZIzj0EAwQDZwAwZAIwE4Me13qMC9i6Fkx0h26y09QZIbuRqA9puLg9AeeAAyo5tBzRl1YL0KNEp02VKSYJAjBdeJvqjJ9wW55OGj1JQwDFD7kWeEB6oMlwPbI/5hEY3azJi16I0uN1JSYTSWGSqWc="
            ]
        }
    ]
}`

	cases := []struct {
		msg               string
		status            int
		fileContents      string
		format            string
		expectDownloadErr string
		expectParseError  bool
		unixSocket        bool
	}{
		{
			msg:               "if URL is not found, should be an error",
			status:            http.StatusNotFound,
			fileContents:      "",
			format:            BundleFormatPEM,
			expectDownloadErr: "error downloading trust bundle: 404 Not Found",
			expectParseError:  false,
			unixSocket:        false,
		},
		{
			msg:               "if URL returns error 500, should be an error",
			status:            http.StatusInternalServerError,
			fileContents:      "",
			format:            BundleFormatPEM,
			expectDownloadErr: "error downloading trust bundle: 500 Internal Server Error",
			expectParseError:  false,
			unixSocket:        false,
		},
		{
			msg:               "if file is not parseable, should be an error",
			status:            http.StatusOK,
			fileContents:      "NON PEM PARSEABLE TEXT HERE",
			format:            BundleFormatPEM,
			expectDownloadErr: "",
			expectParseError:  true,
			unixSocket:        false,
		},
		{
			msg:               "if file is empty, should be an error",
			status:            http.StatusOK,
			fileContents:      "",
			format:            BundleFormatPEM,
			expectDownloadErr: "",
			expectParseError:  true,
			unixSocket:        false,
		},
		{
			msg:               "if file is valid, should not be an error",
			status:            http.StatusOK,
			fileContents:      string(testTB),
			format:            BundleFormatPEM,
			expectDownloadErr: "",
			expectParseError:  false,
			unixSocket:        false,
		},
		{
			msg:               "if file is not parseable, format is SPIFFE, should not be an error",
			status:            http.StatusOK,
			fileContents:      "[}",
			format:            BundleFormatSPIFFE,
			expectDownloadErr: "",
			expectParseError:  true,
			unixSocket:        false,
		},
		{
			msg:               "if file is valid, format is SPIFFE, should not be an error",
			status:            http.StatusOK,
			fileContents:      testTBSPIFFE,
			format:            BundleFormatSPIFFE,
			expectDownloadErr: "",
			expectParseError:  false,
			unixSocket:        false,
		},
		{
			msg:               "if file is too large, should be an error",
			status:            http.StatusOK,
			fileContents:      string(testTB) + strings.Repeat("A", maxTrustBundleSize),
			format:            BundleFormatPEM,
			expectDownloadErr: fmt.Sprintf("exceeds %d bytes", maxTrustBundleSize),
			expectParseError:  false,
			unixSocket:        false,
		},
		{
			msg:               "if file is valid, format is SPIFFE, unix socket true, should not be an error",
			status:            http.StatusOK,
			fileContents:      testTBSPIFFE,
			format:            BundleFormatSPIFFE,
			expectDownloadErr: "",
			expectParseError:  false,
			unixSocket:        true,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.msg, func(t *testing.T) {
			var unixSocket string
			var err error
			var bundleBytes []byte
			if testCase.unixSocket {
				tempDir, err := os.MkdirTemp("", "my-temp-dir-*")
				require.NoError(t, err)
				defer os.RemoveAll(tempDir)
				unixSocket = filepath.Join(tempDir, "socket")
			}
			testServer := httptest.NewUnstartedServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(testCase.status)
					_, _ = io.WriteString(w, testCase.fileContents)
					// if err != nil {
					// 	return
					// }
				}))
			if testCase.unixSocket {
				testServer.Listener, err = net.Listen("unix", unixSocket)
				require.NoError(t, err)
				testServer.Start()
				bundleBytes, err = downloadTrustBundle("http://localhost/trustbundle", unixSocket)
			} else {
				testServer.Start()
				bundleBytes, err = downloadTrustBundle(testServer.URL, "")
			}
			if testCase.expectDownloadErr != "" {
				require.ErrorContains(t, err, testCase.expectDownloadErr)
			} else {
				require.NoError(t, err)

				_, err := parseTrustBundle(bundleBytes, testCase.format)
				if testCase.expectParseError {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
			}
		})
	}
}

func getWorkloadAPITestAddress(path string) string {
	if runtime.GOOS == "windows" {
		return "npipe:" + strings.TrimPrefix(path, `\\.\pipe\`)
	}
	return "unix://" + path
}

func openStorage(t *testing.T, dir string) storage.Storage {
	sto, err := storage.Open(dir)
	require.NoError(t, err)
	return sto
}

// TestSetSuccessKeepsCachedBundle covers marking success when no trust
// bundle was fetched in this process, so the cached bundle must be kept
// (see issue #7399).
func TestSetSuccessKeepsCachedBundle(t *testing.T) {
	certs, err := pemutil.LoadCertificates(path.Join(util.ProjectRoot(), "conf/agent/dummy_root_ca.crt"))
	require.NoError(t, err)
	require.NotEmpty(t, certs)

	setup := func(t *testing.T) (*Bundle, storage.Storage, *test.Hook) {
		sto := openStorage(t, spiretest.TempDir(t))
		// State left behind by a previous successful bootstrap: a cached
		// bundle, UseRebootstrap, and an unset start time.
		require.NoError(t, sto.StoreBundle(certs))
		require.NoError(t, sto.StoreBootstrapState(UseRebootstrap, time.Time{}, 0))

		log, hook := test.NewNullLogger()
		tbs := New(&Config{}, log)
		tbs.SetMetrics(&telemetry.Blackhole{})
		require.NoError(t, tbs.SetStorage(sto))
		return &tbs, sto, hook
	}

	requireCached := func(t *testing.T, sto storage.Storage) {
		cached, err := sto.LoadBundle()
		require.NoError(t, err)
		require.Len(t, cached, len(certs))
	}

	t.Run("no bootstrap in progress", func(t *testing.T) {
		tbs, sto, hook := setup(t)

		require.NoError(t, tbs.SetSuccessIfRunning())

		requireCached(t, sto)
		for _, entry := range hook.AllEntries() {
			require.NotContains(t, entry.Message, "Success after")
		}
	})

	t.Run("start time set but nothing fetched", func(t *testing.T) {
		tbs, sto, _ := setup(t)

		startTime, err := tbs.GetStartTime()
		require.NoError(t, err)
		require.False(t, startTime.IsZero())

		require.NoError(t, tbs.SetSuccessIfRunning())

		requireCached(t, sto)
		_, startTime, _, err = sto.LoadBootstrapState()
		require.NoError(t, err)
		require.True(t, startTime.IsZero())
	})
}
