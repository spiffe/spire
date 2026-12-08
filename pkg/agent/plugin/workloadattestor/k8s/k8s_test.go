package k8s

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/spiffe/go-spiffe/v2/exp/proto/spiffe/broker"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	workloadattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/workloadattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/spiffe/spire/pkg/agent/broker/brokercontext"
	"github.com/spiffe/spire/pkg/agent/common/sigstore"
	"github.com/spiffe/spire/pkg/agent/plugin/workloadattestor"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/common/pemutil"
	"github.com/spiffe/spire/pkg/common/util"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/spiffe/spire/test/clock"
	"github.com/spiffe/spire/test/plugintest"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	pid = 123

	testBrokerID = "spiffe://example.org/broker"

	testPollRetryInterval = time.Second

	podListFilePath           = "testdata/pod_list.json"
	podListNotRunningFilePath = "testdata/pod_list_not_running.json"
	podListFailedFilePath     = "testdata/pod_list_failed.json"
	podListSucceededFilePath  = "testdata/pod_list_succeeded.json"

	certPath = "cert.pem"
	keyPath  = "key.pem"
)

var (
	testBrokerSPIFFEID = spiffeid.RequireFromString(testBrokerID)

	clientKey, _ = pemutil.ParseECPrivateKey([]byte(`-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgNRa/6HIy0uwQe8iG
Kz24zEvwGiIsTDPHzrLUaml1hQ6hRANCAATz6vtJYIvPM0KOqKpdDPlsOw09hZ8P
Smpe/sa+wRV0Nt8c39deep4bl+GKUuptzv998wSl6vI/NYnZW9rGbxMU
-----END PRIVATE KEY-----
`))

	kubeletKey, _ = pemutil.ParseECPrivateKey([]byte(`-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWjgGFx4zuQMXcXrk
AyIlgLJ/QQypapKXYPr4kLuFWFShRANCAARFfHk9kz/bGtZfcIhJpzvnSnKbSvuK
FwOGLt+I3+9beT0vo+pn9Rq0squewFYe3aJbwpkyfP2xOovQCdm4PC8y
-----END PRIVATE KEY-----
`))
	imageID          = "docker-pullable://localhost/spiffe/blog@sha256:0cfdaced91cb46dd7af48309799a3c351e4ca2d5e1ee9737ca0cbd932cb79898"
	testPodSelectors = []*common.Selector{
		{Type: "k8s", Value: "node-name:k8s-node-1"},
		{Type: "k8s", Value: "ns:default"},
		{Type: "k8s", Value: "pod-image-count:2"},
		{Type: "k8s", Value: "pod-image:docker-pullable://localhost/spiffe/blog@sha256:0cfdaced91cb46dd7af48309799a3c351e4ca2d5e1ee9737ca0cbd932cb79898"},
		{Type: "k8s", Value: "pod-image:docker-pullable://localhost/spiffe/ghostunnel@sha256:b2fc20676c92a433b9a91f3f4535faddec0c2c3613849ac12f02c1d5cfcd4c3a"},
		{Type: "k8s", Value: "pod-image:localhost/spiffe/blog:latest"},
		{Type: "k8s", Value: "pod-image:localhost/spiffe/ghostunnel:latest"},
		{Type: "k8s", Value: "pod-init-image-count:0"},
		{Type: "k8s", Value: "pod-label:k8s-app:blog"},
		{Type: "k8s", Value: "pod-label:version:v0"},
		{Type: "k8s", Value: "pod-name:blog-24ck7"},
		{Type: "k8s", Value: "pod-owner-uid:ReplicationController:2c401175-b29f-11e7-9350-020968147796"},
		{Type: "k8s", Value: "pod-owner:ReplicationController:blog"},
		{Type: "k8s", Value: "pod-uid:2c48913c-b29f-11e7-9350-020968147796"},
		{Type: "k8s", Value: "sa:default"},
	}
	testContainerSelectors = []*common.Selector{
		{Type: "k8s", Value: "container-image:docker-pullable://localhost/spiffe/blog@sha256:0cfdaced91cb46dd7af48309799a3c351e4ca2d5e1ee9737ca0cbd932cb79898"},
		{Type: "k8s", Value: "container-image:localhost/spiffe/blog:latest"},
		{Type: "k8s", Value: "container-name:blog"},
	}
	testPodAndContainerSelectors = append(testPodSelectors, testContainerSelectors...)

	sigstoreSelectors = []*common.Selector{
		{Type: "k8s", Value: "sigstore:selector"},
	}
)

type attestResult struct {
	selectors []*common.Selector
	err       error
}

// trackedKubeClient gives tests a pointer identity to compare without
// comparing controller-runtime fake client internals, which are not comparable.
type trackedKubeClient struct {
	client.Client
}

func TestPlugin(t *testing.T) {
	spiretest.Run(t, new(Suite))
}

type Suite struct {
	spiretest.Suite

	dir   string
	clock *clock.Mock

	podListMu sync.RWMutex
	podList   [][]byte

	env map[string]string

	// kubelet stuff
	server      *httptest.Server
	kubeletCert *x509.Certificate
	clientCert  *x509.Certificate

	oc *osConfig
}

func (s *Suite) SetupTest() {
	s.dir = s.TempDir()
	s.writeFile(defaultTokenPath, "default-token")
	s.clock = clock.NewMock(s.T())
	s.server = nil
	s.podList = nil
	s.env = map[string]string{}

	s.oc = createOSConfig()
}

func (s *Suite) TearDownTest() {
	s.clock.Add(time.Minute)
	s.setServer(nil)
	os.RemoveAll(s.dir)
}

func (s *Suite) TestAttestWithPidInPod() {
	s.startInsecureKubelet()
	p := s.loadInsecurePlugin()

	s.requireAttestSuccessWithPod(p)
}

func (s *Suite) TestAttestWithPidDoesNotRunBrokerRBAC() {
	s.startInsecureKubelet()
	var reviews []authv1.SubjectAccessReview
	p := s.loadInsecurePluginWithBrokerAndKubeClient(fakeKubeClientWithSubjectAccessReview(false, &reviews))

	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	selectors, err := p.Attest(context.Background(), pid)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodAndContainerSelectors, selectors)
	s.Require().Empty(reviews)
}

func (s *Suite) TestAttestWithBrokerCallerDoesNotRunBrokerRBACWhenPermissive() {
	s.startInsecureKubelet()
	var reviews []authv1.SubjectAccessReview
	p := s.loadRawInsecurePluginWithBrokerAndKubeClient(fakeKubeClientWithSubjectAccessReview(false, &reviews))

	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	resp, err := p.Attest(testBrokerContext(), &workloadattestorv1.AttestRequest{Pid: int32(pid)})
	s.Require().NoError(err)
	s.requireSelectorValuesEqual(testPodAndContainerSelectors, resp.GetSelectorValues())
	s.Require().Empty(reviews)
}

func (s *Suite) TestAttestWithBrokerCallerRunsBrokerRBACWhenEnforced() {
	s.startInsecureKubelet()
	var reviews []authv1.SubjectAccessReview
	p := s.loadRawInsecurePluginWithEnforcedAccessPolicyAndKubeClient(fakeKubeClientWithSubjectAccessReview(true, &reviews))

	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	resp, err := p.Attest(testBrokerContext(), &workloadattestorv1.AttestRequest{Pid: int32(pid)})
	s.Require().NoError(err)
	s.requireSelectorValuesEqual(testPodAndContainerSelectors, resp.GetSelectorValues())
	s.Require().Len(reviews, 1)

	review := reviews[0]
	assert.Equal(s.T(), testBrokerID, review.Spec.User)
	assert.Empty(s.T(), review.Spec.Groups)
	if assert.NotNil(s.T(), review.Spec.ResourceAttributes) {
		assert.Empty(s.T(), review.Spec.ResourceAttributes.Group)
		assert.Equal(s.T(), "pods", review.Spec.ResourceAttributes.Resource)
		assert.Equal(s.T(), "default", review.Spec.ResourceAttributes.Namespace)
		assert.Equal(s.T(), "blog-24ck7", review.Spec.ResourceAttributes.Name)
		assert.Equal(s.T(), brokerImpersonationReviewVerb, review.Spec.ResourceAttributes.Verb)
	}
}

func (s *Suite) TestAttestWithPidInPodAfterRetry() {
	s.startInsecureKubelet()
	p := s.loadInsecurePlugin()

	s.addPodListResponse(podListNotRunningFilePath)
	s.addPodListResponse(podListNotRunningFilePath)
	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	resultCh := s.goAttest(p)

	s.clock.WaitForTimer(time.Minute, "waiting for retry timer")
	s.clock.Add(testPollRetryInterval)
	s.clock.WaitForTimer(time.Minute, "waiting for retry timer")
	s.clock.Add(testPollRetryInterval)

	select {
	case result := <-resultCh:
		s.Require().NoError(result.err)
		s.requireSelectorsEqual(testPodAndContainerSelectors, result.selectors)
	case <-time.After(time.Minute):
		s.FailNow("timed out waiting for attest response")
	}
}

func (s *Suite) TestAttestRetriesTransientKubeletError() {
	var requestCount atomic.Int32
	s.setServer(httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if requestCount.Add(1) == 1 {
			http.Error(w, "try again", http.StatusServiceUnavailable)
			return
		}
		s.serveHTTP(w, req)
	})))
	p := s.loadInsecurePlugin()
	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	resultCh := s.goAttest(p)

	s.clock.WaitForTimer(time.Minute, "waiting for retry timer")
	s.Require().EqualValues(1, requestCount.Load())
	s.clock.Add(testPollRetryInterval)

	select {
	case result := <-resultCh:
		s.Require().NoError(result.err)
		s.requireSelectorsEqual(testPodAndContainerSelectors, result.selectors)
		s.Require().EqualValues(2, requestCount.Load())
	case <-time.After(time.Minute):
		s.FailNow("timed out waiting for attest response")
	}
}

func (s *Suite) TestAttestWithPidNotInPodCancelsEarly() {
	s.startInsecureKubelet()
	p := s.loadInsecurePlugin()

	s.addPodListResponse(podListNotRunningFilePath)
	s.addGetContainerResponsePidInPod()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	selectors, err := p.Attest(ctx, pid)
	s.RequireGRPCStatus(err, codes.Canceled, "workloadattestor(k8s): context canceled")
	s.Require().Nil(selectors)
}

func (s *Suite) TestAttestFailsFastWhenPodListFetcherClosed() {
	var logs bytes.Buffer
	p := s.newPlugin()
	p.log = hclog.New(&hclog.LoggerOptions{
		Level:  hclog.Warn,
		Output: &logs,
	})
	p.config = &k8sConfig{
		MaxPollAttempts:   5,
		PollRetryInterval: testPollRetryInterval,
	}
	p.containerHelper = s.oc.getContainerHelper(p)
	s.addGetContainerResponsePidInPod()
	p.podListFetcher.close()

	resp, err := p.Attest(s.T().Context(), &workloadattestorv1.AttestRequest{Pid: pid})
	s.Require().Nil(resp)
	s.RequireGRPCStatus(err, codes.Unavailable, errPodListFetcherClosed.Error())
	s.Require().NotContains(logs.String(), "will retry")
}

func (s *Suite) TestAttestPodListCache() {
	s.startInsecureKubelet()
	p := s.loadInsecurePlugin()
	s.addGetContainerResponsePidInPod()

	// Add two pod listings.
	s.addPodListResponse(podListFilePath)
	s.addPodListResponse(podListFilePath)
	s.Require().Equal(2, s.podListResponseCount())

	// Attest and assert one pod listing was consumed (one remaining)
	s.requireAttestSuccess(p, testPodAndContainerSelectors)
	s.Require().Equal(1, s.podListResponseCount())

	// Attest again and assert no pod listing was consumed (still at one)
	s.requireAttestSuccess(p, testPodAndContainerSelectors)
	s.Require().Equal(1, s.podListResponseCount())

	// Now expire the cache, attest, and observe the last listing was consumed.
	s.clock.Add(testPollRetryInterval)
	s.requireAttestSuccess(p, testPodAndContainerSelectors)
	s.Require().Equal(0, s.podListResponseCount())
}

func (s *Suite) TestAttestFailedPodWithRunningContainersWhenExcludeEnabled() {
	// A pod can sit in Failed (e.g. after eviction or a node problem) while
	// its containers are still running. Attestation matches on container ID
	// and never consults the phase, so such a pod must survive the filter even
	// with exclude_completed_pods = true.
	s.startInsecureKubelet()
	p := s.loadInsecurePluginWithExtra("exclude_completed_pods = true")
	s.addPodListResponse(podListFailedFilePath)
	s.addGetContainerResponsePidInPod()
	s.requireAttestSuccess(p, testPodAndContainerSelectors)
}

func (s *Suite) TestAttestSucceededPodWithRunningContainersWhenExcludeEnabled() {
	// As above, for a pod reporting Succeeded while its containers are still
	// running.
	s.startInsecureKubelet()
	p := s.loadInsecurePluginWithExtra("exclude_completed_pods = true")
	s.addPodListResponse(podListSucceededFilePath)
	s.addGetContainerResponsePidInPod()
	s.requireAttestSuccess(p, testPodAndContainerSelectors)
}

func (s *Suite) TestAttestTrackFailedPodByDefault() {
	// exclude_completed_pods defaults to false, so a Failed pod is still
	// tracked and a workload whose container is present in that pod continues
	// to attest normally.
	s.startInsecureKubelet()
	p := s.loadInsecurePlugin()
	s.addPodListResponse(podListFailedFilePath)
	s.addGetContainerResponsePidInPod()
	s.requireAttestSuccess(p, testPodAndContainerSelectors)
}

func (s *Suite) TestAttestTrackSucceededPodByDefault() {
	// exclude_completed_pods defaults to false, so a Succeeded pod is still
	// tracked and a workload whose container is present in that pod continues
	// to attest normally.
	s.startInsecureKubelet()
	p := s.loadInsecurePlugin()
	s.addPodListResponse(podListSucceededFilePath)
	s.addGetContainerResponsePidInPod()
	s.requireAttestSuccess(p, testPodAndContainerSelectors)
}

func (s *Suite) TestAttestWithPidNotInPodAfterRetry() {
	s.startInsecureKubelet()
	p := s.loadInsecurePlugin()
	s.addPodListResponse(podListNotRunningFilePath)
	s.addPodListResponse(podListNotRunningFilePath)
	s.addPodListResponse(podListNotRunningFilePath)
	s.addPodListResponse(podListNotRunningFilePath)
	s.addPodListResponse(podListNotRunningFilePath)
	s.addGetContainerResponsePidInPod()

	resultCh := s.goAttest(p)

	s.clock.WaitForTimer(time.Minute, "waiting for retry timer")
	s.clock.Add(testPollRetryInterval)
	s.clock.WaitForTimer(time.Minute, "waiting for retry timer")
	s.clock.Add(testPollRetryInterval)
	s.clock.WaitForTimer(time.Minute, "waiting for retry timer")
	s.clock.Add(testPollRetryInterval)
	s.clock.WaitForTimer(time.Minute, "waiting for retry timer")
	s.clock.Add(testPollRetryInterval)

	select {
	case result := <-resultCh:
		s.Require().Nil(result.selectors)
		s.RequireGRPCStatusContains(result.err, codes.DeadlineExceeded, "no selectors found after max poll attempts")
	case <-time.After(time.Minute):
		s.FailNow("timed out waiting for attest response")
	}
}

func (s *Suite) TestAttestOverSecurePortViaTokenAuth() {
	// start up a secure kubelet with host networking and require token auth
	s.startSecureKubeletWithTokenAuth(true, "default-token")

	// use the service account token for auth
	p := s.loadSecurePlugin(`
		max_poll_attempts = 1
	`)

	s.requireAttestSuccessWithPod(p)

	// write out a different token and make sure it is picked up on reload
	s.writeFile(defaultTokenPath, "bad-token")
	s.clock.Add(defaultReloadInterval)
	s.requireAttestFailure(p, codes.Unavailable, `expected "Bearer default-token", got "Bearer bad-token"`)
}

func (s *Suite) TestAttestOverSecurePortViaClientAuth() {
	// start up the secure kubelet with host networking and require client certs
	s.startSecureKubeletWithClientCertAuth()

	// use client certificate for auth
	p := s.loadSecurePlugin(`
		certificate_path = "cert.pem"
		private_key_path = "key.pem"
		max_poll_attempts = 1
	`)

	s.requireAttestSuccessWithPod(p)

	// write out a different client cert and make sure it is picked up on reload
	clientCert := s.createClientCert()
	s.writeCert(certPath, clientCert)

	s.clock.Add(defaultReloadInterval)
	s.requireAttestFailure(p, codes.Unavailable, "remote error: tls")
}

func (s *Suite) TestAttestOverSecurePortViaAnonymousAuth() {
	s.startSecureKubeletWithAnonymousAuth()

	p := s.loadSecurePlugin(`
		use_anonymous_authentication = true
	`)

	s.requireAttestSuccessWithPod(p)
}

func (s *Suite) TestAttestReachingKubeletViaNodeName() {
	// start up a secure kubelet with "localhost" certificate and token auth
	s.startSecureKubeletWithTokenAuth(false, "default-token")

	// pick up the node name from the default env value
	s.env["MY_NODE_NAME"] = "localhost"
	s.requireAttestSuccessWithPod(s.loadSecurePlugin(``))

	// pick up the node name from explicit config (should override env)
	s.env["MY_NODE_NAME"] = "bad-node-name"
	s.requireAttestSuccessWithPod(s.loadSecurePlugin(`
		node_name = "localhost"
	`))

	// pick up the node name from the overridden env value
	s.env["OVERRIDDEN_NODE_NAME"] = "localhost"
	s.requireAttestSuccessWithPod(s.loadSecurePlugin(`
		node_name_env = "OVERRIDDEN_NODE_NAME"
	`))
}

func (s *Suite) TestAttestWhenContainerReadyButContainerSelectorsDisabled() {
	s.startInsecureKubelet()
	p := s.loadInsecurePluginWithExtra("disable_container_selectors = true")
	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()
	s.requireAttestSuccess(p, testPodSelectors)
}

func (s *Suite) TestAttestWithNamespaceLabels() {
	s.startInsecureKubelet()

	ns := &corev1.Namespace{}
	ns.Name = "default"
	ns.Labels = map[string]string{
		"team":        "backend",
		"environment": "production",
	}
	kubeClient := fake.NewClientBuilder().WithScheme(k8sScheme).WithObjects(ns).Build()
	p := s.loadPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		enable_namespace_labels = true
	`, s.kubeletPort()), kubeClient)

	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	expectedSelectors := append(slices.Clone(testPodAndContainerSelectors),
		&common.Selector{Type: "k8s", Value: "ns-label:environment:production"},
		&common.Selector{Type: "k8s", Value: "ns-label:team:backend"},
	)
	s.requireAttestSuccess(p, expectedSelectors)
}

func (s *Suite) TestAttestWithNamespaceLabelsDisabled() {
	s.startInsecureKubelet()
	p := s.loadInsecurePlugin()

	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	s.requireAttestSuccess(p, testPodAndContainerSelectors)
}

func (s *Suite) TestAttestWithNamespaceLabelsErrorFailsAttestation() {
	s.startInsecureKubelet()

	// Empty client with no namespace object → Get will return not-found
	kubeClient := fake.NewClientBuilder().WithScheme(k8sScheme).Build()
	p := s.loadPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		enable_namespace_labels = true
	`, s.kubeletPort()), kubeClient)

	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	s.requireAttestFailure(p, codes.Internal, "unable to get namespace labels")
}

func (s *Suite) TestAttestWithSigstoreSelectors() {
	s.startInsecureKubelet()
	p := s.loadInsecurePluginWithSigstore()

	// Add the expected selectors from the Sigstore verifier
	expectedSelectors := slices.Concat(testPodAndContainerSelectors, sigstoreSelectors)

	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	s.requireAttestSuccess(p, expectedSelectors)
}

func (s *Suite) TestValidate() {
	p := s.newPlugin()
	p.SetLogger(hclog.NewNullLogger())
	s.T().Cleanup(func() {
		s.Require().NoError(p.Close())
	})

	resp, err := p.Validate(s.T().Context(), &configv1.ValidateRequest{
		CoreConfiguration: &configv1.CoreConfiguration{
			TrustDomain: "example.org",
		},
		Configuration: "kubelet_read_only_port = 10255",
	})
	s.Require().NoError(err)
	s.Require().True(resp.Valid)
	s.Require().Nil(p.podListFetcher.client)
	s.Require().Nil(p.podListFetcher.config)

	resp, err = p.Validate(s.T().Context(), &configv1.ValidateRequest{
		CoreConfiguration: &configv1.CoreConfiguration{
			TrustDomain: "example.org",
		},
		Configuration: "disable_kubelet_client = true",
	})
	s.Require().NoError(err)
	s.Require().True(resp.Valid)
	s.Require().Nil(p.podListFetcher.client)
	s.Require().Nil(p.podListFetcher.config)

	resp, err = p.Validate(s.T().Context(), &configv1.ValidateRequest{
		CoreConfiguration: &configv1.CoreConfiguration{
			TrustDomain: "example.org",
		},
		Configuration: `
			skip_kubelet_verification = true
			token_path = "no-such-file"
		`,
	})
	s.Require().NoError(err)
	s.Require().True(resp.Valid)
	s.Require().Nil(p.podListFetcher.client)
	s.Require().Nil(p.podListFetcher.config)
}

func (s *Suite) TestConfigure() {
	s.generateCerts("")

	kubeletCertPool := x509.NewCertPool()
	kubeletCertPool.AddCert(s.kubeletCert)

	s.writeFile(defaultTokenPath, "default-token")
	s.writeFile("token", "other-token")
	s.writeFile("bad-pem", "BAD PEM")
	s.writeCert("some-other-ca", s.kubeletCert)

	type config struct {
		Insecure                      bool
		KubeletDisabled               bool
		VerifyKubelet                 bool
		HasNodeName                   bool
		Token                         string
		KubeletURL                    string
		MaxPollAttempts               int
		PollRetryInterval             time.Duration
		ReloadInterval                time.Duration
		SigstoreConfig                *sigstore.Config
		APIServerCacheEnabled         bool
		APIServerCacheRefreshInterval time.Duration
	}

	testCases := []struct {
		name        string
		trustDomain string
		raw         string
		hcl         string
		config      *config
		errCode     codes.Code
		errMsg      string
	}{
		{
			name:        "insecure defaults",
			trustDomain: "example.org",
			hcl: `
				kubelet_read_only_port = 12345
			`,
			config: &config{
				Insecure:          true,
				KubeletURL:        "http://127.0.0.1:12345",
				MaxPollAttempts:   defaultMaxPollAttempts,
				PollRetryInterval: defaultPollRetryInterval,
				ReloadInterval:    defaultReloadInterval,
			},
		},
		{
			name:        "secure defaults",
			trustDomain: "example.org",
			hcl:         ``,
			config: &config{
				VerifyKubelet:     true,
				Token:             "default-token",
				KubeletURL:        "https://127.0.0.1:10250",
				MaxPollAttempts:   defaultMaxPollAttempts,
				PollRetryInterval: defaultPollRetryInterval,
				ReloadInterval:    defaultReloadInterval,
			},
		},
		{
			name:        "kubelet client disabled",
			trustDomain: "example.org",
			hcl: `
				disable_kubelet_client = true
			`,
			config: &config{
				KubeletDisabled:   true,
				MaxPollAttempts:   defaultMaxPollAttempts,
				PollRetryInterval: defaultPollRetryInterval,
				ReloadInterval:    defaultReloadInterval,
			},
		},
		{
			name:        "skip kubelet verification",
			trustDomain: "example.org",
			hcl: `
				skip_kubelet_verification = true
			`,
			config: &config{
				VerifyKubelet:     false,
				Token:             "default-token",
				KubeletURL:        "https://127.0.0.1:10250",
				MaxPollAttempts:   defaultMaxPollAttempts,
				PollRetryInterval: defaultPollRetryInterval,
				ReloadInterval:    defaultReloadInterval,
			},
		},
		{
			name:        "secure overrides",
			trustDomain: "example.org",
			hcl: `
				kubelet_secure_port = 12345
				kubelet_ca_path = "some-other-ca"
				token_path = "token"
				max_poll_attempts = 1
				poll_retry_interval = "2s"
				reload_interval = "3s"
			`,
			config: &config{
				VerifyKubelet:     true,
				Token:             "other-token",
				KubeletURL:        "https://127.0.0.1:12345",
				MaxPollAttempts:   1,
				PollRetryInterval: 2 * time.Second,
				ReloadInterval:    3 * time.Second,
			},
		},
		{
			name:        "secure with keypair",
			trustDomain: "example.org",
			hcl: `
				skip_kubelet_verification = true
				certificate_path = "cert.pem"
				private_key_path = "key.pem"
			`,
			config: &config{
				KubeletURL:        "https://127.0.0.1:10250",
				MaxPollAttempts:   defaultMaxPollAttempts,
				PollRetryInterval: defaultPollRetryInterval,
				ReloadInterval:    defaultReloadInterval,
			},
		},
		{
			name:        "secure with node name",
			trustDomain: "example.org",
			hcl: `
				node_name = "boo"
			`,
			config: &config{
				VerifyKubelet:     true,
				KubeletURL:        "https://boo:10250",
				Token:             "default-token",
				HasNodeName:       true,
				MaxPollAttempts:   defaultMaxPollAttempts,
				PollRetryInterval: defaultPollRetryInterval,
				ReloadInterval:    defaultReloadInterval,
			},
		},
		{
			name:        "API server cache enabled",
			trustDomain: "example.org",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					api_server {
						cache {
							enabled = true
						}
					}
				}
			`,
			config: &config{
				Insecure:              true,
				KubeletURL:            "http://127.0.0.1:12345",
				MaxPollAttempts:       defaultMaxPollAttempts,
				PollRetryInterval:     defaultPollRetryInterval,
				ReloadInterval:        defaultReloadInterval,
				APIServerCacheEnabled: true,
			},
		},
		{
			name:        "API server cache refresh interval",
			trustDomain: "example.org",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					api_server {
						cache {
							enabled = true
							rest_mapper_refresh_interval = "2m"
						}
					}
				}
			`,
			config: &config{
				Insecure:                      true,
				KubeletURL:                    "http://127.0.0.1:12345",
				MaxPollAttempts:               defaultMaxPollAttempts,
				PollRetryInterval:             defaultPollRetryInterval,
				ReloadInterval:                defaultReloadInterval,
				APIServerCacheEnabled:         true,
				APIServerCacheRefreshInterval: 2 * time.Minute,
			},
		},
		{
			name:        "invalid API server cache refresh interval",
			trustDomain: "example.org",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					api_server {
						cache {
							enabled = true
							rest_mapper_refresh_interval = "blah"
						}
					}
				}
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unable to parse REST mapper refresh interval",
		},
		{
			name:        "API server cache refresh interval below minimum",
			trustDomain: "example.org",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					api_server {
						cache {
							enabled = true
							rest_mapper_refresh_interval = "30s"
						}
					}
				}
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "REST mapper refresh interval must be at least 1m0s",
		},
		{
			name:        "top-level API server cache is rejected",
			trustDomain: "example.org",
			hcl: `
				kubelet_read_only_port = 12345
				api_server {
					cache {
						enabled = true
					}
				}
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unknown configurations detected: api_server",
		},

		{
			name:        "invalid hcl",
			trustDomain: "example.org",
			hcl:         "bad",
			errCode:     codes.InvalidArgument,
			errMsg:      "unable to decode configuration",
		},
		{
			name:        "both insecure and secure ports specified",
			trustDomain: "example.org",
			hcl: `
				kubelet_read_only_port = 10255
				kubelet_secure_port = 10250
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "cannot use both the read-only and secure port",
		},
		{
			name:        "disable kubelet client with kubelet config",
			trustDomain: "example.org",
			hcl: `
				disable_kubelet_client = true
				kubelet_secure_port = 12345
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "disable_kubelet_client cannot be used with kubelet_secure_port",
		},
		{
			name:        "non-existent kubelet ca",
			trustDomain: "example.org",
			hcl: `
				kubelet_ca_path = "no-such-file"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unable to load kubelet CA",
		},
		{
			name:        "bad kubelet ca",
			trustDomain: "example.org",
			hcl: `
				kubelet_ca_path =  "bad-pem"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unable to parse kubelet CA",
		},
		{
			name:        "non-existent token",
			trustDomain: "example.org",
			hcl: `
				skip_kubelet_verification = true
				token_path = "no-such-file"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unable to load token",
		},
		{
			name:        "invalid poll retry interval",
			trustDomain: "example.org",
			hcl: `
				kubelet_read_only_port = 10255
				poll_retry_interval = "blah"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unable to parse poll retry interval",
		},
		{
			name:        "invalid reload interval",
			trustDomain: "example.org",
			hcl: `
				kubelet_read_only_port = 10255
				reload_interval = "blah"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unable to parse reload interval",
		},
		{
			name:        "cert but no key",
			trustDomain: "example.org",
			hcl: `
				skip_kubelet_verification = true
				certificate_path = "cert"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "the private key path is required with the certificate path",
		},
		{
			name:        "key but no cert",
			trustDomain: "example.org",
			hcl: `
				skip_kubelet_verification = true
				private_key_path = "key"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "the certificate path is required with the private key path",
		},
		{
			name:        "bad cert",
			trustDomain: "example.org",
			hcl: `
				skip_kubelet_verification = true
				certificate_path = "bad-pem"
				private_key_path = "key.pem"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unable to load keypair",
		},
		{
			name:        "non-existent cert",
			trustDomain: "example.org",
			hcl: `
				skip_kubelet_verification = true
				certificate_path = "no-such-file"
				private_key_path = "key.pem"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unable to load certificate",
		},
		{
			name:        "bad key",
			trustDomain: "example.org",
			hcl: `
				skip_kubelet_verification = true
				certificate_path = "cert.pem"
				private_key_path = "bad-pem"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unable to load keypair",
		},
		{
			name:        "non-existent key",
			trustDomain: "example.org",
			hcl: `
				skip_kubelet_verification = true
				certificate_path = "cert.pem"
				private_key_path = "no-such-file"
			`,
			errCode: codes.InvalidArgument,
			errMsg:  "unable to load private key",
		},
	}

	for _, testCase := range testCases {
		s.T().Run(testCase.name, func(t *testing.T) {
			p := s.newPlugin()

			var err error
			plugintest.Load(s.T(), builtin(p), nil,
				plugintest.CoreConfig(catalog.CoreConfig{
					TrustDomain: spiffeid.RequireTrustDomainFromString(testCase.trustDomain),
				}),
				plugintest.Configure(testCase.hcl),
				plugintest.CaptureConfigureError(&err))

			if testCase.errMsg != "" {
				s.RequireGRPCStatusContains(err, testCase.errCode, testCase.errMsg)
				return
			}
			require.NotNil(t, testCase.config, "test case missing expected config")
			require.NoError(t, err)

			c, _, _, err := p.getConfig()
			require.NoError(t, err)

			assert.Equal(t, testCase.config.KubeletDisabled, c.DisableKubeletClient)
			assert.Equal(t, testCase.config.MaxPollAttempts, c.MaxPollAttempts)
			assert.Equal(t, testCase.config.PollRetryInterval, c.PollRetryInterval)
			assert.Equal(t, testCase.config.ReloadInterval, c.podListFetcherConfig.reloadInterval)
			assert.Equal(t, testCase.config.APIServerCacheEnabled, c.APIServerCacheEnabled)
			expectedRefreshInterval := testCase.config.APIServerCacheRefreshInterval
			if expectedRefreshInterval == 0 {
				expectedRefreshInterval = defaultAPIServerCacheRefreshInterval
			}
			assert.Equal(t, expectedRefreshInterval, c.APIServerCacheRefreshInterval)
			if testCase.config.KubeletDisabled {
				assert.Nil(t, p.podListFetcher.client)
				assert.Nil(t, p.podListFetcher.config)
				return
			}

			require.Equal(t, c.podListFetcherConfig, *p.podListFetcher.config)
			client := p.podListFetcher.client

			switch {
			case testCase.config.Insecure:
				assert.Nil(t, client.transport)
			case !assert.NotNil(t, client.transport):
			case !assert.NotNil(t, client.transport.TLSClientConfig):
			case !testCase.config.VerifyKubelet:
				assert.True(t, client.transport.TLSClientConfig.InsecureSkipVerify)
				assert.Nil(t, client.transport.TLSClientConfig.VerifyPeerCertificate)
			default:
				if testCase.config.HasNodeName {
					if assert.NotNil(t, client.transport.TLSClientConfig.RootCAs) {
						assert.True(t, client.transport.TLSClientConfig.RootCAs.Equal(kubeletCertPool))
					}
				} else {
					assert.True(t, client.transport.TLSClientConfig.InsecureSkipVerify)
					assert.NotNil(t, client.transport.TLSClientConfig.VerifyPeerCertificate)
				}
			}
			assert.Equal(t, testCase.config.Token, client.token)
			assert.Equal(t, testCase.config.KubeletURL, client.endpoint.String())
		})
	}
}

func (s *Suite) TestGetOrCreateKubeMetadataClientReturnsLiveClientWhenAPIServerCacheDisabled() {
	p := s.newPlugin()
	p.SetLogger(hclog.NewNullLogger())
	s.T().Cleanup(func() {
		s.Require().NoError(p.Close())
	})

	liveClient := &trackedKubeClient{Client: fakeKubeClientWithSubjectAccessReview(false, nil)}
	metadataClient := &trackedKubeClient{Client: fakeKubeMetadataClient()}

	_, err := p.Configure(s.T().Context(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{
			TrustDomain: "example.org",
		},
		Configuration: `
			kubelet_read_only_port = 12345
		`,
	})
	s.Require().NoError(err)

	p.kubeClient = liveClient
	p.kubeMetadataClient = metadataClient

	c, err := p.getOrCreateKubeMetadataClient(s.T().Context())
	s.Require().NoError(err)
	assert.Same(s.T(), liveClient, c)
}

func (s *Suite) TestGetOrCreateKubeMetadataClientReturnsMetadataClientWhenAPIServerCacheEnabled() {
	p := s.newPlugin()
	p.SetLogger(hclog.NewNullLogger())
	s.T().Cleanup(func() {
		s.Require().NoError(p.Close())
	})

	metadataClient := &trackedKubeClient{Client: fakeKubeMetadataClient()}

	_, err := p.Configure(s.T().Context(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{
			TrustDomain: "example.org",
		},
		Configuration: `
			kubelet_read_only_port = 12345
			experimental {
				api_server {
					cache {
						enabled = true
					}
				}
			}
		`,
	})
	s.Require().NoError(err)

	p.kubeMetadataClient = metadataClient

	c, err := p.getOrCreateKubeMetadataClient(s.T().Context())
	s.Require().NoError(err)
	assert.Same(s.T(), metadataClient, c)
}

func (s *Suite) TestConfigureBroker() {
	testCases := []struct {
		name        string
		hcl         string
		expectedErr string
	}{
		{
			name: "valid broker",
			hcl: fmt.Sprintf(`
				kubelet_read_only_port = 12345
				%s
			`, testBrokerConfig()),
		},
		{
			name: "valid broker with kubelet client disabled",
			hcl: fmt.Sprintf(`
				disable_kubelet_client = true
				%s
			`, testBrokerConfigWithClusterPodReferenceScope()),
		},
		{
			name: "disable kubelet client requires cluster pod reference scope",
			hcl: fmt.Sprintf(`
				disable_kubelet_client = true
				%s
			`, testBrokerConfig()),
			expectedErr: `experimental.broker.brokers[spiffe://example.org/broker].pod_reference_scope must be "cluster" when disable_kubelet_client is true`,
		},
		{
			name: "top-level broker is rejected",
			hcl: `
				kubelet_read_only_port = 12345
				broker {
					access_policy = "permissive"
					brokers = [
						{ id = "spiffe://example.org/broker" }
					]
				}
			`,
			expectedErr: "unknown configurations detected: broker",
		},
		{
			name: "valid pod reference scope",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					broker {
						access_policy = "permissive"
						brokers = [
							{
								id = "spiffe://example.org/broker"
								pod_reference_scope = "cluster"
							}
						]
					}
				}
			`,
		},
		{
			name: "valid enforced access policy",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					broker {
						access_policy = "enforced"
						brokers = [
							{
								id = "spiffe://example.org/broker"
							}
						]
					}
				}
			`,
		},
		{
			name: "missing access policy",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					broker {
						brokers = [
							{ id = "spiffe://example.org/broker" }
						]
					}
				}
			`,
			expectedErr: "experimental.broker.access_policy: must be specified as one of [permissive, enforced]",
		},
		{
			name: "invalid access policy",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					broker {
						access_policy = "disabled"
						brokers = [
							{ id = "spiffe://example.org/broker" }
						]
					}
				}
			`,
			expectedErr: `experimental.broker.access_policy: unsupported value "disabled"; must be one of [permissive, enforced]`,
		},
		{
			name: "empty brokers is allowed",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					broker {
						access_policy = "permissive"
						brokers = []
					}
				}
			`,
		},
		{
			name: "omitted brokers is allowed",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					broker {
						access_policy = "permissive"
					}
				}
			`,
		},
		{
			name: "empty brokers with kubelet client disabled is allowed",
			hcl: `
				disable_kubelet_client = true
				experimental {
					broker {
						access_policy = "permissive"
					}
				}
			`,
		},
		{
			name: "missing id",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					broker {
						access_policy = "permissive"
						brokers = [
							{}
						]
					}
				}
			`,
			expectedErr: "experimental.broker.brokers[0].id: must be specified",
		},
		{
			name: "duplicate id",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					broker {
						access_policy = "permissive"
						brokers = [
							{ id = "spiffe://example.org/broker" },
							{ id = "spiffe://example.org/broker" },
						]
					}
				}
			`,
			expectedErr: "experimental.broker.brokers[spiffe://example.org/broker].id: duplicate broker id",
		},
		{
			name: "invalid id",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					broker {
						access_policy = "permissive"
						brokers = [
							{ id = "not-a-spiffe-id" }
						]
					}
				}
			`,
			expectedErr: "experimental.broker.brokers[not-a-spiffe-id].id",
		},
		{
			name: "invalid pod reference scope",
			hcl: `
				kubelet_read_only_port = 12345
				experimental {
					broker {
						access_policy = "permissive"
						brokers = [
							{
								id = "spiffe://example.org/broker"
								pod_reference_scope = "Cluster"
							}
						]
					}
				}
			`,
			expectedErr: `experimental.broker.brokers[spiffe://example.org/broker].pod_reference_scope: unsupported value "Cluster"; must be one of [agent_node, cluster]`,
		},
	}

	for _, tc := range testCases {
		s.T().Run(tc.name, func(t *testing.T) {
			p := s.newPlugin()

			var err error
			plugintest.Load(t, builtin(p), nil,
				plugintest.CoreConfig(catalog.CoreConfig{
					TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
				}),
				plugintest.Configure(tc.hcl),
				plugintest.CaptureConfigureError(&err))

			if tc.expectedErr != "" {
				s.RequireGRPCStatusContains(err, codes.InvalidArgument, tc.expectedErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func (s *Suite) TestConfigureWithSigstore() {
	// Make sure sigstore caches things in memory instead of trying
	// to cache them to some directory.
	s.T().Setenv("SIGSTORE_NO_CACHE", "true")
	keyPath := filepath.Join(s.T().TempDir(), "cosign.pub")
	require.NoError(s.T(), os.WriteFile(keyPath, []byte(`-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEviJ8lqUgtqWzruk4EQn9vu/L7sdf
PfUXSEDR2XADpiECNp+cvuunA23H20EHF08s7HFPn6yycViqdfaisrsA3A==
-----END PUBLIC KEY-----
`), 0o600))

	cases := []struct {
		name          string
		trustDomain   string
		hcl           string
		expectedError string
		want          *sigstore.Config
	}{
		{
			name:        "complete sigstore configuration",
			trustDomain: "example.org",
			hcl: `
				    skip_kubelet_verification = true
					sigstore {
						allowed_identities = {
							"test-issuer-1" = ["*@example.com", "subject@otherdomain.com"]
							"test-issuer-2" = ["domain/ci.yaml@refs/tags/*"]
						}
						skipped_images = ["registry/image@sha256:examplehash"]
						rekor_url = "https://test.dev"
						ignore_sct = true
						ignore_tlog = true
						ignore_attestations = true
						registry_credentials = {
							"registry-1" = { username = "user1", password = "pass1" }
							"registry-2" = { username = "user2", password = "pass2" }
						}
					}`,
			expectedError: "",
		},
		{
			name:        "empty sigstore configuration",
			trustDomain: "example.org",
			hcl: `
				    skip_kubelet_verification = true
					sigstore {}
			`,
			expectedError: "",
		},
		{
			name:        "public key sigstore configuration",
			trustDomain: "example.org",
			hcl: fmt.Sprintf(`
				    skip_kubelet_verification = true
					sigstore {
						public_key_paths = [%q]
						ignore_tlog = true
						registry_referrers = true
					}`, keyPath),
			expectedError: "",
		},
		{
			name:        "public keys with allowed identities are rejected",
			trustDomain: "example.org",
			hcl: `
				    skip_kubelet_verification = true
					sigstore {
						allowed_identities = { "test-issuer" = ["subject"] }
						public_key_paths = ["key"]
					}`,
			expectedError: "sigstore public_key_paths and allowed_identities cannot be used together",
		},
		{
			name:        "invalid HCL",
			trustDomain: "example.org",
			hcl: `
				    skip_kubelet_verification = true
					sigstore = "invalid"
			`,
			expectedError: "unable to decode configuration",
		},
		{
			name:        "stale experimental sigstore block is rejected",
			trustDomain: "example.org",
			hcl: `
				    skip_kubelet_verification = true
					experimental {
						sigstore {
							rekor_url = "https://rekor.sigstore.dev"
						}
					}
			`,
			expectedError: "unknown configurations detected: sigstore",
		},
		{
			name:        "unknown top-level key is rejected",
			trustDomain: "example.org",
			hcl: `
				    skip_kubelet_verification = true
					bogus_key = "value"
			`,
			expectedError: "unknown configurations detected: bogus_key",
		},
	}

	for _, tc := range cases {
		s.T().Run(tc.name, func(t *testing.T) {
			p := s.newPlugin()

			var err error
			plugintest.Load(s.T(), builtin(p), nil,
				plugintest.CoreConfig(catalog.CoreConfig{
					TrustDomain: spiffeid.RequireTrustDomainFromString(tc.trustDomain),
				}),
				plugintest.Configure(tc.hcl),
				plugintest.CaptureConfigureError(&err))

			if tc.expectedError != "" {
				s.RequireGRPCStatusContains(err, codes.InvalidArgument, tc.expectedError)
				return
			}
			require.NoError(t, err)

			_, _, sigstoreVerifier, err := p.getConfig()
			require.NoError(t, err)
			assert.NotNil(t, sigstoreVerifier)
		})
	}
}

func (s *Suite) newPlugin() *Plugin {
	return &Plugin{
		rootDir: s.dir,
		clock:   s.clock,
		getenv: func(key string) string {
			return s.env[key]
		},
		podListFetcher: newPodListFetcher(s.clock, s.dir),
	}
}

func (s *Suite) setServer(server *httptest.Server) {
	if s.server != nil {
		s.server.Close()
	}
	s.server = server
}

func (s *Suite) writeFile(path, data string) {
	realPath := filepath.Join(s.dir, path)
	s.Require().NoError(os.MkdirAll(filepath.Dir(realPath), 0o755))
	s.Require().NoError(os.WriteFile(realPath, []byte(data), 0o600))
}

func (s *Suite) serveHTTP(w http.ResponseWriter, _ *http.Request) {
	podList := s.consumePodListResponse()
	if podList == nil {
		http.Error(w, "not configured to return a pod list", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(podList)
}

func (s *Suite) kubeletPort() int {
	s.Require().NotNil(s.server, "kubelet must be started first")
	tcpAddr, ok := s.server.Listener.Addr().(*net.TCPAddr)
	s.Require().True(ok, "server not listening on TCP")
	return tcpAddr.Port
}

func (s *Suite) loadPlugin(configuration string) workloadattestor.WorkloadAttestor {
	v1 := new(workloadattestor.V1)
	p := s.newPlugin()

	plugintest.Load(s.T(), builtin(p), v1,
		plugintest.CoreConfig(catalog.CoreConfig{
			TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
		}),
		plugintest.Configure(configuration),
	)

	if cHelper := s.oc.getContainerHelper(p); cHelper != nil {
		p.setContainerHelper(cHelper)
	}

	// if sigstore is configured, override with fake
	if p.sigstoreVerifier != nil {
		p.sigstoreVerifier = newFakeSigstoreVerifier(map[string][]string{imageID: {"sigstore:selector"}})
	}
	return v1
}

func (s *Suite) loadPluginWithKubeClient(configuration string, kubeClient client.Client) workloadattestor.WorkloadAttestor {
	return s.loadPluginWithKubeClients(configuration, kubeClient, kubeClient)
}

func (s *Suite) loadPluginWithKubeClients(configuration string, kubeClient, kubeMetadataClient client.Client) workloadattestor.WorkloadAttestor {
	v1 := new(workloadattestor.V1)
	p := s.newPlugin()
	p.kubeClient = kubeClient
	p.kubeMetadataClient = kubeMetadataClient

	plugintest.Load(s.T(), builtin(p), v1,
		plugintest.CoreConfig(catalog.CoreConfig{
			TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
		}),
		plugintest.Configure(configuration),
	)

	if cHelper := s.oc.getContainerHelper(p); cHelper != nil {
		p.setContainerHelper(cHelper)
	}
	return v1
}

func (s *Suite) loadRawPluginWithKubeClient(configuration string, kubeClient client.Client) *Plugin {
	return s.loadRawPluginWithKubeClients(configuration, kubeClient, kubeClient)
}

func (s *Suite) loadRawPluginWithKubeClients(configuration string, kubeClient, kubeMetadataClient client.Client) *Plugin {
	p := s.newPlugin()
	p.kubeClient = kubeClient
	p.kubeMetadataClient = kubeMetadataClient

	plugintest.Load(s.T(), builtin(p), nil,
		plugintest.CoreConfig(catalog.CoreConfig{
			TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
		}),
		plugintest.Configure(configuration),
	)

	if cHelper := s.oc.getContainerHelper(p); cHelper != nil {
		p.setContainerHelper(cHelper)
	}
	return p
}

func (s *Suite) loadInsecurePlugin() workloadattestor.WorkloadAttestor {
	return s.loadPlugin(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
`, s.kubeletPort()))
}

func (s *Suite) loadInsecurePluginWithBroker() workloadattestor.WorkloadAttestor {
	return s.loadInsecurePluginWithExtra(testBrokerConfig())
}

func (s *Suite) loadInsecurePluginWithBrokerAndKubeClient(kubeClient client.Client) workloadattestor.WorkloadAttestor {
	return s.loadPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfig()), kubeClient)
}

func (s *Suite) loadInsecurePluginWithEnforcedAccessPolicyAndKubeClient(kubeClient client.Client) workloadattestor.WorkloadAttestor {
	return s.loadPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfigWithEnforcedAccessPolicy()), kubeClient)
}

func (s *Suite) loadRawInsecurePluginWithBrokerAndKubeClient(kubeClient client.Client) *Plugin {
	return s.loadRawPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfig()), kubeClient)
}

func (s *Suite) loadRawInsecurePluginWithEnforcedAccessPolicyAndKubeClient(kubeClient client.Client) *Plugin {
	return s.loadRawPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfigWithEnforcedAccessPolicy()), kubeClient)
}

func (s *Suite) loadInsecurePluginWithExtra(extraConfig string) workloadattestor.WorkloadAttestor {
	return s.loadPlugin(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), extraConfig))
}

func (s *Suite) loadInsecurePluginWithSigstore() workloadattestor.WorkloadAttestor {
	return s.loadPlugin(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		sigstore {
		}
	`, s.kubeletPort()))
}

func testBrokerConfig() string {
	return testBrokerConfigWithAccessPolicy("", string(brokerAccessPolicyPermissive))
}

func testBrokerConfigWithEnforcedAccessPolicy() string {
	return testBrokerConfigWithAccessPolicy("", string(brokerAccessPolicyEnforced))
}

func testBrokerConfigWithClusterPodReferenceScope() string {
	return testBrokerConfigWithAccessPolicy(string(podReferenceScopeCluster), string(brokerAccessPolicyPermissive))
}

func testBrokerConfigWithAccessPolicy(scope, accessPolicy string) string {
	var scopeConfig string
	if scope != "" {
		scopeConfig = fmt.Sprintf("\n\t\t\t\t\t\tpod_reference_scope = %q", scope)
	}
	return fmt.Sprintf(`
		experimental {
			broker {
				access_policy = %q
				brokers = [
					{
						id = %q%s
					}
				]
			}
		}
`, accessPolicy, testBrokerID, scopeConfig)
}

func testBrokerContext() context.Context {
	return brokercontext.WithCallerID(context.Background(), testBrokerSPIFFEID)
}

func fakeKubeClientWithSubjectAccessReview(allowed bool, reviews *[]authv1.SubjectAccessReview, objects ...client.Object) client.Client {
	return fakeKubeClientWithSubjectAccessReviewAndRESTMapper(allowed, reviews, nil, objects...)
}

func fakeKubeClientWithSubjectAccessReviewAndRESTMapper(allowed bool, reviews *[]authv1.SubjectAccessReview, mapper meta.RESTMapper, objects ...client.Object) client.Client {
	return fakeKubeClientWithSubjectAccessReviewAndRESTMapperAndInterceptors(allowed, reviews, mapper, interceptor.Funcs{}, objects...)
}

func fakeKubeClientWithSubjectAccessReviewAndRESTMapperAndInterceptors(allowed bool, reviews *[]authv1.SubjectAccessReview, mapper meta.RESTMapper, funcs interceptor.Funcs, objects ...client.Object) client.Client {
	create := funcs.Create
	funcs.Create = func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		review, ok := obj.(*authv1.SubjectAccessReview)
		if !ok {
			if create != nil {
				return create(ctx, c, obj, opts...)
			}
			return c.Create(ctx, obj, opts...)
		}
		if reviews != nil {
			*reviews = append(*reviews, *review.DeepCopy())
		}
		review.Status.Allowed = allowed
		return nil
	}

	builder := fake.NewClientBuilder().
		WithScheme(k8sScheme).
		WithObjects(objects...).
		WithInterceptorFuncs(funcs)
	if mapper != nil {
		builder = builder.WithRESTMapper(mapper)
	}
	return builder.Build()
}

type recordingInformerRemover struct {
	removed  []schema.GroupVersionKind
	failures int
}

func (r *recordingInformerRemover) RemoveInformer(_ context.Context, obj client.Object) error {
	gvk := obj.GetObjectKind().GroupVersionKind()
	r.removed = append(r.removed, gvk)
	if r.failures > 0 {
		r.failures--
		return errors.New("informer removal failed")
	}
	return nil
}

func fakeKubeMetadataClient(objects ...*metav1.PartialObjectMetadata) client.Client {
	return fakeKubeMetadataClientWithListHook(nil, objects...)
}

func fakeKubeMetadataClientWithListHook(hook func(client.ObjectList, ...client.ListOption), objects ...*metav1.PartialObjectMetadata) client.Client {
	return fake.NewClientBuilder().
		WithScheme(k8sScheme).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				metadataList, ok := list.(*metav1.PartialObjectMetadataList)
				if !ok {
					return c.List(ctx, list, opts...)
				}
				if hook != nil {
					hook(list, opts...)
				}

				listOptions := &client.ListOptions{}
				for _, opt := range opts {
					opt.ApplyToList(listOptions)
				}

				listGVK := metadataList.GetObjectKind().GroupVersionKind()
				itemKind := listGVK.Kind
				if len(itemKind) > len("List") && itemKind[len(itemKind)-len("List"):] == "List" {
					itemKind = itemKind[:len(itemKind)-len("List")]
				}
				itemGVK := schema.GroupVersionKind{Group: listGVK.Group, Version: listGVK.Version, Kind: itemKind}

				metadataList.Items = nil
				for _, obj := range objects {
					if obj.GetObjectKind().GroupVersionKind() != itemGVK {
						continue
					}
					if listOptions.Namespace != "" && obj.Namespace != listOptions.Namespace {
						continue
					}
					metadataList.Items = append(metadataList.Items, *obj.DeepCopy())
				}
				return nil
			},
		}).
		Build()
}

func (s *Suite) startInsecureKubelet() {
	s.setServer(httptest.NewServer(http.HandlerFunc(s.serveHTTP)))
}

func (s *Suite) generateCerts(nodeName string) {
	s.kubeletCert = s.createKubeletCert(nodeName)
	s.writeCert(defaultKubeletCAPath, s.kubeletCert)

	s.clientCert = s.createClientCert()
	s.writeKey(keyPath, clientKey)
	s.writeCert(certPath, s.clientCert)
}

func (s *Suite) startSecureKubeletWithClientCertAuth() {
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if len(req.TLS.VerifiedChains) == 0 {
			http.Error(w, "client auth expected but not used", http.StatusForbidden)
			return
		}
		s.serveHTTP(w, req)
	})

	s.startSecureKubeletServer(false, handler)
}

func (s *Suite) startSecureKubeletWithTokenAuth(hostNetworking bool, token string) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if len(req.TLS.VerifiedChains) > 0 {
			http.Error(w, "client auth not expected but used", http.StatusForbidden)
			return
		}
		expectedAuth := "Bearer " + token
		auth := req.Header.Get("Authorization")
		if auth != expectedAuth {
			http.Error(w, fmt.Sprintf("expected %q, got %q", expectedAuth, auth), http.StatusForbidden)
			return
		}
		s.serveHTTP(w, req)
	})

	s.startSecureKubeletServer(hostNetworking, handler)
}

func (s *Suite) startSecureKubeletWithAnonymousAuth() {
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if len(req.TLS.VerifiedChains) > 0 {
			http.Error(w, "client auth not expected but used", http.StatusForbidden)
			return
		}
		s.serveHTTP(w, req)
	})

	s.startSecureKubeletServer(false, handler)
}

func (s *Suite) startSecureKubeletServer(hostNetworking bool, handler http.Handler) {
	// Use "localhost" in the DNS name unless we're using host networking. This
	// allows us to use "localhost" as the host directly when configured to
	// connect to the node name. Otherwise, we'll connect to 127.0.0.1 and
	// bypass server name verification.
	dnsName := "localhost"
	if hostNetworking {
		dnsName = "this-name-should-never-be-validated"
	}

	s.generateCerts(dnsName)
	clientCAs := x509.NewCertPool()
	if s.clientCert != nil {
		clientCAs.AddCert(s.clientCert)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{s.kubeletCert.Raw},
				PrivateKey:  kubeletKey,
			},
		},
		ClientCAs:  clientCAs,
		ClientAuth: tls.VerifyClientCertIfGiven,
		MinVersion: tls.VersionTLS12,
	}
	server.StartTLS()
	s.setServer(server)
}

func (s *Suite) loadSecurePlugin(extraConfig string) workloadattestor.WorkloadAttestor {
	return s.loadPlugin(fmt.Sprintf(`
		kubelet_secure_port = %d
		%s
	`, s.kubeletPort(), extraConfig))
}

func (s *Suite) createKubeletCert(dnsName string) *x509.Certificate {
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotAfter:     now.Add(time.Minute),
		Subject: pkix.Name{
			CommonName: "whoknows",
		},
	}
	if dnsName != "" {
		tmpl.DNSNames = []string{dnsName}
	}
	return s.createCert(tmpl, kubeletKey)
}

func (s *Suite) createClientCert() *x509.Certificate {
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotAfter:     now.Add(time.Minute),
		Subject: pkix.Name{
			CommonName: "CLIENT",
		},
	}
	return s.createCert(tmpl, clientKey)
}

func (s *Suite) createCert(tmpl *x509.Certificate, key *ecdsa.PrivateKey) *x509.Certificate {
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	s.Require().NoError(err)
	cert, err := x509.ParseCertificate(certDER)
	s.Require().NoError(err)
	return cert
}

func (s *Suite) writeCert(path string, cert *x509.Certificate) {
	s.writeFile(path, string(pemutil.EncodeCertificate(cert)))
}

func (s *Suite) writeKey(path string, key *ecdsa.PrivateKey) {
	pemBytes, err := pemutil.EncodePKCS8PrivateKey(key)
	s.Require().NoError(err)
	s.writeFile(path, string(pemBytes))
}

func (s *Suite) requireAttestSuccessWithPod(p workloadattestor.WorkloadAttestor) {
	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()
	s.requireAttestSuccess(p, testPodAndContainerSelectors)
}

func (s *Suite) requireAttestSuccess(p workloadattestor.WorkloadAttestor, expectedSelectors []*common.Selector) {
	selectors, err := p.Attest(context.Background(), pid)
	s.Require().NoError(err)
	s.requireSelectorsEqual(expectedSelectors, selectors)
}

func (s *Suite) requireAttestFailure(p workloadattestor.WorkloadAttestor, code codes.Code, contains string) {
	selectors, err := p.Attest(context.Background(), pid)
	s.RequireGRPCStatusContains(err, code, contains)
	s.Require().Nil(selectors)
}

func (s *Suite) requireSelectorsEqual(expected, actual []*common.Selector) {
	// assert the selectors (non-destructively sorting for consistency)
	actual = slices.Clone(actual)
	expected = slices.Clone(expected)
	util.SortSelectors(actual)
	util.SortSelectors(expected)
	s.RequireProtoListEqual(expected, actual)
}

func (s *Suite) requireSelectorValuesEqual(expected []*common.Selector, actual []string) {
	selectors := make([]*common.Selector, 0, len(actual))
	for _, value := range actual {
		selectors = append(selectors, &common.Selector{Type: pluginName, Value: value})
	}
	s.requireSelectorsEqual(expected, selectors)
}

func (s *Suite) goAttest(p workloadattestor.WorkloadAttestor) <-chan attestResult {
	resultCh := make(chan attestResult, 1)
	go func() {
		selectors, err := p.Attest(context.Background(), pid)
		resultCh <- attestResult{
			selectors: selectors,
			err:       err,
		}
	}()
	return resultCh
}

func (s *Suite) addPodListResponse(fixturePath string) {
	podList, err := os.ReadFile(fixturePath)
	s.Require().NoError(err)

	s.podListMu.Lock()
	defer s.podListMu.Unlock()
	s.podList = append(s.podList, podList)
}

func (s *Suite) consumePodListResponse() []byte {
	s.podListMu.Lock()
	defer s.podListMu.Unlock()
	if len(s.podList) > 0 {
		podList := s.podList[0]
		s.podList = s.podList[1:]
		return podList
	}
	return nil
}

func (s *Suite) podListResponseCount() int {
	s.podListMu.RLock()
	defer s.podListMu.RUnlock()
	return len(s.podList)
}

// testPodUID is the UID of the blog pod in testdata/pod_list.json.
const testPodUID = "2c48913c-b29f-11e7-9350-020968147796"

func testAPIServerBlogPod() *corev1.Pod {
	return &corev1.Pod{
		Name:      "blog-24ck7",
		Namespace: "default",
		UID:       types.UID(testPodUID),
		Labels: map[string]string{
			"k8s-app": "blog",
			"version": "v0",
		},
		OwnerReferences: []metav1.OwnerReference{
			{Kind: "ReplicationController", Name: "blog", UID: "2c401175-b29f-11e7-9350-020968147796"},
		},
		Spec: corev1.PodSpec{
			NodeName:           "k8s-node-1",
			ServiceAccountName: "default",
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Image:   "localhost/spiffe/blog:latest",
					ImageID: "docker-pullable://localhost/spiffe/blog@sha256:0cfdaced91cb46dd7af48309799a3c351e4ca2d5e1ee9737ca0cbd932cb79898",
				},
				{
					Image:   "localhost/spiffe/ghostunnel:latest",
					ImageID: "docker-pullable://localhost/spiffe/ghostunnel@sha256:b2fc20676c92a433b9a91f3f4535faddec0c2c3613849ac12f02c1d5cfcd4c3a",
				},
			},
		},
	}
}

func testAPIServerBlogPodMetadata() *metav1.PartialObjectMetadata {
	pod := testAPIServerBlogPod()
	obj := &metav1.PartialObjectMetadata{ObjectMeta: pod.ObjectMeta}
	obj.SetGroupVersionKind(schema.GroupVersionKind{Version: "v1", Kind: "Pod"})
	return obj
}

func (s *Suite) TestAttestReferenceWithPIDSkipsBrokerRBACWhenPermissive() {
	s.startInsecureKubelet()
	var reviews []authv1.SubjectAccessReview
	p := s.loadInsecurePluginWithBrokerAndKubeClient(fakeKubeClientWithSubjectAccessReview(false, &reviews))

	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	anyRef, err := anypb.New(&broker.WorkloadPIDReference{Pid: int32(pid)})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodAndContainerSelectors, selectors)
	s.Require().Empty(reviews)
}

func (s *Suite) TestAttestReferenceWithPIDBrokerRBACAllowedWhenEnforced() {
	s.startInsecureKubelet()
	var reviews []authv1.SubjectAccessReview
	p := s.loadInsecurePluginWithEnforcedAccessPolicyAndKubeClient(fakeKubeClientWithSubjectAccessReview(true, &reviews))

	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	anyRef, err := anypb.New(&broker.WorkloadPIDReference{Pid: int32(pid)})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodAndContainerSelectors, selectors)
	s.Require().Len(reviews, 1)

	review := reviews[0]
	assert.Equal(s.T(), testBrokerID, review.Spec.User)
	assert.Empty(s.T(), review.Spec.Groups)
	if assert.NotNil(s.T(), review.Spec.ResourceAttributes) {
		assert.Empty(s.T(), review.Spec.ResourceAttributes.Group)
		assert.Equal(s.T(), "pods", review.Spec.ResourceAttributes.Resource)
		assert.Equal(s.T(), "default", review.Spec.ResourceAttributes.Namespace)
		assert.Equal(s.T(), "blog-24ck7", review.Spec.ResourceAttributes.Name)
		assert.Equal(s.T(), brokerImpersonationReviewVerb, review.Spec.ResourceAttributes.Verb)
	}
}

func (s *Suite) TestAttestReferenceWithPIDBrokerRBACDenied() {
	s.startInsecureKubelet()
	p := s.loadInsecurePluginWithEnforcedAccessPolicyAndKubeClient(fakeKubeClientWithSubjectAccessReview(false, nil))

	s.addPodListResponse(podListFilePath)
	s.addGetContainerResponsePidInPod()

	anyRef, err := anypb.New(&broker.WorkloadPIDReference{Pid: int32(pid)})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.RequireGRPCStatusContains(err, codes.PermissionDenied, "Kubernetes authorizer does not allow the broker to use impersonate-via-spire for the referenced object")
	s.Require().Nil(selectors)
}

func (s *Suite) TestAttestReferenceWithPodUID_FoundInKubelet() {
	s.startInsecureKubelet()
	p := s.loadInsecurePluginWithBrokerAndKubeClient(fakeKubeClientWithSubjectAccessReview(true, nil))

	s.addPodListResponse(podListFilePath)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
}

func (s *Suite) TestAttestReferenceWithPodUID_NamespaceLabels() {
	s.startInsecureKubelet()

	ns := &corev1.Namespace{}
	ns.Name = "default"
	ns.Labels = map[string]string{
		"team":        "backend",
		"environment": "production",
	}
	kubeClient := fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod(), ns)
	p := s.loadPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		enable_namespace_labels = true
		%s
	`, s.kubeletPort(), testBrokerConfig()), kubeClient)

	s.addPodListResponse(podListFilePath)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	expectedSelectors := append(slices.Clone(testPodSelectors),
		&common.Selector{Type: "k8s", Value: "ns-label:environment:production"},
		&common.Selector{Type: "k8s", Value: "ns-label:team:backend"},
	)
	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(expectedSelectors, selectors)
}

func (s *Suite) TestAttestReferenceWithPodUID_DefaultScopeDoesNotCallAPIServer() {
	s.startInsecureKubelet()

	// Serve an empty pod list so the kubelet lookup finds nothing.
	emptyPodList := []byte(`{"items":[]}`)
	s.podListMu.Lock()
	s.podList = append(s.podList, emptyPodList)
	s.podListMu.Unlock()

	var reviews []authv1.SubjectAccessReview
	var metadataPodLists int
	var livePodGets int
	var livePodLists int
	liveClient := fakeKubeClientWithSubjectAccessReviewAndRESTMapperAndInterceptors(true, &reviews, nil, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Pod); ok {
				livePodGets++
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*corev1.PodList); ok {
				livePodLists++
			}
			return c.List(ctx, list, opts...)
		},
	}, testAPIServerBlogPod())
	metadataClient := fakeKubeMetadataClientWithListHook(func(list client.ObjectList, opts ...client.ListOption) {
		if _, ok := list.(*metav1.PartialObjectMetadataList); ok {
			metadataPodLists++
		}
	}, testAPIServerBlogPodMetadata())
	cfg := fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfig())
	wa := s.loadPluginWithKubeClients(cfg, liveClient, metadataClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.RequireGRPCStatusContains(err, codes.NotFound, "pod with UID 2c48913c-b29f-11e7-9350-020968147796 not found on agent node")
	s.Require().Nil(selectors)
	assert.Zero(s.T(), metadataPodLists)
	assert.Zero(s.T(), livePodGets)
	assert.Zero(s.T(), livePodLists)
	s.Require().Empty(reviews)
}

func (s *Suite) TestAttestReferenceWithPodName_DefaultScopeDoesNotCallAPIServer() {
	s.startInsecureKubelet()

	// Serve an empty pod list so the kubelet lookup finds nothing.
	emptyPodList := []byte(`{"items":[]}`)
	s.podListMu.Lock()
	s.podList = append(s.podList, emptyPodList)
	s.podListMu.Unlock()

	var reviews []authv1.SubjectAccessReview
	var livePodGets int
	var livePodLists int
	liveClient := fakeKubeClientWithSubjectAccessReviewAndRESTMapperAndInterceptors(true, &reviews, nil, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Pod); ok {
				livePodGets++
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*corev1.PodList); ok {
				livePodLists++
			}
			return c.List(ctx, list, opts...)
		},
	}, testAPIServerBlogPod())
	cfg := fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfig())
	wa := s.loadPluginWithKubeClient(cfg, liveClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"},
		Key:  &broker.KubernetesObjectKey{Namespace: "default", Name: "blog-24ck7"},
	})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.RequireGRPCStatusContains(err, codes.NotFound, "pod default/blog-24ck7 not found on agent node")
	s.Require().Nil(selectors)
	assert.Zero(s.T(), livePodGets)
	assert.Zero(s.T(), livePodLists)
	s.Require().Empty(reviews)
}

func (s *Suite) TestAttestReferenceWithPodUID_FallbackToAPIServerWithClusterScope() {
	s.startInsecureKubelet()

	// Serve an empty pod list so the kubelet lookup finds nothing.
	emptyPodList := []byte(`{"items":[]}`)
	s.podListMu.Lock()
	s.podList = append(s.podList, emptyPodList)
	s.podListMu.Unlock()

	liveClient := fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())
	metadataClient := fakeKubeMetadataClient(testAPIServerBlogPodMetadata())
	cfg := fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfigWithClusterPodReferenceScope())
	wa := s.loadPluginWithKubeClients(cfg, liveClient, metadataClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
}

func (s *Suite) TestAttestReferenceWithPodName_FallbackToAPIServerWithClusterScope() {
	s.startInsecureKubelet()

	// Serve an empty pod list so the kubelet lookup finds nothing.
	emptyPodList := []byte(`{"items":[]}`)
	s.podListMu.Lock()
	s.podList = append(s.podList, emptyPodList)
	s.podListMu.Unlock()

	liveClient := fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())
	cfg := fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfigWithClusterPodReferenceScope())
	wa := s.loadPluginWithKubeClient(cfg, liveClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"},
		Key:  &broker.KubernetesObjectKey{Namespace: "default", Name: "blog-24ck7"},
	})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
}

func (s *Suite) TestAttestReferenceWithPodUID_FallsBackToAPIServerWhenKubeletFails() {
	s.startInsecureKubelet()

	// Do not configure a pod list response. The kubelet returns an error.
	liveClient := fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())
	metadataClient := fakeKubeMetadataClient(testAPIServerBlogPodMetadata())
	cfg := fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfigWithClusterPodReferenceScope())
	wa := s.loadPluginWithKubeClients(cfg, liveClient, metadataClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
}

func (s *Suite) TestAttestReferenceWithPodName_FallsBackToAPIServerWhenKubeletFails() {
	s.startInsecureKubelet()

	// Do not configure a pod list response. The kubelet returns an error.
	liveClient := fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())
	cfg := fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfigWithClusterPodReferenceScope())
	wa := s.loadPluginWithKubeClient(cfg, liveClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"},
		Key:  &broker.KubernetesObjectKey{Namespace: "default", Name: "blog-24ck7"},
	})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
}

func (s *Suite) TestAttestReferenceWithPodUID_FallsBackToAPIServerWhenKubeletClientDisabled() {
	liveClient := fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())
	metadataClient := fakeKubeMetadataClient(testAPIServerBlogPodMetadata())
	cfg := fmt.Sprintf(`
		disable_kubelet_client = true
		%s
`, testBrokerConfigWithClusterPodReferenceScope())
	wa := s.loadPluginWithKubeClients(cfg, liveClient, metadataClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
}

func (s *Suite) TestAttestReferenceWithPodName_FallsBackToAPIServerWhenKubeletClientDisabled() {
	liveClient := fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())
	cfg := fmt.Sprintf(`
		disable_kubelet_client = true
		%s
`, testBrokerConfigWithClusterPodReferenceScope())
	wa := s.loadPluginWithKubeClient(cfg, liveClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"},
		Key:  &broker.KubernetesObjectKey{Namespace: "default", Name: "blog-24ck7"},
	})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
}

func (s *Suite) TestAttestReferenceDefaultBrokerUsesClusterScopeWhenKubeletClientDisabled() {
	liveClient := fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())
	metadataClient := fakeKubeMetadataClient(testAPIServerBlogPodMetadata())
	// The broker is not listed, so it gets the default entry, which falls back
	// to cluster scope because node scope is unavailable when the kubelet
	// client is disabled, so the pod resolves via the API server.
	wa := s.loadPluginWithKubeClients(`
		disable_kubelet_client = true
		experimental {
			broker {
				access_policy = "permissive"
			}
		}
	`, liveClient, metadataClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
}

func (s *Suite) TestAttestReferenceEnforcedDefaultBrokerRunsRBAC() {
	s.startInsecureKubelet()
	var reviews []authv1.SubjectAccessReview
	cfg := fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		experimental {
			broker {
				access_policy = "enforced"
			}
		}
`, s.kubeletPort())
	wa := s.loadPluginWithKubeClient(cfg, fakeKubeClientWithSubjectAccessReview(true, &reviews))
	s.addPodListResponse(podListFilePath)

	// A broker with no explicit entry still runs the SubjectAccessReview under
	// enforced access policy, using the caller's SPIFFE ID as the SAR user.
	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
	s.Require().Len(reviews, 1)
	assert.Equal(s.T(), testBrokerID, reviews[0].Spec.User)
}

func (s *Suite) TestAttestReferenceWithPID_FailsWhenKubeletClientDisabled() {
	wa := s.loadPluginWithKubeClient(`disable_kubelet_client = true`, fakeKubeClientWithSubjectAccessReview(true, nil))

	anyRef, err := anypb.New(&broker.WorkloadPIDReference{Pid: int32(pid)})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(context.Background(), anyRef)
	s.RequireGRPCStatusContains(err, codes.FailedPrecondition, "kubelet client is disabled")
	s.Require().Nil(selectors)
}

func (s *Suite) TestAttestReferenceWithPodUID_DefaultScopeFailsWhenKubeletClientDisabled() {
	wa := s.loadPluginWithKubeClient(`disable_kubelet_client = true`, fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod()))

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(context.Background(), anyRef)
	s.RequireGRPCStatusContains(err, codes.FailedPrecondition, "kubelet client is disabled")
	s.Require().Nil(selectors)
}

func (s *Suite) TestFindPodByUID_FallsBackToAPIServerWithKubeletClientDisabled() {
	p := s.newPlugin()
	p.config = &k8sConfig{DisableKubeletClient: true, APIServerCacheEnabled: true}
	p.kubeClient = fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())
	p.kubeMetadataClient = fakeKubeMetadataClient(testAPIServerBlogPodMetadata())

	pod, err := p.findPodByUID(context.Background(), &k8sConfig{DisableKubeletClient: true}, testPodUID, podReferenceScopeCluster)
	s.Require().NoError(err)
	s.Require().Equal(testPodUID, string(pod.UID))
}

func (s *Suite) TestFindPodByName_FallsBackToAPIServerWithKubeletClientDisabled() {
	p := s.newPlugin()
	p.kubeClient = fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())

	pod, err := p.findPodByName(context.Background(), &k8sConfig{DisableKubeletClient: true}, "default", "blog-24ck7", podReferenceScopeCluster)
	s.Require().NoError(err)
	s.Require().Equal(testPodUID, string(pod.UID))
}

func (s *Suite) TestFindPodByUID_AgentNodeScopeRequiresEnabledKubeletClient() {
	p := s.newPlugin()
	p.kubeClient = fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())
	p.kubeMetadataClient = fakeKubeMetadataClient(testAPIServerBlogPodMetadata())

	pod, err := p.findPodByUID(context.Background(), &k8sConfig{DisableKubeletClient: true}, testPodUID, podReferenceScopeAgentNode)
	s.RequireGRPCStatusContains(err, codes.FailedPrecondition, "kubelet client is disabled")
	s.Require().Nil(pod)
}

func (s *Suite) TestFindPodByName_AgentNodeScopeRequiresEnabledKubeletClient() {
	p := s.newPlugin()
	p.kubeClient = fakeKubeClientWithSubjectAccessReview(true, nil, testAPIServerBlogPod())

	pod, err := p.findPodByName(context.Background(), &k8sConfig{DisableKubeletClient: true}, "default", "blog-24ck7", podReferenceScopeAgentNode)
	s.RequireGRPCStatusContains(err, codes.FailedPrecondition, "kubelet client is disabled")
	s.Require().Nil(pod)
}

func (s *Suite) TestAttestReferenceWithPodUID_NotFound() {
	s.startInsecureKubelet()

	emptyPodList := []byte(`{"items":[]}`)
	s.podListMu.Lock()
	s.podList = append(s.podList, emptyPodList)
	s.podListMu.Unlock()

	liveClient := fakeKubeClientWithSubjectAccessReview(true, nil)
	metadataClient := fakeKubeMetadataClient()
	cfg := fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfig())
	wa := s.loadPluginWithKubeClients(cfg, liveClient, metadataClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: "nonexistent-uid"})
	s.Require().NoError(err)

	selectors, err := wa.AttestReference(testBrokerContext(), anyRef)
	s.RequireGRPCStatusContains(err, codes.NotFound, "not found")
	s.Require().Nil(selectors)
}

func (s *Suite) TestAttestReferenceUnsupportedType() {
	s.startInsecureKubelet()
	p := s.loadInsecurePluginWithBroker()

	anyRef := &anypb.Any{TypeUrl: "type.googleapis.com/unsupported.Type", Value: []byte{}}

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.RequireGRPCStatusContains(err, codes.InvalidArgument, "unsupported reference type")
	s.Require().Nil(selectors)
}

func (s *Suite) TestAttestReferenceKubernetesObjectValidation() {
	s.startInsecureKubelet()
	p := s.loadInsecurePluginWithBrokerAndKubeClient(fakeKubeClientWithSubjectAccessReview(true, nil))

	testCases := []struct {
		name   string
		ref    *broker.KubernetesObjectReference
		errMsg string
	}{
		{
			name:   "missing type",
			ref:    &broker.KubernetesObjectReference{Uid: testPodUID},
			errMsg: "object reference is missing type",
		},
		{
			name:   "missing plural",
			ref:    &broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Group: "core"}, Uid: testPodUID},
			errMsg: "object reference type is missing plural",
		},
		{
			name:   "missing group",
			ref:    &broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods"}, Uid: testPodUID},
			errMsg: "object reference type is missing group",
		},
		{
			name:   "missing key and uid",
			ref:    &broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}},
			errMsg: "object reference is missing key and UID",
		},
		{
			name: "key missing name",
			ref: &broker.KubernetesObjectReference{
				Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"},
				Key:  &broker.KubernetesObjectKey{Namespace: "shop"},
			},
			errMsg: "object reference key is missing name",
		},
		{
			name: "pod key missing namespace",
			ref: &broker.KubernetesObjectReference{
				Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"},
				Key:  &broker.KubernetesObjectKey{Name: "checkout"},
			},
			errMsg: "namespace is required when name is set for a namespaced resource",
		},
	}

	for _, tc := range testCases {
		s.T().Run(tc.name, func(t *testing.T) {
			anyRef, err := anypb.New(tc.ref)
			s.Require().NoError(err)

			selectors, err := p.AttestReference(testBrokerContext(), anyRef)
			s.RequireGRPCStatusContains(err, codes.InvalidArgument, tc.errMsg)
			s.Require().Nil(selectors)
		})
	}
}

func (s *Suite) TestAttestReferenceRequiresBrokerConfig() {
	s.startInsecureKubelet()
	p := s.loadInsecurePlugin()

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.RequireGRPCStatusContains(err, codes.Internal, "broker configuration missing")
	s.Require().Nil(selectors)
}

func (s *Suite) TestAttestReferenceUnlistedBrokerUsesDefaultEntry() {
	s.startInsecureKubelet()
	p := s.loadPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		experimental {
			broker {
				access_policy = "permissive"
			}
		}
	`, s.kubeletPort()), fakeKubeClientWithSubjectAccessReview(true, nil))
	s.addPodListResponse(podListFilePath)

	// A broker caller with no entry in the brokers list resolves via the
	// default (node-scoped) entry; brokers do not have to be enumerated.
	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
}

func (s *Suite) TestAttestReferenceWithoutBrokerCallerDoesNotRequireBrokerConfig() {
	s.startInsecureKubelet()
	p := s.loadInsecurePlugin()
	s.addPodListResponse(podListFilePath)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(context.Background(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
}

func (s *Suite) TestAttestReferenceWithoutBrokerCallerDoesNotRunBrokerRBAC() {
	s.startInsecureKubelet()
	var reviews []authv1.SubjectAccessReview
	p := s.loadInsecurePluginWithBrokerAndKubeClient(fakeKubeClientWithSubjectAccessReview(false, &reviews))
	s.addPodListResponse(podListFilePath)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(context.Background(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
	s.Require().Empty(reviews)
}

func (s *Suite) TestAttestReferenceBrokerRBACDenied() {
	s.startInsecureKubelet()
	p := s.loadInsecurePluginWithEnforcedAccessPolicyAndKubeClient(fakeKubeClientWithSubjectAccessReview(false, nil))
	s.addPodListResponse(podListFilePath)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.RequireGRPCStatusContains(err, codes.PermissionDenied, "Kubernetes authorizer does not allow the broker to use impersonate-via-spire for the referenced object")
	s.Require().Nil(selectors)
}

func (s *Suite) TestAttestReferenceBrokerRBACUsesResolvedObject() {
	s.startInsecureKubelet()
	var reviews []authv1.SubjectAccessReview
	p := s.loadInsecurePluginWithEnforcedAccessPolicyAndKubeClient(fakeKubeClientWithSubjectAccessReview(true, &reviews))
	s.addPodListResponse(podListFilePath)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{Type: &broker.KubernetesObjectType{Plural: "pods", Group: "core"}, Uid: testPodUID})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.requireSelectorsEqual(testPodSelectors, selectors)
	s.Require().Len(reviews, 1)

	review := reviews[0]
	assert.Equal(s.T(), testBrokerID, review.Spec.User)
	assert.Empty(s.T(), review.Spec.Groups)
	if assert.NotNil(s.T(), review.Spec.ResourceAttributes) {
		assert.Empty(s.T(), review.Spec.ResourceAttributes.Group)
		assert.Equal(s.T(), "pods", review.Spec.ResourceAttributes.Resource)
		assert.Equal(s.T(), "default", review.Spec.ResourceAttributes.Namespace)
		assert.Equal(s.T(), "blog-24ck7", review.Spec.ResourceAttributes.Name)
		assert.Equal(s.T(), brokerImpersonationReviewVerb, review.Spec.ResourceAttributes.Verb)
	}
}

func (s *Suite) TestAttestReferenceGenericObject_NamespaceLabels() {
	s.startInsecureKubelet()

	gvk := schema.GroupVersionKind{
		Group:   "kustomize.toolkit.fluxcd.io",
		Version: "v1",
		Kind:    "Kustomization",
	}
	gvr := schema.GroupVersionResource{
		Group:    gvk.Group,
		Version:  gvk.Version,
		Resource: "kustomizations",
	}
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{gvk.GroupVersion()})
	mapper.AddSpecific(gvk, gvr, schema.GroupVersionResource{
		Group:    gvk.Group,
		Version:  gvk.Version,
		Resource: "kustomization",
	}, meta.RESTScopeNamespace)

	obj := &metav1.PartialObjectMetadata{
		Name:      "tenant-a",
		Namespace: "flux-system",
		UID:       "kustomization-uid",
	}
	obj.SetGroupVersionKind(gvk)

	ns := &corev1.Namespace{}
	ns.Name = "flux-system"
	ns.Labels = map[string]string{
		"team": "platform",
	}

	kubeClient := fakeKubeClientWithSubjectAccessReviewAndRESTMapper(true, nil, mapper, obj, ns)
	p := s.loadPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		enable_namespace_labels = true
		%s
	`, s.kubeletPort(), testBrokerConfigWithClusterPodReferenceScope()), kubeClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{
			Plural: "kustomizations",
			Group:  "kustomize.toolkit.fluxcd.io",
		},
		Uid: "kustomization-uid",
	})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)

	selectorValues := make([]string, 0, len(selectors))
	for _, selector := range selectors {
		selectorValues = append(selectorValues, selector.Value)
	}
	assert.Contains(s.T(), selectorValues, "ns-label:team:platform")
	assert.Contains(s.T(), selectorValues, "namespace:flux-system")
	assert.Contains(s.T(), selectorValues, "name:tenant-a")
}

func (s *Suite) TestAttestReferenceGenericObjectRefreshesMapperOnNotFound() {
	s.startInsecureKubelet()

	group := "example.org"
	oldGVK := schema.GroupVersionKind{Group: group, Version: "v1beta1", Kind: "Widget"}
	newGVK := schema.GroupVersionKind{Group: group, Version: "v1", Kind: "Widget"}

	refreshes := 0
	mapper := newRefreshableRESTMapper(testRESTMapperFor(oldGVK), func() (meta.RESTMapper, error) {
		refreshes++
		return testRESTMapperFor(newGVK), nil
	})
	mapper.refreshCooldown = 0

	obj := &metav1.PartialObjectMetadata{
		Name:      "widget-a",
		Namespace: "default",
		UID:       "widget-uid",
	}
	obj.SetGroupVersionKind(newGVK)

	p := s.loadPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
	`, s.kubeletPort(), testBrokerConfigWithClusterPodReferenceScope()),
		fakeKubeClientWithSubjectAccessReviewAndRESTMapper(true, nil, mapper, obj))

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{
			Plural: "widgets",
			Group:  group,
		},
		Key: &broker.KubernetesObjectKey{
			Namespace: "default",
			Name:      "widget-a",
		},
	})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.Require().Equal(1, refreshes)

	selectorValues := make([]string, 0, len(selectors))
	for _, selector := range selectors {
		selectorValues = append(selectorValues, selector.Value)
	}
	assert.Contains(s.T(), selectorValues, "version:v1")
	assert.Contains(s.T(), selectorValues, "apiVersion:example.org/v1")
	assert.Contains(s.T(), selectorValues, "name:widget-a")
}

func (s *Suite) TestAttestReferenceGenericObjectRefreshesMapperOnListNotFound() {
	s.startInsecureKubelet()

	group := "example.org"
	oldGVK := schema.GroupVersionKind{Group: group, Version: "v1beta1", Kind: "Widget"}
	newGVK := schema.GroupVersionKind{Group: group, Version: "v1", Kind: "Widget"}

	refreshes := 0
	mapper := newRefreshableRESTMapper(testRESTMapperFor(oldGVK), func() (meta.RESTMapper, error) {
		refreshes++
		return testRESTMapperFor(newGVK), nil
	})
	mapper.refreshCooldown = 0

	obj := &metav1.PartialObjectMetadata{
		Name:      "widget-a",
		Namespace: "default",
		UID:       "widget-uid",
	}
	obj.SetGroupVersionKind(newGVK)

	listCalls := 0
	kubeClient := fakeKubeClientWithSubjectAccessReviewAndRESTMapperAndInterceptors(true, nil, mapper, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			listCalls++
			if listCalls == 1 {
				return apierrors.NewNotFound(schema.GroupResource{Group: group, Resource: "widgets"}, "")
			}
			return c.List(ctx, list, opts...)
		},
	}, obj)

	p := s.loadPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
	`, s.kubeletPort(), testBrokerConfigWithClusterPodReferenceScope()), kubeClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{
			Plural: "widgets",
			Group:  group,
		},
		Uid: "widget-uid",
	})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.Require().Equal(1, refreshes)
	s.Require().Equal(2, listCalls)

	selectorValues := make([]string, 0, len(selectors))
	for _, selector := range selectors {
		selectorValues = append(selectorValues, selector.Value)
	}
	assert.Contains(s.T(), selectorValues, "version:v1")
	assert.Contains(s.T(), selectorValues, "name:widget-a")
}

func (s *Suite) TestAttestReferenceGenericObjectDoesNotRetryWithinCooldown() {
	s.startInsecureKubelet()

	group := "example.org"
	oldGVK := schema.GroupVersionKind{Group: group, Version: "v1beta1", Kind: "Widget"}
	newGVK := schema.GroupVersionKind{Group: group, Version: "v1", Kind: "Widget"}

	now := time.Unix(0, 0)
	refreshes := 0
	mapper := newRefreshableRESTMapper(testRESTMapperFor(oldGVK), func() (meta.RESTMapper, error) {
		refreshes++
		return testRESTMapperFor(newGVK), nil
	})
	mapper.now = func() time.Time { return now }
	mapper.refreshCooldown = time.Minute

	gets := 0
	kubeClient := fakeKubeClientWithSubjectAccessReviewAndRESTMapperAndInterceptors(true, nil, mapper, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			gets++
			return c.Get(ctx, key, obj, opts...)
		},
	})

	p := s.loadPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
	`, s.kubeletPort(), testBrokerConfigWithClusterPodReferenceScope()), kubeClient)

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{
			Plural: "widgets",
			Group:  group,
		},
		Key: &broker.KubernetesObjectKey{
			Namespace: "default",
			Name:      "missing-widget",
		},
	})
	s.Require().NoError(err)

	_, err = p.AttestReference(testBrokerContext(), anyRef)
	s.Require().Error(err)
	s.Require().Equal(codes.NotFound, status.Code(err))
	s.Require().Equal(1, refreshes)
	s.Require().Equal(2, gets)

	_, err = p.AttestReference(testBrokerContext(), anyRef)
	s.Require().Error(err)
	s.Require().Equal(codes.NotFound, status.Code(err))
	s.Require().Equal(1, refreshes, "mapper should not be refreshed again within the cooldown")
	s.Require().Equal(3, gets, "lookup should not be retried within the cooldown")
}

func (s *Suite) TestTransitionKubeInformer() {
	p := s.newPlugin()
	cache := &recordingInformerRemover{}
	p.kubeCache = cache
	p.kubeInformers = make(map[schema.GroupResource]*kubeInformerState)

	gr := schema.GroupResource{Group: "example.org", Resource: "widgets"}
	oldGVK := schema.GroupVersionKind{Group: gr.Group, Version: "v1beta1", Kind: "Widget"}
	newGVK := schema.GroupVersionKind{Group: gr.Group, Version: "v1", Kind: "Widget"}

	state := p.kubeInformerState(gr)
	s.Require().NotNil(state)

	state.mu.Lock()
	s.Require().True(p.transitionKubeInformer(s.T().Context(), state, oldGVK, 1))
	state.mu.Unlock()
	s.Require().Empty(cache.removed)

	state.mu.Lock()
	s.Require().True(p.transitionKubeInformer(s.T().Context(), state, oldGVK, 1))
	state.mu.Unlock()
	s.Require().Empty(cache.removed)

	state.mu.Lock()
	s.Require().True(p.transitionKubeInformer(s.T().Context(), state, newGVK, 2))
	state.mu.Unlock()
	s.Require().Equal([]schema.GroupVersionKind{oldGVK}, cache.removed)

	// A request that started before the mapper refresh must not move the
	// informer back to the previous version.
	state.mu.Lock()
	s.Require().False(p.transitionKubeInformer(s.T().Context(), state, oldGVK, 1))
	state.mu.Unlock()
	s.Require().Equal([]schema.GroupVersionKind{oldGVK}, cache.removed)
	s.Require().Equal(uint64(2), state.generation)
	s.Require().Contains(state.gvks, newGVK)
}

func (s *Suite) TestTransitionKubeInformerRetriesRemoval() {
	p := s.newPlugin()
	cache := &recordingInformerRemover{failures: 1}
	p.kubeCache = cache
	p.kubeInformers = make(map[schema.GroupResource]*kubeInformerState)

	gr := schema.GroupResource{Group: "example.org", Resource: "widgets"}
	oldGVK := schema.GroupVersionKind{Group: gr.Group, Version: "v1beta1", Kind: "Widget"}
	newGVK := schema.GroupVersionKind{Group: gr.Group, Version: "v1", Kind: "Widget"}

	state := p.kubeInformerState(gr)
	state.mu.Lock()
	p.transitionKubeInformer(s.T().Context(), state, oldGVK, 1)
	s.Require().True(p.transitionKubeInformer(s.T().Context(), state, newGVK, 2))
	s.Require().Equal([]schema.GroupVersionKind{oldGVK}, cache.removed)
	s.Require().Contains(state.gvks, oldGVK, "failed removal should be retried")
	state.mu.Unlock()

	state.mu.Lock()
	s.Require().True(p.transitionKubeInformer(s.T().Context(), state, newGVK, 2))
	state.mu.Unlock()
	s.Require().Equal([]schema.GroupVersionKind{oldGVK, oldGVK}, cache.removed)
	s.Require().NotContains(state.gvks, oldGVK)
}

func (s *Suite) TestPruneKubeInformersRemovesResourcesMissingFromDiscovery() {
	p := s.newPlugin()
	cache := &recordingInformerRemover{}
	p.kubeCache = cache
	p.kubeInformers = make(map[schema.GroupResource]*kubeInformerState)

	gr := schema.GroupResource{Group: "example.org", Resource: "widgets"}
	presentGVK := schema.GroupVersionKind{Group: gr.Group, Version: "v1", Kind: "Widget"}
	goneGVK := schema.GroupVersionKind{Group: gr.Group, Version: "v1beta1", Kind: "Widget"}

	state := p.kubeInformerState(gr)
	state.gvks[presentGVK] = struct{}{}
	state.gvks[goneGVK] = struct{}{}

	p.pruneKubeInformers(s.T().Context(), testRESTMapperFor(presentGVK))

	s.Require().Equal([]schema.GroupVersionKind{goneGVK}, cache.removed)
	s.Require().Contains(state.gvks, presentGVK)
	s.Require().NotContains(state.gvks, goneGVK)
}

func (s *Suite) TestPruneKubeInformersRetriesRemoval() {
	p := s.newPlugin()
	cache := &recordingInformerRemover{failures: 1}
	p.kubeCache = cache
	p.kubeInformers = make(map[schema.GroupResource]*kubeInformerState)

	gr := schema.GroupResource{Group: "example.org", Resource: "widgets"}
	goneGVK := schema.GroupVersionKind{Group: gr.Group, Version: "v1", Kind: "Widget"}

	state := p.kubeInformerState(gr)
	state.gvks[goneGVK] = struct{}{}

	p.pruneKubeInformers(s.T().Context(), meta.NewDefaultRESTMapper(nil))
	s.Require().Equal([]schema.GroupVersionKind{goneGVK}, cache.removed)
	s.Require().Contains(state.gvks, goneGVK, "failed removal should be retried")

	p.pruneKubeInformers(s.T().Context(), meta.NewDefaultRESTMapper(nil))
	s.Require().Equal([]schema.GroupVersionKind{goneGVK, goneGVK}, cache.removed)
	s.Require().NotContains(state.gvks, goneGVK)
}

func (s *Suite) TestKubeRESTMapperRefreshPrunesRemovedResources() {
	gvk := schema.GroupVersionKind{Group: "example.org", Version: "v1", Kind: "Widget"}
	mapper := newRefreshableRESTMapper(testRESTMapperFor(gvk), func() (meta.RESTMapper, error) {
		return meta.NewDefaultRESTMapper(nil), nil
	})

	p := s.newPlugin()
	p.SetLogger(hclog.NewNullLogger())
	p.mu.Lock()
	p.config = &k8sConfig{
		APIServerCacheEnabled:         true,
		APIServerCacheRefreshInterval: time.Minute,
	}
	p.mu.Unlock()

	cache := &recordingInformerRemover{}
	p.kubeCache = cache
	p.kubeInformers = make(map[schema.GroupResource]*kubeInformerState)

	state := p.kubeInformerState(schema.GroupResource{Group: gvk.Group, Resource: "widgets"})
	state.gvks[gvk] = struct{}{}

	p.refreshKubeRESTMapper(s.T().Context(), mapper)

	s.Require().Equal(uint64(1), mapper.generation())
	s.Require().Equal([]schema.GroupVersionKind{gvk}, cache.removed)
	s.Require().Empty(state.gvks)
}

func (s *Suite) TestAttestByObjectReferenceRefreshesCachedVersion() {
	s.startInsecureKubelet()

	group := "example.org"
	oldGVK := schema.GroupVersionKind{Group: group, Version: "v1beta1", Kind: "Widget"}
	newGVK := schema.GroupVersionKind{Group: group, Version: "v1", Kind: "Widget"}

	refreshes := 0
	mapper := newRefreshableRESTMapper(testRESTMapperFor(oldGVK), func() (meta.RESTMapper, error) {
		refreshes++
		return testRESTMapperFor(newGVK), nil
	})

	oldObj := &metav1.PartialObjectMetadata{
		Name:      "widget-a",
		Namespace: "default",
		UID:       "widget-uid",
	}
	oldObj.SetGroupVersionKind(oldGVK)
	newObj := oldObj.DeepCopy()
	newObj.SetGroupVersionKind(newGVK)

	kubeClient := fakeKubeClientWithSubjectAccessReviewAndRESTMapper(true, nil, mapper, oldObj, newObj)
	p := s.loadRawPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		experimental {
			api_server {
				cache {
					enabled = true
					rest_mapper_refresh_interval = "1m"
				}
			}
		}
	`, s.kubeletPort()), kubeClient)

	cache := &recordingInformerRemover{}
	p.kubeCache = cache
	p.kubeInformers = make(map[schema.GroupResource]*kubeInformerState)

	ref := &broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{
			Plural: "widgets",
			Group:  group,
		},
		Key: &broker.KubernetesObjectKey{
			Namespace: "default",
			Name:      "widget-a",
		},
	}

	result, err := p.attestByObjectReference(s.T().Context(), ref)
	s.Require().NoError(err)
	s.Require().Contains(result.Response.SelectorValues, "version:v1beta1")
	s.Require().Empty(cache.removed)

	// The background refresher runs independently of attestations.
	s.Require().NoError(refreshRESTMapper(s.T().Context(), mapper))
	result, err = p.attestByObjectReference(s.T().Context(), ref)
	s.Require().NoError(err)
	s.Require().Equal(1, refreshes)
	s.Require().Contains(result.Response.SelectorValues, "version:v1")
	s.Require().Equal([]schema.GroupVersionKind{oldGVK}, cache.removed)
}

func (s *Suite) TestAttestByObjectReferencePrunesInformerWhenResourceDisappears() {
	s.startInsecureKubelet()

	group := "example.org"
	gvk := schema.GroupVersionKind{Group: group, Version: "v1", Kind: "Widget"}

	refreshes := 0
	mapper := newRefreshableRESTMapper(testRESTMapperFor(gvk), func() (meta.RESTMapper, error) {
		refreshes++
		return meta.NewDefaultRESTMapper(nil), nil
	})
	mapper.refreshCooldown = 0

	obj := &metav1.PartialObjectMetadata{
		Name:      "widget-a",
		Namespace: "default",
		UID:       "widget-uid",
	}
	obj.SetGroupVersionKind(gvk)

	gets := 0
	kubeClient := fakeKubeClientWithSubjectAccessReviewAndRESTMapperAndInterceptors(true, nil, mapper, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			gets++
			if gets > 1 {
				return apierrors.NewNotFound(schema.GroupResource{Group: group, Resource: "widgets"}, key.Name)
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}, obj)

	p := s.loadRawPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		experimental {
			api_server {
				cache {
					enabled = true
					rest_mapper_refresh_interval = "1m"
				}
			}
		}
	`, s.kubeletPort()), kubeClient)

	cache := &recordingInformerRemover{}
	p.kubeCache = cache
	p.kubeInformers = make(map[schema.GroupResource]*kubeInformerState)

	ref := &broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{
			Plural: "widgets",
			Group:  group,
		},
		Key: &broker.KubernetesObjectKey{
			Namespace: "default",
			Name:      "widget-a",
		},
	}

	_, err := p.attestByObjectReference(s.T().Context(), ref)
	s.Require().NoError(err)

	state := p.kubeInformerState(schema.GroupResource{Group: group, Resource: "widgets"})
	s.Require().Contains(state.gvks, gvk)

	// The object read now fails with NotFound, the refresh discovers that the
	// resource is gone, and the informer for it is removed before the retry.
	_, err = p.attestByObjectReference(s.T().Context(), ref)
	s.Require().Error(err)
	s.Require().Equal(codes.InvalidArgument, status.Code(err))
	s.Require().Equal(1, refreshes)
	s.Require().Equal([]schema.GroupVersionKind{gvk}, cache.removed)
	s.Require().Empty(state.gvks)
}

func (s *Suite) TestKubeRESTMapperRefreshLoop() {
	gvk := schema.GroupVersionKind{Group: "example.org", Version: "v1", Kind: "Widget"}

	refreshed := make(chan struct{}, 1)
	mapper := newRefreshableRESTMapper(testRESTMapperFor(gvk), func() (meta.RESTMapper, error) {
		refreshed <- struct{}{}
		return testRESTMapperFor(gvk), nil
	})

	p := s.newPlugin()
	p.SetLogger(hclog.NewNullLogger())
	s.T().Cleanup(func() {
		s.Require().NoError(p.Close())
	})
	p.mu.Lock()
	p.config = &k8sConfig{
		APIServerCacheEnabled:         true,
		APIServerCacheRefreshInterval: time.Minute,
	}
	p.mu.Unlock()

	p.kubeMu.Lock()
	p.startKubeRESTMapperRefresh(mapper)
	p.kubeMu.Unlock()

	s.clock.WaitForTimer(minAPIServerCacheRefreshInterval, "waiting for mapper refresh timer")
	s.clock.Add(time.Minute)

	select {
	case <-refreshed:
	case <-time.After(10 * time.Second):
		s.T().Fatal("mapper refresh did not run")
	}
	s.Require().Equal(uint64(1), mapper.generation())
}

func (s *Suite) TestAttestByObjectReferenceRetriesAfterConcurrentMappingRefresh() {
	s.startInsecureKubelet()

	group := "example.org"
	oldGVK := schema.GroupVersionKind{Group: group, Version: "v1beta1", Kind: "Widget"}
	newGVK := schema.GroupVersionKind{Group: group, Version: "v1", Kind: "Widget"}

	mapper := newRefreshableRESTMapper(testRESTMapperFor(oldGVK), func() (meta.RESTMapper, error) {
		return testRESTMapperFor(newGVK), nil
	})

	oldObj := &metav1.PartialObjectMetadata{
		Name:      "widget-a",
		Namespace: "default",
		UID:       "widget-uid",
	}
	oldObj.SetGroupVersionKind(oldGVK)
	newObj := oldObj.DeepCopy()
	newObj.SetGroupVersionKind(newGVK)

	var gets []schema.GroupVersionKind
	kubeClient := fakeKubeClientWithSubjectAccessReviewAndRESTMapperAndInterceptors(true, nil, mapper, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			gvk := obj.GetObjectKind().GroupVersionKind()
			gets = append(gets, gvk)
			if gvk == oldGVK {
				// Simulate another request refreshing the mapper after this
				// request resolved the old mapping but before it reads the
				// object.
				s.Require().NoError(mapper.refreshAfterMiss(ctx))
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}, oldObj, newObj)

	p := s.loadRawPluginWithKubeClient(fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		experimental {
			api_server {
				cache {
					enabled = true
					rest_mapper_refresh_interval = "1m"
				}
			}
		}
	`, s.kubeletPort()), kubeClient)

	cache := &recordingInformerRemover{}
	p.kubeCache = cache
	p.kubeInformers = make(map[schema.GroupResource]*kubeInformerState)

	ref := &broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{
			Plural: "widgets",
			Group:  group,
		},
		Key: &broker.KubernetesObjectKey{
			Namespace: "default",
			Name:      "widget-a",
		},
	}

	result, err := p.attestByObjectReference(s.T().Context(), ref)
	s.Require().NoError(err)
	s.Require().Contains(result.Response.SelectorValues, "version:v1")
	s.Require().Equal([]schema.GroupVersionKind{oldGVK, newGVK}, gets, "obsolete lookup should be retried with the new mapping")
	s.Require().Equal([]schema.GroupVersionKind{oldGVK}, cache.removed)

	state := p.kubeInformerState(schema.GroupResource{Group: group, Resource: "widgets"})
	s.Require().NotNil(state)
	s.Require().Equal(uint64(1), state.generation)
	s.Require().NotContains(state.gvks, oldGVK)
	s.Require().Contains(state.gvks, newGVK)
}

func (s *Suite) TestAttestReferenceBrokerRBACUsesResolvedGenericObject() {
	s.startInsecureKubelet()

	gvk := schema.GroupVersionKind{
		Group:   "kustomize.toolkit.fluxcd.io",
		Version: "v1",
		Kind:    "Kustomization",
	}
	gvr := schema.GroupVersionResource{
		Group:    gvk.Group,
		Version:  gvk.Version,
		Resource: "kustomizations",
	}
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{gvk.GroupVersion()})
	mapper.AddSpecific(gvk, gvr, schema.GroupVersionResource{
		Group:    gvk.Group,
		Version:  gvk.Version,
		Resource: "kustomization",
	}, meta.RESTScopeNamespace)

	obj := &metav1.PartialObjectMetadata{
		Name:      "tenant-a",
		Namespace: "flux-system",
		UID:       "kustomization-uid",
	}
	obj.SetGroupVersionKind(gvk)

	var reviews []authv1.SubjectAccessReview
	// Non-pod objects require cluster scope, so this broker is listed with it.
	cfg := fmt.Sprintf(`
		kubelet_read_only_port = %d
		max_poll_attempts = 5
		poll_retry_interval = "1s"
		%s
`, s.kubeletPort(), testBrokerConfigWithAccessPolicy(string(podReferenceScopeCluster), string(brokerAccessPolicyEnforced)))
	p := s.loadPluginWithKubeClient(cfg, fakeKubeClientWithSubjectAccessReviewAndRESTMapper(true, &reviews, mapper, obj))

	anyRef, err := anypb.New(&broker.KubernetesObjectReference{
		Type: &broker.KubernetesObjectType{
			Plural: "kustomizations",
			Group:  "kustomize.toolkit.fluxcd.io",
		},
		Uid: "kustomization-uid",
	})
	s.Require().NoError(err)

	selectors, err := p.AttestReference(testBrokerContext(), anyRef)
	s.Require().NoError(err)
	s.Require().Len(reviews, 1)

	selectorValues := make([]string, 0, len(selectors))
	for _, selector := range selectors {
		assert.Equal(s.T(), "k8s", selector.Type)
		selectorValues = append(selectorValues, selector.Value)
	}
	assert.Contains(s.T(), selectorValues, "uid:kustomization-uid")
	assert.Contains(s.T(), selectorValues, "namespace:flux-system")
	assert.Contains(s.T(), selectorValues, "name:tenant-a")

	review := reviews[0]
	assert.Equal(s.T(), testBrokerID, review.Spec.User)
	assert.Empty(s.T(), review.Spec.Groups)
	if assert.NotNil(s.T(), review.Spec.ResourceAttributes) {
		assert.Equal(s.T(), "kustomize.toolkit.fluxcd.io", review.Spec.ResourceAttributes.Group)
		assert.Equal(s.T(), "kustomizations", review.Spec.ResourceAttributes.Resource)
		assert.Equal(s.T(), "flux-system", review.Spec.ResourceAttributes.Namespace)
		assert.Equal(s.T(), "tenant-a", review.Spec.ResourceAttributes.Name)
		assert.Equal(s.T(), brokerImpersonationReviewVerb, review.Spec.ResourceAttributes.Verb)
	}
}

type fakeSigstoreVerifier struct {
	mu sync.Mutex

	SigDetailsSets map[string][]string
}

func newFakeSigstoreVerifier(selectors map[string][]string) *fakeSigstoreVerifier {
	return &fakeSigstoreVerifier{
		SigDetailsSets: selectors,
	}
}

func (v *fakeSigstoreVerifier) Verify(_ context.Context, imageID string) ([]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if selectors, found := v.SigDetailsSets[imageID]; found {
		return selectors, nil
	}

	return nil, fmt.Errorf("failed to verify signature for image %s", imageID)
}

func TestGetSelectorValuesFromObjectMeta(t *testing.T) {
	truePtr := true
	falsePtr := false

	for _, tc := range []struct {
		name     string
		objType  *broker.KubernetesObjectType
		gvk      schema.GroupVersionKind
		obj      *metav1.PartialObjectMetadata
		expected []string
	}{
		{
			name:    "namespaced with all fields",
			objType: &broker.KubernetesObjectType{Plural: "deployments", Group: "apps"},
			gvk:     schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"},
			obj: &metav1.PartialObjectMetadata{
				Name:        "checkout",
				Namespace:   "shop",
				UID:         "a1b2c3",
				Labels:      map[string]string{"app": "checkout"},
				Annotations: map[string]string{"team": "payments"}, // ignored — annotations are not used as selectors
				OwnerReferences: []metav1.OwnerReference{
					{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "checkout-rs", UID: "owner-uid-1", Controller: &truePtr},
					{APIVersion: "v1", Kind: "ConfigMap", Name: "checkout-cm", UID: "owner-uid-2", Controller: &falsePtr},
				},
			},
			expected: []string{
				"uid:a1b2c3",
				"resource:deployments.apps",
				"plural:deployments",
				"group:apps",
				"version:v1",
				"apiVersion:apps/v1",
				"kind:Deployment",
				"name:checkout",
				"namespace:shop",
				"key:shop/checkout",
				"label:app:checkout",
				"owner-key:apps/ReplicaSet/checkout-rs",
				"owner-uid:apps/ReplicaSet/owner-uid-1",
				"controller-key:apps/ReplicaSet/checkout-rs",
				"controller-uid:apps/ReplicaSet/owner-uid-1",
				"owner-key:core/ConfigMap/checkout-cm",
				"owner-uid:core/ConfigMap/owner-uid-2",
			},
		},
		{
			name:    "cluster-scoped, no owners/labels",
			objType: &broker.KubernetesObjectType{Plural: "nodes", Group: "core"},
			gvk:     schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Node"},
			obj: &metav1.PartialObjectMetadata{
				Name: "ip-10-0-1-42.ec2.internal",
				UID:  "node-uid",
			},
			expected: []string{
				"uid:node-uid",
				"resource:nodes.core",
				"plural:nodes",
				"group:core",
				"version:v1",
				"apiVersion:v1",
				"kind:Node",
				"name:ip-10-0-1-42.ec2.internal",
				"key:ip-10-0-1-42.ec2.internal",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := getSelectorValuesFromObjectMeta(tc.objType, tc.gvk, tc.obj)
			assert.ElementsMatch(t, tc.expected, got)
		})
	}
}
