package endpoints

import (
	"context"
	"testing"
	"time"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/pkg/agent/manager"
	"github.com/spiffe/spire/pkg/common/util"
	workloadx509v1 "github.com/spiffe/spire/proto/private/agent/workloadx509/v1"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/spiffe/spire/test/fakes/fakemetrics"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestWorkloadX509Endpoint(t *testing.T) {
	for _, tt := range []struct {
		name    string
		enabled bool
		header  string
		code    codes.Code
	}{
		{name: "disabled by default", header: "true", code: codes.Unimplemented},
		{name: "missing security header", enabled: true, code: codes.InvalidArgument},
		{name: "incorrect security header", enabled: true, header: "false", code: codes.InvalidArgument},
		{name: "unregistered caller", enabled: true, header: "true", code: codes.PermissionDenied},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, client := startWorkloadX509Endpoint(t, tt.enabled, WorkloadAPIRateLimitConfig{})
			if tt.header != "" {
				ctx = metadata.AppendToOutgoingContext(ctx, "workload.spiffe.io", tt.header)
			}
			_, err := client.IssueX509SVID(ctx, &workloadx509v1.IssueX509SVIDRequest{
				SpiffeId: "spiffe://example.org/csr-test",
				Csr:      []byte("CSR"),
			})
			require.Equal(t, tt.code, status.Code(err))
		})
	}
}

func TestWorkloadX509EndpointRateLimit(t *testing.T) {
	for _, tt := range []struct {
		name  string
		rate  int
		burst int
	}{
		{name: "default", burst: 10},
		{name: "configured override", rate: 2, burst: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clk := setupTestClock(t)
			ctx, client := startWorkloadX509Endpoint(t, true, WorkloadAPIRateLimitConfig{IssueX509SVID: tt.rate})
			ctx = metadata.AppendToOutgoingContext(ctx, "workload.spiffe.io", "true")
			req := &workloadx509v1.IssueX509SVIDRequest{
				SpiffeId: "spiffe://example.org/csr-test",
				Csr:      []byte("CSR"),
			}

			// Requests within the burst reach the authorization check.
			for i := range tt.burst {
				_, err := client.IssueX509SVID(ctx, req)
				require.Equal(t, codes.PermissionDenied, status.Code(err), "request %d", i+1)
			}
			_, err := client.IssueX509SVID(ctx, req)
			spiretest.AssertGRPCStatusContains(t, err, codes.Unavailable, "rate limit exceeded")

			clk.Add(time.Second)
			_, err = client.IssueX509SVID(ctx, req)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}

func startWorkloadX509Endpoint(t *testing.T, enabled bool, rateLimit WorkloadAPIRateLimitConfig) (context.Context, workloadx509v1.WorkloadX509Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	log, _ := test.NewNullLogger()
	e := New(Config{
		BindAddr:                  getTestAddr(t),
		Log:                       log,
		Metrics:                   fakemetrics.New(),
		Attestor:                  FakeAttestor{},
		Manager:                   emptyCSRTestManager{},
		EnableWorkloadX509SVIDCSR: enabled,
		DisableSDSAPI:             true,
		WorkloadAPIRateLimit:      rateLimit,
	})
	errCh := make(chan error, 1)
	go func() { errCh <- e.ListenAndServe(ctx) }()
	select {
	case <-e.hooks.listening:
	case err := <-errCh:
		t.Fatalf("endpoint exited before listening: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-errCh)
	})

	target, err := util.GetTargetName(e.addr)
	require.NoError(t, err)
	conn, err := util.NewGRPCClient(target)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return ctx, workloadx509v1.NewWorkloadX509Client(conn)
}

type emptyCSRTestManager struct {
	manager.Manager
}

func (emptyCSRTestManager) MatchingRegistrationEntries([]*common.Selector) []*common.RegistrationEntry {
	return nil
}
