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
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			log, _ := test.NewNullLogger()
			e := New(Config{
				BindAddr:                  getTestAddr(t),
				Log:                       log,
				Metrics:                   fakemetrics.New(),
				Attestor:                  FakeAttestor{},
				Manager:                   emptyCSRTestManager{},
				EnableWorkloadX509SVIDCSR: tt.enabled,
				DisableSDSAPI:             true,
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
			defer func() {
				cancel()
				require.NoError(t, <-errCh)
			}()

			target, err := util.GetTargetName(e.addr)
			require.NoError(t, err)
			conn, err := util.NewGRPCClient(target)
			require.NoError(t, err)
			defer conn.Close()
			if tt.header != "" {
				ctx = metadata.AppendToOutgoingContext(ctx, "workload.spiffe.io", tt.header)
			}
			_, err = workloadx509v1.NewWorkloadX509Client(conn).IssueX509SVID(ctx, &workloadx509v1.IssueX509SVIDRequest{
				SpiffeId: "spiffe://example.org/csr-test",
				Csr:      []byte("CSR"),
			})
			require.Equal(t, tt.code, status.Code(err))
		})
	}
}

type emptyCSRTestManager struct {
	manager.Manager
}

func (emptyCSRTestManager) MatchingRegistrationEntries([]*common.Selector) []*common.RegistrationEntry {
	return nil
}
