//go:build linux

package agent

import (
	"errors"
	"net"
	"os"
	"testing"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/pkg/common/peertracker"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestWorkloadEndpointPeerTracker(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(pair[1])
	socket := os.NewFile(uintptr(pair[0]), "workload-api")
	defer socket.Close()

	fd, err := unix.GetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if errors.Is(err, unix.ENOPROTOOPT) {
		t.Skip("kernel does not support SO_PEERPIDFD")
	}
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))
	conn, err := net.FileConn(socket)
	require.NoError(t, err)
	defer conn.Close()

	caller, err := peertracker.CallerFromUDSConn(conn)
	require.NoError(t, err)
	var owner unix.Stat_t
	require.NoError(t, unix.Stat("/proc/self", &owner))
	caller.UID = owner.Uid + 1

	for _, tc := range []struct {
		name          string
		allowMismatch bool
	}{
		{name: "default rejects owner mismatch"},
		{name: "opt-in accepts owner mismatch", allowMismatch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, _ := test.NewNullLogger()
			a := New(&Config{
				Log:                 log,
				WorkloadPeerTracker: peertracker.Config{AllowPIDFDUIDGIDMismatch: tc.allowMismatch},
			})
			cfg := a.workloadEndpointsConfig(nil, nil, nil)
			require.NotNil(t, cfg.ListenerFactory.NewTracker)
			tracker, err := cfg.ListenerFactory.NewTracker(cfg.Log)
			require.NoError(t, err)
			defer tracker.Close()
			watcher, err := tracker.NewWatcher(conn, caller)
			require.NoError(t, err)
			defer watcher.Close()
			if tc.allowMismatch {
				require.NoError(t, watcher.IsAlive())
			} else {
				require.ErrorContains(t, watcher.IsAlive(), "process uid")
			}
		})
	}
}
