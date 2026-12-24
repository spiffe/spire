//go:build linux

package peertracker

import (
	"errors"
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestExitDetection(t *testing.T) {
	t.Run("procfs", func(t *testing.T) {
		test := setupTest(t)
		test.listener.Tracker.(*linuxTracker).peerPIDFD = func(net.Conn) (int, error) {
			return -1, unix.ENOPROTOOPT
		}
		testExitDetection(t, test, false)
	})

	t.Run("socket peer pidfd", func(t *testing.T) {
		socketWithPeerPIDFD(t)
		t.Run("exit after accept", func(t *testing.T) {
			test := setupTest(t)
			// Isolate pidfd exit detection from the disappearance of the peer's proc directory.
			test.listener.Tracker.(*linuxTracker).config.AllowPIDFDUIDGIDMismatch = true
			testExitDetection(t, test, true)
		})
		t.Run("exit before accept", testPeerExitBeforeAccept)
	})
}

func testPeerExitBeforeAccept(t *testing.T) {
	test := setupTest(t)
	peer := newFakePeer(t)
	connected := make(chan error)
	peer.connectFromForkingChild(test.addr, test.childPath, connected)
	require.NoError(t, <-connected)
	defer peer.killGrandchild()
	pid := peer.childCmd.Process.Pid
	peer.releaseChild() // Reap the connecting process while its child still holds the socket.

	// Use the raw listener because Listener.Accept retries rejected connections.
	conn, err := test.listener.l.Accept()
	require.NoError(t, err)
	defer conn.Close()
	awaitGrandchild(t, conn)
	caller, err := CallerFromUDSConn(conn)
	require.NoError(t, err)
	require.EqualValues(t, pid, caller.PID)

	tracker := test.listener.Tracker.(*linuxTracker)
	tracker.config.AllowPIDFDUIDGIDMismatch = true
	for _, tc := range []struct {
		name string
		pid  int32
	}{
		{name: "original PID", pid: caller.PID},
		// Model reuse without depending on kernel PID allocation.
		{name: "numeric PID refers to a live process", pid: int32(os.Getpid())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := caller
			info.PID = tc.pid
			watcher, err := tracker.NewWatcher(conn, info)
			// The kernel may refuse the pidfd or return one that already signals exit.
			if err != nil {
				require.Nil(t, watcher)
				return
			}
			require.NotNil(t, watcher)
			defer watcher.Close()
			require.Error(t, watcher.IsAlive())
		})
	}
}

func socketWithPeerPIDFD(t *testing.T) *os.File {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	socket := os.NewFile(uintptr(pair[0]), "peer socket")
	t.Cleanup(func() { socket.Close() })
	t.Cleanup(func() { unix.Close(pair[1]) })

	fd, err := unix.GetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if errors.Is(err, unix.ENOPROTOOPT) {
		t.Skip("kernel does not support SO_PEERPIDFD")
	}
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))
	return socket
}

func TestSocketPeerPIDFDRejectsOwnerMismatchByDefault(t *testing.T) {
	conn, err := net.FileConn(socketWithPeerPIDFD(t))
	require.NoError(t, err)
	defer conn.Close()
	caller, err := CallerFromUDSConn(conn)
	require.NoError(t, err)

	tracker, err := (Config{}).NewTracker(newNoopLogger())
	require.NoError(t, err)
	defer tracker.Close()
	var owner unix.Stat_t
	require.NoError(t, unix.Stat("/proc/self", &owner))
	for _, tc := range []struct {
		name     string
		uid, gid uint32
		wantErr  string
	}{
		{"UID mismatch", owner.Uid + 1, owner.Gid, "process uid"},
		{"GID mismatch", owner.Uid, owner.Gid + 1, "process gid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := caller
			info.UID, info.GID = tc.uid, tc.gid
			watcher, err := tracker.NewWatcher(conn, info)
			require.NoError(t, err)
			defer watcher.Close()
			require.True(t, watcher.(*linuxWatcher).usesPIDFD)
			require.ErrorContains(t, watcher.IsAlive(), tc.wantErr)
		})
	}
}

func TestLinuxWatcherCredentials(t *testing.T) {
	var owner unix.Stat_t
	require.NoError(t, unix.Stat("/proc/self", &owner))
	conn, client := net.Pipe()
	defer conn.Close()
	defer client.Close()

	for _, tc := range []struct {
		name                 string
		pidfd, allowMismatch bool
	}{
		{name: "pidfd", pidfd: true},
		{name: "pidfd with mismatch allowed", pidfd: true, allowMismatch: true},
		{name: "procfs"},
		{name: "procfs with mismatch allowed", allowMismatch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := Config{AllowPIDFDUIDGIDMismatch: tc.allowMismatch}
			peerTracker, err := config.NewTracker(newNoopLogger())
			require.NoError(t, err)
			tracker := peerTracker.(*linuxTracker)
			for _, ids := range []struct {
				name     string
				uid, gid uint32
				wantErr  string
			}{
				{"matching", owner.Uid, owner.Gid, ""},
				{"different UID", owner.Uid + 1, owner.Gid, "process uid"},
				{"different GID", owner.Uid, owner.Gid + 1, "process gid"},
			} {
				t.Run(ids.name, func(t *testing.T) {
					// A pipe exercises the pidfd poll path even on older kernels.
					var pipe [2]int
					tracker.peerPIDFD = func(net.Conn) (int, error) {
						if !tc.pidfd {
							return -1, unix.ENOPROTOOPT
						}
						err := unix.Pipe2(pipe[:], unix.O_CLOEXEC)
						return pipe[0], err
					}
					caller := CallerInfo{PID: int32(os.Getpid()), UID: ids.uid, GID: ids.gid}
					watcher, err := tracker.NewWatcher(conn, caller)
					require.NoError(t, err)
					defer watcher.Close()
					if ids.wantErr == "" || (tc.pidfd && tc.allowMismatch) {
						require.NoError(t, watcher.IsAlive())
					} else {
						require.ErrorContains(t, watcher.IsAlive(), ids.wantErr)
					}
					if tc.pidfd {
						require.NoError(t, unix.Close(pipe[1]))
						require.Error(t, watcher.IsAlive())
						watcher.Close()
						_, err := unix.FcntlInt(uintptr(pipe[0]), unix.F_GETFD, 0)
						require.ErrorIs(t, err, unix.EBADF)
					}
				})
			}
		})
	}
}

func TestLinuxWatcherPIDFDError(t *testing.T) {
	config := Config{AllowPIDFDUIDGIDMismatch: true}
	peerTracker, err := config.NewTracker(newNoopLogger())
	require.NoError(t, err)
	tracker := peerTracker.(*linuxTracker)
	tracker.peerPIDFD = func(net.Conn) (int, error) { return -1, unix.EPERM }
	conn, client := net.Pipe()
	defer conn.Close()
	defer client.Close()
	w, err := tracker.NewWatcher(conn, CallerInfo{PID: int32(os.Getpid())})
	require.ErrorIs(t, err, unix.EPERM)
	require.Nil(t, w)
}

func TestParseTaskStat(t *testing.T) {
	tests := []struct {
		data   string
		fields []string
		err    error
	}{
		{
			data:   "1 (cmd) S 0 1 1 0 -1 4194560 30901 1011224 96 1826 185 2546 3273 2402 20 0 1 0 24 170409984 2900 18446744073709551615 1 1 0 0 0 0 671173123 4096 1260 0 0 0 17 7 0 0 12 0 0 0 0 0 0 0 0 0 0",
			fields: []string{"1", "cmd", "S", "0", "1", "1", "0", "-1", "4194560", "30901", "1011224", "96", "1826", "185", "2546", "3273", "2402", "20", "0", "1", "0", "24", "170409984", "2900", "18446744073709551615", "1", "1", "0", "0", "0", "0", "671173123", "4096", "1260", "0", "0", "0", "17", "7", "0", "0", "12", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"},
			err:    nil,
		},
		{
			data:   "1 (the cmd) S 0 1 1 0 -1 4194560 30901 1011224 96 1826 185 2546 3273 2402 20 0 1 0 24 170409984 2900 18446744073709551615 1 1 0 0 0 0 671173123 4096 1260 0 0 0 17 7 0 0 12 0 0 0 0 0 0 0 0 0 0",
			fields: []string{"1", "the cmd", "S", "0", "1", "1", "0", "-1", "4194560", "30901", "1011224", "96", "1826", "185", "2546", "3273", "2402", "20", "0", "1", "0", "24", "170409984", "2900", "18446744073709551615", "1", "1", "0", "0", "0", "0", "671173123", "4096", "1260", "0", "0", "0", "17", "7", "0", "0", "12", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"},
			err:    nil,
		},
		{
			data:   "1 cmd S 0 1 1 0 -1 4194560 30901 1011224 96 1826 185 2546 3273 2402 20 0 1 0 24 170409984 2900 18446744073709551615 1 1 0 0 0 0 671173123 4096 1260 0 0 0 17 7 0 0 12 0 0 0 0 0 0 0 0 0 0",
			fields: nil,
			err:    errors.New("task name is not parenthesized"),
		},
	}

	assert := assert.New(t)
	for _, tt := range tests {
		fields, err := parseTaskStat(tt.data)
		assert.Equal(fields, tt.fields)
		assert.Equal(err, tt.err)
	}
}
