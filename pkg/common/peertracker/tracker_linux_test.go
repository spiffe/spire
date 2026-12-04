//go:build linux

package peertracker

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestLinuxWatcherOwnerMismatch(t *testing.T) {
	addr := addr(t)
	listener, err := net.Listen(addr.Network(), addr.String())
	require.NoError(t, err)
	defer listener.Close()
	client, err := dial(addr)
	require.NoError(t, err)
	defer client.Close()
	conn, err := listener.Accept()
	require.NoError(t, err)
	defer conn.Close()

	info, err := CallerFromUDSConn(conn)
	require.NoError(t, err)
	if info.PIDFD != nil {
		defer info.PIDFD.Close()
	}
	// Use different IDs to exercise both paths without changing the test
	// process's credentials.
	info.UID++
	info.GID++

	t.Run("socket peer pidfd", func(t *testing.T) {
		raw, err := conn.(*net.UnixConn).SyscallConn()
		require.NoError(t, err)
		var sockErr error
		require.NoError(t, raw.Control(func(fd uintptr) {
			var pidfd int
			pidfd, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
			if sockErr == nil {
				unix.Close(pidfd)
			}
		}))
		if errors.Is(sockErr, unix.ENOPROTOOPT) {
			require.Nil(t, info.PIDFD)
			t.Skip("kernel does not support SO_PEERPIDFD")
		}
		require.NoError(t, sockErr)
		require.NotNil(t, info.PIDFD)
		require.NoError(t, conn.Close())

		w, err := newLinuxWatcher(info, newNoopLogger())
		require.NoError(t, err)
		defer w.Close()
		require.NoError(t, w.IsAlive())
		w.Close()
		require.ErrorContains(t, w.IsAlive(), "no longer being watched")
	})

	t.Run("proc fallback", func(t *testing.T) {
		caller := info
		caller.PIDFD = nil
		w, err := newLinuxWatcher(caller, newNoopLogger())
		require.NoError(t, err)
		defer w.Close()
		require.ErrorContains(t, w.IsAlive(), "process uid")
		w.uid = info.UID - 1
		require.ErrorContains(t, w.IsAlive(), "process gid")
	})

	t.Run("closed pidfd", func(t *testing.T) {
		if info.PIDFD == nil {
			t.Skip("kernel does not support SO_PEERPIDFD")
		}
		w, err := newLinuxWatcher(info, newNoopLogger())
		require.NoError(t, err)
		defer w.Close()
		require.NoError(t, info.PIDFD.Close())
		require.ErrorContains(t, w.IsAlive(), "could not poll caller pidfd")
	})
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
