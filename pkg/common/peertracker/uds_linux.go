//go:build linux

package peertracker

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func getCallerInfoFromFileDescriptor(fd uintptr) (CallerInfo, error) {
	ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return CallerInfo{}, err
	}

	info := CallerInfo{
		PID: ucred.Pid,
		UID: ucred.Uid,
		GID: ucred.Gid,
	}

	pidfd, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	switch {
	case err == nil:
		info.PIDFD = os.NewFile(uintptr(pidfd), "peer pidfd")
	case !errors.Is(err, unix.ENOPROTOOPT):
		// The peer may have already exited. Only fall back on older kernels.
		return CallerInfo{}, fmt.Errorf("could not get caller pidfd: %w", err)
	}

	return info, nil
}
