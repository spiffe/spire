//go:build linux

package peertracker

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"golang.org/x/sys/unix"
)

const (
	linuxType = "linux"
)

type linuxTracker struct {
	config    Config
	peerPIDFD func(net.Conn) (int, error)
	log       logrus.FieldLogger
}

func (c Config) NewTracker(log logrus.FieldLogger) (PeerTracker, error) {
	return &linuxTracker{
		config:    c,
		peerPIDFD: getPeerPIDFD,
		log:       log.WithField(telemetry.Type, linuxType),
	}, nil
}

func (*linuxTracker) Close() {
}

type linuxWatcher struct {
	gid            uint32
	pid            int32
	mtx            sync.Mutex
	procPath       string
	fd             int
	usesPIDFD      bool
	skipOwnerCheck bool
	starttime      string
	uid            uint32
	log            logrus.FieldLogger
}

func (l *linuxTracker) NewWatcher(conn net.Conn, info CallerInfo) (Watcher, error) {
	// If PID == 0, something is wrong...
	if info.PID == 0 {
		return nil, errors.New("could not resolve caller information")
	}

	procPath := fmt.Sprintf("/proc/%v", info.PID)

	w := &linuxWatcher{
		pid:      info.PID,
		uid:      info.UID,
		gid:      info.GID,
		procPath: procPath,
		log: l.log.WithFields(logrus.Fields{
			telemetry.CallerGID: info.GID,
			telemetry.PID:       info.PID,
			telemetry.Path:      procPath,
			telemetry.CallerUID: info.UID,
		}),
	}
	fd, err := l.peerPIDFD(conn)
	switch {
	case err == nil:
		w.fd = fd
		w.usesPIDFD = true
		w.skipOwnerCheck = l.config.AllowPIDFDUIDGIDMismatch
		return w, nil
	case !errors.Is(err, unix.ENOPROTOOPT):
		return nil, fmt.Errorf("could not get caller pidfd: %w", err)
	}

	procfd, err := unix.Open(procPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("could not open caller's proc directory: %w", err)
	}
	starttime, err := getStarttime(info.PID)
	if err != nil {
		unix.Close(procfd)
		return nil, err
	}
	w.fd = procfd
	w.starttime = starttime
	w.log = w.log.WithField(telemetry.StartTime, starttime)
	return w, nil
}

func getPeerPIDFD(conn net.Conn) (int, error) {
	socket, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, ErrInvalidConnection
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return -1, err
	}
	var pidfd int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		pidfd, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	}); err != nil {
		return -1, err
	}
	return pidfd, sockErr
}

func (l *linuxWatcher) Close() {
	l.mtx.Lock()
	defer l.mtx.Unlock()

	if l.fd < 0 {
		return
	}

	unix.Close(l.fd)
	l.fd = -1
}

func (l *linuxWatcher) IsAlive() error {
	l.mtx.Lock()
	defer l.mtx.Unlock()

	if l.fd < 0 {
		l.log.Warn("Caller is no longer being watched")
		return errors.New("caller is no longer being watched")
	}

	if !l.usesPIDFD {
		if err := l.checkProc(); err != nil {
			return err
		}
	}
	var stat unix.Stat_t
	if !l.skipOwnerCheck {
		// Call stat() before checking liveness with pidfd to ensure we
		// are not racing with a PID reuse.
		if err := unix.Stat(l.procPath, &stat); err != nil {
			l.log.WithError(err).Warn("Caller exit suspected due to failed proc stat")
			return errors.New("caller exit suspected due to failed proc stat")
		}
	}
	if l.usesPIDFD {
		// Poll after any PID-based lookup to verify it was the original caller.
		if err := l.checkPIDFD(); err != nil {
			return err
		}
	}
	if !l.skipOwnerCheck {
		// In addition to mitigating PID reuse on the procfs path -- if the PID got
		// reused, at least we know it is by a process under the same user -- this
		// check detects owner changes relevant to UID/GID-based workload attestation.
		if stat.Uid != l.uid {
			l.log.WithFields(logrus.Fields{
				telemetry.ExpectUID:   l.uid,
				telemetry.ReceivedUID: stat.Uid,
			}).Warn("New process detected: process uid does not match original caller")
			return fmt.Errorf("new process detected: process uid %v does not match original caller %v", stat.Uid, l.uid)
		}
		if stat.Gid != l.gid {
			l.log.WithFields(logrus.Fields{
				telemetry.ExpectGID:   l.gid,
				telemetry.ReceivedGID: stat.Gid,
			}).Warn("New process detected: process gid does not match original caller")
			return fmt.Errorf("new process detected: process gid %v does not match original caller %v", stat.Gid, l.gid)
		}
	}

	return nil
}

// checkPIDFD polls without blocking and reports an error if the peer has exited.
func (l *linuxWatcher) checkPIDFD() error {
	fds := []unix.PollFd{{Fd: int32(l.fd), Events: unix.POLLIN}} //nolint:gosec // G115: Linux file descriptors fit in a signed 32-bit integer.
	for {
		n, err := unix.Poll(fds, 0)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			l.log.WithError(err).Warn("Could not poll caller pidfd")
			return fmt.Errorf("could not poll caller pidfd: %w", err)
		case n != 0:
			l.log.Warn("Caller exit detected via pidfd")
			return errors.New("caller exit detected via pidfd")
		default:
			return nil
		}
	}
}

func (l *linuxWatcher) checkProc() error {
	// First we will check if we can read from the original directory handle.
	// If the process has exited since we opened it, the read should fail (i.e.
	// the ReadDirent syscall will return -1)
	var buf [8196]byte
	n, err := unix.ReadDirent(l.fd, buf[:])
	if err != nil {
		l.log.WithError(err).Warn("Caller exit suspected due to failed readdirent")
		return errors.New("caller exit suspected due to failed readdirent")
	}
	if n < 0 {
		l.log.WithField(telemetry.StatusCode, n).Warn("Caller exit suspected due to failed readdirent")
		return fmt.Errorf("caller exit suspected due to failed readdirent: n=%d", n)
	}

	// A successful fd read should indicate that the original process is still alive, however
	// it is not clear if the original inode can be freed by Linux while it is still referenced.
	// This _shouldn't_ happen, but if it does, then there might be room for a reused PID to
	// collide with the original inode making the read successful. As an extra measure, ensure
	// that the current `starttime` matches the one we saw originally.
	//
	// This is probably overkill.
	// TODO: Evaluate the use of `starttime` as the primary exit detection mechanism.
	currentStarttime, err := getStarttime(l.pid)
	if err != nil {
		l.log.WithError(err).Warn("Caller exit suspected due to failure to get starttime")
		return fmt.Errorf("caller exit suspected due to failure to get starttime: %w", err)
	}
	if currentStarttime != l.starttime {
		l.log.WithFields(logrus.Fields{
			telemetry.ExpectStartTime:   l.starttime,
			telemetry.ReceivedStartTime: currentStarttime,
		}).Warn("New process detected: process starttime does not match original caller")
		return fmt.Errorf("new process detected: process starttime %v does not match original caller %v", currentStarttime, l.starttime)
	}

	return nil
}

func (l *linuxWatcher) PID() int32 {
	return l.pid
}

func parseTaskStat(stat string) ([]string, error) {
	b := strings.IndexByte(stat, '(')
	e := strings.LastIndexByte(stat, ')')
	if b == -1 || e == -1 {
		return nil, errors.New("task name is not parenthesized")
	}

	fields := make([]string, 0, 52)
	fields = append(fields, strings.Split(stat[:b-1], " ")...)
	fields = append(fields, stat[b+1:e])
	fields = append(fields, strings.Split(stat[e+2:], " ")...)
	return fields, nil
}

func getStarttime(pid int32) (string, error) {
	statBytes, err := os.ReadFile(fmt.Sprintf("/proc/%v/stat", pid))
	if err != nil {
		return "", fmt.Errorf("could not read caller stat: %w", err)
	}

	statFields, err := parseTaskStat(string(statBytes))
	if err != nil {
		return "", fmt.Errorf("bad stat data: %w", err)
	}

	// starttime is the 22nd field in the proc stat data
	// Field number 38 was introduced in Linux 2.1.22
	// Protect against invalid index and reject anything before 2.1.22
	if len(statFields) < 38 {
		return "", errors.New("bad stat data or unsupported platform")
	}

	return statFields[21], nil
}
