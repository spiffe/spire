package peertracker

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"

	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

// grandchildSign is what the grandchild writes to the socket it inherits.
const grandchildSign = "i'm alive!"

type peertrackerTest struct {
	childPath string
	listener  *Listener
	addr      net.Addr
	logHook   *logtest.Hook
}

func setupTest(t *testing.T) *peertrackerTest {
	childPath := filepath.Join(t.TempDir(), "child.exe")
	buildOutput, err := exec.Command("go", "build", "-o", childPath, childSource).CombinedOutput()
	if err != nil {
		t.Logf("build output:\n%v\n", string(buildOutput))
		require.FailNow(t, "failed to build test child")
	}

	log, logHook := logtest.NewNullLogger()

	listener := listener(t, log, addr(t))
	p := &peertrackerTest{
		childPath: childPath,
		listener:  listener,
		addr:      listener.Addr(),
		logHook:   logHook,
	}
	t.Cleanup(func() {
		if p.listener != nil {
			require.NoError(t, p.listener.Close())
		}
	})

	return p
}

func TestTrackerClose(t *testing.T) {
	test := setupTest(t)

	test.listener.Tracker.Close()
	_, err := test.listener.Tracker.NewWatcher(nil, CallerInfo{})
	require.Error(t, err)
}

func TestListener(t *testing.T) {
	test := setupTest(t)

	doneCh := make(chan error)
	peer := newFakePeer(t)

	peer.connect(test.addr, doneCh)

	rawConn, err := test.listener.Accept()
	require.NoError(t, err)

	// Unblock connect goroutine
	require.NoError(t, <-doneCh)

	conn, ok := rawConn.(*Conn)
	require.True(t, ok)

	// Ensure we resolved the PID ok
	require.Equal(t, int32(os.Getpid()), conn.Info.Caller.PID)

	// Ensure watcher is set up correctly
	require.NotNil(t, conn.Info.Watcher)
	require.Equal(t, int32(os.Getpid()), conn.Info.Watcher.PID())

	peer.disconnect()
	conn.Close()
}

func testExitDetection(t *testing.T, test *peertrackerTest, wantPIDFD bool) {
	// First, just test against ourselves
	doneCh := make(chan error)
	peer := newFakePeer(t)

	peer.connect(test.addr, doneCh)

	rawConn, err := test.listener.Accept()
	require.NoError(t, err)

	// Unblock connect goroutine
	require.NoError(t, <-doneCh)

	conn, ok := rawConn.(*Conn)
	require.True(t, ok)

	// We're connected to ourselves - we should be alive!
	require.NoError(t, conn.Info.Watcher.IsAlive())

	// Should return an error once we're no longer tracking
	peer.disconnect()
	conn.Close()
	require.EqualError(t, conn.Info.Watcher.IsAlive(), "caller is no longer being watched")

	// Start a forking child and allow it to exit while the grandchild holds the socket.
	// The child stays alive until releaseChild is called, ensuring
	// that Accept can open /proc/<pid> before the child exits.
	peer.connectFromForkingChild(test.addr, test.childPath, doneCh)

	rawConn, err = test.listener.Accept()

	// Wait for the child connect goroutine to finish
	require.NoError(t, <-doneCh)

	// Check for Accept() error only after unblocking
	// the child so we can be sure that we can
	// clean up correctly
	defer peer.killGrandchild()
	require.NoError(t, err)

	// Let the child exit now that Accept has processed the
	// connection and created the watcher.
	peer.releaseChild()

	conn, ok = rawConn.(*Conn)
	require.True(t, ok)
	awaitGrandchild(t, conn)

	// We know the child has exited because we called releaseChild
	// Call to IsAlive should now return an error
	switch runtime.GOOS {
	case "darwin":
		require.EqualError(t, conn.Info.Watcher.IsAlive(), "caller exit detected via kevent notification")
		require.Len(t, test.logHook.Entries, 2)
		firstEntry := test.logHook.Entries[0]
		require.Equal(t, logrus.WarnLevel, firstEntry.Level)
		require.Equal(t, "Caller is no longer being watched", firstEntry.Message)
		secondEntry := test.logHook.Entries[1]
		require.Equal(t, logrus.WarnLevel, secondEntry.Level)
		require.Equal(t, "Caller exit detected via kevent notification", secondEntry.Message)
	case "linux":
		wantErr, wantLog := "caller exit suspected due to failed readdirent", "Caller exit suspected due to failed readdirent"
		if wantPIDFD {
			wantErr, wantLog = "caller exit detected via pidfd", "Caller exit detected via pidfd"
		}
		require.EqualError(t, conn.Info.Watcher.IsAlive(), wantErr)
		require.Len(t, test.logHook.Entries, 2)
		require.Equal(t, "Caller is no longer being watched", test.logHook.Entries[0].Message)
		secondEntry := test.logHook.Entries[1]
		require.Equal(t, logrus.WarnLevel, secondEntry.Level)
		require.Equal(t, wantLog, secondEntry.Message)
		if !wantPIDFD {
			require.Equal(t, syscall.ENOENT, secondEntry.Data["error"])
		}
	case "windows":
		require.EqualError(t, conn.Info.Watcher.IsAlive(), "caller exit detected: exit code: 0")
		require.Len(t, test.logHook.Entries, 2)
		firstEntry := test.logHook.Entries[0]
		require.Equal(t, logrus.WarnLevel, firstEntry.Level)
		require.Equal(t, "Caller is no longer being watched", firstEntry.Message)
		secondEntry := test.logHook.Entries[1]
		require.Equal(t, logrus.WarnLevel, secondEntry.Level)
		require.Equal(t, "Caller is not running anymore", secondEntry.Message)
		require.Equal(t, "caller exit detected: exit code: 0", fmt.Sprintf("%v", secondEntry.Data["error"]))
	default:
		require.FailNow(t, "missing case for OS specific failure")
	}

	// IsAlive should close the underlying connection with the grandchild when
	// it detects the caller has exited.
	_, err = conn.Read(make([]byte, 10))
	require.Error(t, err)

	conn.Close()

	// Check that IsAlive doesn't freak out if called after
	// the tracker has been closed
	test.listener.Close()
	test.listener = nil
	require.EqualError(t, conn.Info.Watcher.IsAlive(), "caller is no longer being watched")
}

// awaitGrandchild reads the sign the grandchild writes to the connection.
// The connection is the grandchild's stdout, so closing it before that
// write lands would kill the grandchild with SIGPIPE and leave nothing for
// killGrandchild to signal.
func awaitGrandchild(t *testing.T, conn net.Conn) {
	t.Helper()
	sign := make([]byte, len(grandchildSign))
	_, err := io.ReadFull(conn, sign)
	require.NoError(t, err)
	require.Equal(t, grandchildSign, string(sign))
}

func newFakePeer(t *testing.T) *fakePeer {
	return &fakePeer{
		t: t,
	}
}

// connect to the tcp listener
func (f *fakePeer) connect(addr net.Addr, doneCh chan error) {
	if f.conn != nil {
		f.t.Fatal("fake peer already connected")
	}

	go func() {
		conn, err := dial(addr)
		if err != nil {
			doneCh <- fmt.Errorf("could not dial address %s: %w", addr, err)
			return
		}

		f.conn = conn
		doneCh <- nil
	}()
}

// close a connection we opened previously
func (f *fakePeer) disconnect() {
	if f.conn == nil {
		f.t.Fatal("fake peer not connected")
	}

	f.conn.Close()
	f.conn = nil
}

// run child to connect and fork. allows us to test stale PID data.
// The child process waits on stdin before exiting, so the caller
// must call releaseChild after Accept returns to let it exit.
func (f *fakePeer) connectFromForkingChild(addr net.Addr, childPath string, doneCh chan error) {
	if f.grandchildPID != 0 {
		f.t.Fatalf("grandchild already running with PID %v", f.grandchildPID)
	}

	go func() {
		// #nosec G204 test code
		cmd := childExecCommand(childPath, addr)
		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			doneCh <- fmt.Errorf("could not create stdin pipe: %w", err)
			return
		}

		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			doneCh <- fmt.Errorf("could not create stdout pipe: %w", err)
			return
		}

		if err := cmd.Start(); err != nil {
			doneCh <- fmt.Errorf("child process failed to start: %w", err)
			return
		}

		out, err := io.ReadAll(stdoutPipe)
		if err != nil {
			doneCh <- fmt.Errorf("could not read child stdout: %w", err)
			return
		}

		// Get and store the grandchild PID from our child's STDOUT
		grandchildPID, err := strconv.ParseInt(string(out), 10, 0)
		if err != nil {
			doneCh <- fmt.Errorf("could not get grandchild pid: %w", err)
			return
		}

		f.grandchildPID = int(grandchildPID)
		f.childStdin = stdinPipe
		f.childCmd = cmd
		doneCh <- nil
	}()
}

// releaseChild closes the child's stdin, allowing it to exit, then
// waits for it to finish.
func (f *fakePeer) releaseChild() {
	if f.childStdin == nil || f.childCmd == nil {
		f.t.Fatal("no active child to release")
	}

	f.childStdin.Close()
	f.childStdin = nil

	_ = f.childCmd.Wait()
	f.childCmd = nil
}
