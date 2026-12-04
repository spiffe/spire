package peertracker

import (
	"net"
	"os"
)

const (
	authType = "spire-attestation"
)

type CallerInfo struct {
	Addr net.Addr
	PID  int32
	UID  uint32
	GID  uint32

	// PIDFD identifies the original Linux socket peer when the kernel supports
	// SO_PEERPIDFD. The listener owns it for the lifetime of the connection.
	PIDFD *os.File
}

type AuthInfo struct {
	Caller  CallerInfo
	Watcher Watcher
}

// AuthType returns the authentication type and allows us to
// conform to the gRPC AuthInfo interface
func (AuthInfo) AuthType() string {
	return authType
}
