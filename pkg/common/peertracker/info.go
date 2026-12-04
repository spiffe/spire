package peertracker

import (
	"net"
	"os"
)

const (
	authType = "spire-attestation"
)

type CallerInfo struct {
	Addr  net.Addr
	PID   int32
	UID   uint32
	GID   uint32
	PIDFD *os.File
}

func (c CallerInfo) Close() error {
	if c.PIDFD == nil {
		return nil
	}
	return c.PIDFD.Close()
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
