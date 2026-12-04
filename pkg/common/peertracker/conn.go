package peertracker

import (
	"net"
)

type Conn struct {
	net.Conn
	Info AuthInfo
}

func (c *Conn) Close() error {
	if c.Info.Watcher != nil {
		c.Info.Watcher.Close()
	}
	if c.Info.Caller.PIDFD != nil {
		c.Info.Caller.PIDFD.Close()
	}
	return c.Conn.Close()
}
