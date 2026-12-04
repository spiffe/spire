package peertracker

import (
	"net"
)

type Conn struct {
	net.Conn
	Info AuthInfo
}

func (c *Conn) Close() error {
	c.Info.Watcher.Close()
	return c.closeTransport()
}

func (c *Conn) closeTransport() error {
	if c.Info.Caller.PIDFD != nil {
		c.Info.Caller.PIDFD.Close()
	}
	return c.Conn.Close()
}
