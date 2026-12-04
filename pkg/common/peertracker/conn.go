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
	c.Info.Caller.cleanup()
	return c.Conn.Close()
}
