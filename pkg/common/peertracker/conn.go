package peertracker

import (
	"net"
	"sync"
)

type Conn struct {
	net.Conn
	Info AuthInfo

	closeOnce sync.Once
	closeErr  error
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		if c.Info.Watcher != nil {
			c.Info.Watcher.Close()
		}
		if c.Info.Caller.PIDFD != nil {
			c.Info.Caller.PIDFD.Close()
		}
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}
