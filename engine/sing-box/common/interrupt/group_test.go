package interrupt

import (
	"net"
	"testing"
	"time"
)

type stalledClose struct {
	net.Conn
	started, release chan struct{}
}

func (c *stalledClose) Close() error {
	close(c.started)
	<-c.release
	return c.Conn.Close()
}

func TestInterruptAllowsRegistrationDuringSlowClose(t *testing.T) {
	group := NewGroup()
	old, peer := net.Pipe()
	defer peer.Close()
	slow := &stalledClose{old, make(chan struct{}), make(chan struct{})}
	group.NewConn(slow, false)
	done := make(chan struct{})
	go func() {
		group.Interrupt(false)
		close(done)
	}()
	defer func() {
		close(slow.release)
		<-done
	}()
	select {
	case <-slow.started:
	case <-time.After(time.Second):
		t.Fatal("previous route did not start closing")
	}
	next, other := net.Pipe()
	defer next.Close()
	defer other.Close()
	registered := make(chan struct{})
	go func() {
		group.NewConn(next, true)
		close(registered)
	}()
	select {
	case <-registered:
	case <-time.After(time.Second):
		t.Fatal("new route blocked by previous connection close")
	}
}
