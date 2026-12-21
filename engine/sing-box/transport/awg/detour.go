package awg

import (
	"net"
	"sync"
)

type datagram struct {
	payload     []byte
	destination net.Addr
}

// A stream carrying UDP can block indefinitely. Do not retain the AWG
// device lock during a write, and bound the queue like a UDP socket.
type detourSocket struct {
	net.PacketConn
	writes    chan datagram
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
}

func newDetourSocket(socket net.PacketConn) *detourSocket {
	s := &detourSocket{PacketConn: socket, writes: make(chan datagram, 128), stop: make(chan struct{}), done: make(chan struct{})}
	go s.writeLoop()
	return s
}
func (s *detourSocket) writeLoop() {
	defer close(s.done)
	for {
		select {
		case <-s.stop:
			return
		case packet := <-s.writes:
			if _, err := s.PacketConn.WriteTo(packet.payload, packet.destination); err != nil {
				s.shutdown()
				return
			}
		}
	}
}
func (s *detourSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-s.stop:
		return 0, net.ErrClosed
	default:
	}
	select {
	case s.writes <- datagram{append([]byte(nil), p...), addr}:
	default:
	}
	return len(p), nil
}
func (s *detourSocket) shutdown() {
	s.closeOnce.Do(func() { close(s.stop); s.closeErr = s.PacketConn.Close() })
}
func (s *detourSocket) Close() error {
	s.shutdown()
	<-s.done
	return s.closeErr
}
