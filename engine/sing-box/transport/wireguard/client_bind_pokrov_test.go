package wireguard

import (
	"context"
	M "github.com/sagernet/sing/common/metadata"
	"net"
	"net/netip"
	"testing"
	"time"
)

type stalledDialer struct{ started chan struct{} }

func (d stalledDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	close(d.started)
	<-ctx.Done()
	return nil, ctx.Err()
}
func (d stalledDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	panic("unexpected listen")
}
func TestDetourDoesNotHoldSendOrClose(t *testing.T) {
	d := stalledDialer{make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	b := NewClientBind(ctx, nil, d, true, netip.AddrPort{}, [3]byte{})
	send := func() error { return b.Send([][]byte{{1, 2, 3, 4}}, remoteEndpoint{}, 0) }
	if send() != net.ErrClosed {
		t.Fatal("send before open")
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := send(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-d.started:
	case <-ctx.Done():
		t.Fatal("detour never started")
	}
	b.Close()
	if ctx.Err() != nil || send() != net.ErrClosed {
		t.Fatal("stalled close")
	}
}
