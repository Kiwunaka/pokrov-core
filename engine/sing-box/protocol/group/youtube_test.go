package group

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type youtubeTestManager struct {
	adapter.OutboundManager
	routes map[string]adapter.Outbound
}

func (m youtubeTestManager) Outbound(tag string) (adapter.Outbound, bool) {
	path, ok := m.routes[tag]
	return path, ok
}

type youtubeTestExit struct {
	selectionTestOutbound
	fail, protected bool
	probeAddress    string
	tcp, udp        int
}

func (p *youtubeTestExit) IsProtectedH2() bool { return p.protected }

func (p *youtubeTestExit) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if p.probeAddress != "" && dest.Fqdn == "www.youtube.com" {
		return (&net.Dialer{}).DialContext(ctx, network, p.probeAddress)
	}
	p.tcp++
	if p.fail {
		return nil, io.EOF
	}
	client, server := net.Pipe()
	go func() { defer server.Close(); io.Copy(io.Discard, server) }()
	return client, nil
}

func (p *youtubeTestExit) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	p.udp++
	if p.fail {
		return nil, io.EOF
	}
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

func boostTestGroup(t *testing.T, kind, tag string, protected bool) (*youtubeOutbound, *youtubeTestExit, *youtubeTestExit) {
	t.Helper()
	primary := &youtubeTestExit{selectionTestOutbound: selectionTestOutbound{tag: "pokrov-youtube-boost", kind: "vless"}}
	fallback := &youtubeTestExit{selectionTestOutbound: selectionTestOutbound{tag: tag, kind: kind}, protected: protected}
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), youtubeTestManager{routes: map[string]adapter.Outbound{
		primary.Tag(): primary, fallback.Tag(): fallback,
	}})
	route, err := newYouTube(ctx, nil, nil, "youtube", youtubeOptions{Outbounds: []string{primary.Tag(), fallback.Tag()}})
	if err != nil {
		t.Fatal(err)
	}
	return route.(*youtubeOutbound), primary, fallback
}

func TestYouTubeBoostKeepsOrdinaryExitAndSelectedFallback(t *testing.T) {
	for _, kind := range []string{"vless", "hysteria2", "awg", "wireguard", "naive", "warp"} {
		t.Run(kind, func(t *testing.T) {
			g, boost, selected := boostTestGroup(t, kind, "pokrov-"+kind, true)
			if err := g.Start(); err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			dial := func(name string) net.Conn {
				t.Helper()
				c, err := g.DialContext(ctx, "tcp", M.Socksaddr{Fqdn: name, Port: 443})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			ordinary := dial("youtube.com.example.org")
			control := dial("youtubei.googleapis.com")
			if boost.tcp != 1 || selected.tcp != 1 {
				t.Fatal("wrong control or unrelated destination")
			}
			boost.fail = true
			packet, err := g.ListenPacket(ctx, M.Socksaddr{Fqdn: "r.googlevideo.com", Port: 443})
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			if boost.udp != 1 || selected.udp != 1 {
				t.Fatal("QUIC did not retry on selected exit")
			}
			control.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := control.Read(make([]byte, 1)); err == nil {
				t.Fatal("old player connection kept open")
			}
			if _, err := ordinary.Write([]byte("ok")); err != nil {
				t.Fatal("unrelated connection interrupted", err)
			}
			dial("yt3.ggpht.com")
			if boost.tcp != 1 || selected.tcp != 2 {
				t.Fatal("media and control used different exits")
			}
		})
	}
	for _, kind := range []string{"naive", "warp", "direct", "selector", "block"} {
		g, _, _ := boostTestGroup(t, kind, "untrusted", false)
		if g.Start() == nil {
			t.Fatalf("invalid fallback accepted: %s", kind)
		}
	}
}

func TestYouTubeBoostReturnsOnlyAfterVerifiedIdle(t *testing.T) {
	pair, err := boxTLS.GenerateKeyPair(nil, nil, nil, "www.youtube.com")
	if err != nil {
		t.Fatal(err)
	}
	var healthy atomic.Bool
	var probes atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != "/generate_204" {
			t.Error("wrong service probe")
		}
		probes.Add(1)
		if !healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{*pair}}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ctx := service.ContextWith[adapter.CertificateStore](t.Context(), bridgeTestRoots{roots: roots})
	g, boost, _ := boostTestGroup(t, "hysteria2", "selected", true)
	if err := g.Start(); err != nil {
		t.Fatal(err)
	}
	boost.probeAddress = server.Listener.Addr().String()
	boost.fail = true
	open := func(want uint64, checks int32) net.Conn {
		t.Helper()
		c, err := g.DialContext(ctx, "tcp", M.Socksaddr{Fqdn: "r.googlevideo.com", Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		if _, gen := g.current(); gen != want || probes.Load() != checks {
			t.Fatalf("generation %d, probes %d", gen, probes.Load())
		}
		return c
	}
	c := open(1, 0)
	g.lastCycle = time.Now().Add(-2 * time.Minute)
	open(1, 0).Close()
	c.Close()
	open(1, 1).Close()
	healthy.Store(true)
	boost.fail = false
	open(1, 1).Close()
	g.lastCycle = time.Now().Add(-2 * time.Minute)
	open(2, 2).Close()
	// A new failure immediately after returning must still use the chosen exit.
	boost.fail = true
	open(3, 2).Close()
}

type youtubeTestPath struct {
	outbound.Adapter
	serve func(net.Conn, M.Socksaddr)
}

func (p *youtubeTestPath) DialContext(_ context.Context, _ string, dest M.Socksaddr) (net.Conn, error) {
	client, server := net.Pipe()
	go func() { defer server.Close(); p.serve(server, dest) }()
	return client, nil
}

func (p *youtubeTestPath) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	panic("unused TCP fixture")
}

func TestYouTubeStallMovesOnlyNewServiceFlows(t *testing.T) {
	stalled := make(chan struct{})
	first := &youtubeTestPath{serve: func(conn net.Conn, dest M.Socksaddr) {
		if dest.Fqdn != "r.example.googlevideo.com" {
			io.Copy(conn, conn)
			return
		}
		io.Copy(io.Discard, conn)
		close(stalled)
	}}
	second := &youtubeTestPath{serve: func(conn net.Conn, _ M.Socksaddr) { io.Copy(conn, conn) }}
	g := &youtubeOutbound{paths: []adapter.Outbound{first, second}, stall: 40 * time.Millisecond}
	open := func(host string) net.Conn {
		t.Helper()
		c, err := g.DialContext(context.Background(), "tcp", M.Socksaddr{Fqdn: host, Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		t.Cleanup(func() { c.Close() })
		return c
	}
	echo := func(c net.Conn) {
		t.Helper()
		data := make([]byte, 256)
		if _, err := c.Write(data); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, data); err != nil {
			t.Fatal(err)
		}
	}
	ordinary := open("example.org")
	echo(ordinary)
	control := open("www.youtube.com")
	echo(control)
	bad := open("r.example.googlevideo.com")
	if _, err := bad.Write(make([]byte, 256)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled:
	case <-time.After(time.Second):
		t.Fatal("stalled flow was not closed")
	}
	if next, _ := g.current(); next != second {
		t.Fatal("media path did not change")
	}
	echo(open("r.example.googlevideo.com"))
	if _, err := control.Read(make([]byte, 1)); err == nil {
		t.Fatal("player retained the previous egress")
	}
	echo(ordinary)
	// Lookalike domains still go through the original path.
	c := open("googlevideo.com.example.org")
	if _, watched := c.(*youtubeConn); watched {
		t.Fatal("unrelated host observed")
	}
}

func TestYouTubeCompletedSmallResponseCanStayIdle(t *testing.T) {
	g := &youtubeOutbound{paths: make([]adapter.Outbound, 2), stall: 20 * time.Millisecond}
	closed := make(chan struct{})
	f := youtubeFlow{owner: g, stopSocket: func() error { close(closed); return nil }}
	f.wrote(256)
	f.read(3000, nil)
	f.wrote(256)
	f.read(1600, nil)
	select {
	case <-closed:
		t.Fatal("paused player was interrupted")
	case <-time.After(3 * g.stall):
	}
	f.close()
	if _, gen := g.current(); gen != 0 {
		t.Fatal("pause changed the media route")
	}
}

func TestYouTubeRequestsAfterSmallResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &youtubeOutbound{paths: make([]adapter.Outbound, 2), stall: 12 * time.Second}
		closed := false
		f := youtubeFlow{owner: g, stopSocket: func() error { closed = true; return nil }}
		f.wrote(256)
		f.read(3000, nil)
		f.wrote(256)
		f.read(1600, nil)
		time.Sleep(2 * time.Second)
		f.wrote(256)
		f.read(1600, nil)
		time.Sleep(g.stall + time.Second)
		synctest.Wait()
		if _, gen := g.current(); closed || gen != 0 {
			t.Fatal("two completed responses interrupted the paused player")
		}

		f.wrote(256)
		f.read(1600, nil)
		time.Sleep(2 * time.Second)
		f.wrote(256)
		time.Sleep(g.stall - time.Second)
		f.wrote(256)
		synctest.Wait()
		if closed {
			t.Fatal("new request inherited the previous response deadline")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if _, gen := g.current(); !closed || gen != 1 {
			t.Fatal("unanswered retry hid a stalled media request")
		}
	})
}

func TestYouTubeClassifiesMediaConnectionEnd(t *testing.T) {
	for _, test := range []struct {
		name string
		end  func(*youtubeFlow)
		want uint64
	}{
		{"short response then EOF", func(f *youtubeFlow) { f.read(1600, io.EOF) }, 0},
		{"caller closes after response", func(f *youtubeFlow) { f.read(1600, nil); f.close() }, 0},
		{"EOF without response", func(f *youtubeFlow) { f.read(0, io.EOF) }, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			g := &youtubeOutbound{paths: make([]adapter.Outbound, 2), stall: time.Minute}
			for range 2 {
				f := youtubeFlow{owner: g}
				f.wrote(256)
				f.read(3000, nil)
				f.wrote(256)
				test.end(&f)
			}
			if _, gen := g.current(); gen != test.want {
				t.Fatalf("egress generation = %d, want %d", gen, test.want)
			}
		})
	}
}
