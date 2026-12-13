package trafficcontrol

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

type testOutbound struct{ adapter.Outbound }

func (testOutbound) Tag() string  { return "candidate" }
func (testOutbound) Type() string { return "direct" }

type testOutboundManager struct{ adapter.OutboundManager }

func (testOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	return testOutbound{}, tag == "candidate"
}

func TestConnectionEventsAndOutboundUsageSurviveHistoryClear(t *testing.T) {
	m := NewManager(testOutboundManager{})
	if err := m.Start(adapter.StartStateInitialize); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	events, done, err := m.SubscribeEvents()
	if err != nil {
		t.Fatal(err)
	}
	defer m.UnSubscribeEvents(events)
	client, peer := net.Pipe()
	defer peer.Close()
	client.SetDeadline(time.Now().Add(time.Second))
	conn := m.RoutedConnection(context.Background(), client, adapter.InboundContext{}, nil, testOutbound{})
	defer conn.Close()
	peerResult := make(chan error, 1)
	go func() {
		_, err := peer.Write([]byte("req"))
		if err == nil {
			_, err = io.CopyN(io.Discard, peer, 5)
		}
		peerResult <- err
	}()
	if _, err = io.ReadFull(conn, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	if err = <-peerResult; err != nil {
		t.Fatal(err)
	}
	checkUsage := func() {
		t.Helper()
		if up, down, _ := m.TunnelTotal(); up != 0 || down != 0 {
			t.Fatalf("direct transfer leaked into tunnel: %d / %d", up, down)
		}
		if upload, download := m.OutboundUsage("candidate"); upload != 3 || download != 5 {
			t.Fatalf("lost outbound traffic: upload=%d download=%d", upload, download)
		}
	}
	checkUsage()
	if err = conn.Close(); err != nil {
		t.Fatal(err)
	}
	for _, eventType := range []ConnectionEventType{ConnectionEventNew, ConnectionEventClosed} {
		select {
		case event := <-events:
			if event.Type != eventType || event.Metadata.Outbound != "candidate" {
				t.Fatal("connection event lost its outbound or lifecycle state")
			}
		case <-time.After(time.Second):
			t.Fatal("connection event did not settle")
		}
	}
	checkUsage()
	m.Clear()
	checkUsage()
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("closed traffic manager left its subscriber alive")
	}
}

type proxyOutbound struct{ testOutbound }

func (proxyOutbound) Type() string { return "vless" }

type proxyManager struct{ testOutboundManager }

func (proxyManager) Outbound(tag string) (adapter.Outbound, bool) {
	return proxyOutbound{}, tag == "candidate"
}

func TestTunnelTotalsSurviveCloseAndClear(t *testing.T) {
	m := NewManager(proxyManager{})
	if err := m.Start(adapter.StartStateInitialize); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	client, peer := net.Pipe()
	defer peer.Close()
	conn := m.RoutedConnection(context.Background(), client, adapter.InboundContext{}, nil, proxyOutbound{})
	client.SetDeadline(time.Now().Add(time.Second))
	go peer.Write([]byte("abcd"))
	if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	_, _, start := m.TunnelTotal()
	check := func() {
		t.Helper()
		if up, down, origin := m.TunnelTotal(); up != 4 || down != 0 || start <= 0 || start != origin {
			t.Fatalf("tunnel total or origin changed: %d / %d / %d", up, down, origin)
		}
	}
	check()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	check()
	m.Clear()
	check()
}

func TestSpeedTestCountsActualOutboundBytesOnlyInTunnelSession(t *testing.T) {
	m := NewManager(proxyManager{})
	defer m.Close()
	client, peer := net.Pipe()
	defer peer.Close()
	client.SetDeadline(time.Now().Add(time.Second))
	if m.TrackSpeedTest(client, "direct") != client {
		t.Fatal("direct traffic must not enter the VPN chart")
	}
	conn := m.TrackSpeedTest(client, proxyOutbound{}.Type())
	defer conn.Close()
	go func() {
		if _, err := io.ReadFull(peer, make([]byte, 3)); err == nil {
			peer.Write([]byte("reply"))
		}
	}()
	if _, err := conn.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	if up, down, _ := m.TunnelTotal(); up != 3 || down != 0 {
		t.Fatalf("unfinished upload: %d / %d", up, down)
	}
	if _, err := io.ReadFull(conn, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if up, down, _ := m.TunnelTotal(); up != 3 || down != 5 {
		t.Fatalf("session bytes after close: %d / %d", up, down)
	}
	if up, down := m.Total(); up != 0 || down != 0 {
		t.Fatal("test affected ordinary application traffic totals")
	}
}
