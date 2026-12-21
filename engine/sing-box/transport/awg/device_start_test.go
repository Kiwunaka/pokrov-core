package awg

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type readStartedTun struct {
	tunAdapter
	reading chan struct{}
	once    sync.Once
}

func TestAWGProbeCountersAreDeviceLocalAndSurviveClose(t *testing.T) {
	logger, counters := newSafeDeviceLogger(log.NewNOPFactory().Logger())
	_, otherCounters := newSafeDeviceLogger(log.NewNOPFactory().Logger())
	current := &Device{diagnostics: counters}
	other := &Device{diagnostics: otherCounters}
	for i := 0; i < 7; i++ {
		logger.Verbosef("%s - Sending handshake initiation", "never-format-peer")
	}
	logger.Errorf("%s - Failed to send handshake initiation: %v", "never-format-peer", "never-format-error")
	logger.Verbosef("%s - Received handshake response", "never-format-peer")
	logger.Verbosef("%s - Handshake did not complete after 5 seconds, retrying", "never-format-peer")
	if err := current.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot := current.AWGHandshakeSnapshot()
	if len(snapshot) != 4 || snapshot["handshake_initiations"] != uint8(4) ||
		snapshot["handshake_errors"] != uint8(1) || snapshot["handshake_responses"] != uint8(1) ||
		snapshot["handshake_retries"] != uint8(1) {
		t.Fatal("bounded closed counters lost after cleanup")
	}
	for _, count := range other.AWGHandshakeSnapshot() {
		if count != uint8(0) {
			t.Fatal("another candidate inherited counters")
		}
	}
	snapshot["handshake_initiations"] = uint8(0)
	if current.AWGHandshakeSnapshot()["handshake_initiations"] != uint8(4) {
		t.Fatal("snapshot is not detached from the device")
	}
}

func (t *readStartedTun) Read(packets [][]byte, sizes []int, offset int) (int, error) {
	t.once.Do(func() { close(t.reading) })
	return t.tunAdapter.Read(packets, sizes, offset)
}

func TestFirstPacketUsesConfiguredTransportPadding(t *testing.T) {
	ctx := context.Background()
	var keys [2]*ecdh.PrivateKey
	var devices [2]*device.Device
	var tuns [2]*networkTun
	var ports [2]uint16
	addresses := [2]netip.Addr{netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("198.18.0.2")}
	for i := range devices {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal("generate synthetic key")
		}
		keys[i] = key
		tun, err := newNetworkTun([]netip.Prefix{netip.PrefixFrom(addresses[i], 32)}, 1408)
		if err != nil {
			t.Fatal(err)
		}
		tuns[i] = tun.(*networkTun)
		observed := &readStartedTun{tunAdapter: tun, reading: make(chan struct{})}
		dial, err := dialer.NewDefault(ctx, option.DialerOptions{})
		if err != nil {
			t.Fatal(err)
		}
		bind := &bind_adapter{ctx: ctx, dialer: dial}
		deviceLogger, _ := newSafeDeviceLogger(log.NewNOPFactory().Logger())
		devices[i] = device.NewDevice(observed, bind, deviceLogger)
		t.Cleanup(devices[i].Close)
		select {
		case <-observed.reading:
		case <-time.After(time.Second):
			t.Fatal("upstream TUN reader did not start")
		}
		// NewDevice starts Read before its caller applies IPC. Hold that exact
		// ordering deterministically, using only ephemeral synthetic material.
		if err := devices[i].IpcSet("private_key=" + hex.EncodeToString(key.Bytes()) + "\ns4=25\n"); err != nil {
			t.Fatal("configure synthetic device")
		}
		if err := tun.Start(); err != nil {
			t.Fatal(err)
		}
		if err := devices[i].Up(); err != nil {
			t.Fatal("start synthetic device")
		}
		ports[i], err = packetConnPort(bind.conn4)
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := range devices {
		peer := i ^ 1
		config := fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=%s/32\n",
			hex.EncodeToString(keys[peer].PublicKey().Bytes()), ports[peer], addresses[peer])
		if err := devices[i].IpcSet(config); err != nil {
			t.Fatal("configure synthetic peer")
		}
	}
	serverAddress := netip.AddrPortFrom(addresses[1], 53)
	server, err := tuns[1].conn.ListenUDPAddrPort(serverAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := tuns[0].DialContext(ctx, "udp", M.SocksaddrFromNetIP(serverAddress))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("first-packet")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 64)
	server.SetReadDeadline(time.Now().Add(time.Second))
	n, _, firstErr := server.ReadFrom(buffer)
	firstArrived := firstErr == nil && string(buffer[:n]) == "first-packet"
	if _, err := client.Write([]byte("control-packet")); err != nil {
		t.Fatal(err)
	}
	server.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = server.ReadFrom(buffer)
	if err != nil || string(buffer[:n]) != "control-packet" {
		t.Fatal("synthetic control packet did not arrive")
	}
	if !firstArrived {
		t.Fatal("first UDP packet was lost after IPC set S4; second control packet arrived")
	}
}

func TestFailedIPCConfigurationClosesWaitingTUNReader(t *testing.T) {
	ctx := context.Background()
	dial, err := dialer.NewDefault(ctx, option.DialerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	device, err := NewDevice(ctx, log.NewNOPFactory().Logger(), dial, "invalid_option=1\n", DeviceOpts{
		Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")}, MTU: 1408,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- device.Start(adapter.StartStateStart) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("invalid IPC configuration was accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("failed IPC configuration left the TUN reader blocked")
	}
}

type stalledDetour struct {
	net.PacketConn
	writing, closed chan struct{}
}

func (s *stalledDetour) WriteTo(p []byte, _ net.Addr) (int, error) {
	close(s.writing)
	<-s.closed
	return 0, net.ErrClosed
}
func (s *stalledDetour) Close() error { close(s.closed); return nil }

func TestDetourCloseInterruptsStalledWrite(t *testing.T) {
	raw := &stalledDetour{writing: make(chan struct{}), closed: make(chan struct{})}
	s := newDetourSocket(raw)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.WriteTo([]byte{1}, &net.UDPAddr{})
		<-raw.writing
		s.Close()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked on detour write")
	}
	if _, err := s.WriteTo([]byte{2}, &net.UDPAddr{}); err != net.ErrClosed {
		t.Fatal(err)
	}
}
