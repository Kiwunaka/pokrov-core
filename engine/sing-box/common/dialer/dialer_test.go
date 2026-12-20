package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type trackingNetworkManager struct {
	adapter.NetworkManager
	protectRequests int
}

type socketFamilyNetworkManager struct {
	adapter.NetworkManager
	monitor socketFamilyInterfaceMonitor
}

func (m *socketFamilyNetworkManager) NetworkInterfaces() []adapter.NetworkInterface {
	return []adapter.NetworkInterface{{Interface: *m.monitor.DefaultInterface()}}
}

func (m *socketFamilyNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor {
	return &m.monitor
}

type socketFamilyInterfaceMonitor struct {
	tun.DefaultInterfaceMonitor
}

func (m *socketFamilyInterfaceMonitor) DefaultInterface() *control.Interface {
	return &control.Interface{Name: "candidate-uplink", Index: 1}
}

func (m *socketFamilyInterfaceMonitor) MyInterfaces() []string { return nil }

func TestListenPacketKeepsExplicitWildcardSocketFamily(t *testing.T) {
	for _, test := range []struct {
		name, network string
		address       netip.Addr
		platform      bool
	}{
		{"ipv4", "udp4", netip.IPv4Unspecified(), false},
		{"ipv6", "udp6", netip.IPv6Unspecified(), false},
		{"platform_ipv4", "udp4", netip.IPv4Unspecified(), true},
		{"platform_ipv6", "udp6", netip.IPv6Unspecified(), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dialer, err := NewDefault(context.Background(), option.DialerOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if test.platform {
				strategy := C.NetworkStrategyDefault
				dialer.networkStrategy = &strategy
				dialer.networkManager = &socketFamilyNetworkManager{}
			}
			var controlledNetwork string
			captureNetwork := func(network, _ string, _ syscall.RawConn) error {
				controlledNetwork = network
				return nil
			}
			if test.platform {
				dialer.udpListener.Control = captureNetwork
			} else {
				dialer.autoDetectBindFunc = captureNetwork
			}
			packet, err := dialer.ListenPacket(context.Background(), M.Socksaddr{Addr: test.address})
			if test.address.Is6() && errors.Is(err, syscall.EAFNOSUPPORT) {
				t.Skip("host has no IPv6 socket support")
			}
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			local := packet.LocalAddr().(*net.UDPAddr)
			if controlledNetwork != test.network || (local.IP.To4() != nil) != test.address.Is4() {
				t.Fatalf("explicit wildcard reached %s socket control instead of %s", controlledNetwork, test.network)
			}
			oppositeFamily := net.IPv4(127, 0, 0, 1)
			if test.address.Is4() {
				oppositeFamily = net.IPv6loopback
			}
			if _, err := packet.WriteTo([]byte{0}, &net.UDPAddr{IP: oppositeFamily, Port: local.Port}); err == nil {
				t.Fatal("explicit wildcard socket accepted the opposite address family")
			}
		})
	}
}

func (m *trackingNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return nil
}

func (m *trackingNetworkManager) AutoDetectInterface() bool {
	return false
}

func (m *trackingNetworkManager) ProtectFunc() control.Func {
	m.protectRequests++
	return nil
}

func (m *trackingNetworkManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{}
}

func (m *trackingNetworkManager) AutoRedirectOutputMarkFunc() control.Func {
	return nil
}

func TestNewWithOptionsProtectsOnlyRequestedPlatformSocket(t *testing.T) {
	for _, testCase := range []struct {
		name                    string
		protectPlatformSocket   bool
		expectedProtectRequests int
	}{
		{name: "default", expectedProtectRequests: 0},
		{name: "protected", protectPlatformSocket: true, expectedProtectRequests: 1},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			networkManager := &trackingNetworkManager{}
			ctx := service.ContextWith[adapter.NetworkManager](context.Background(), networkManager)
			_, err := NewWithOptions(Options{
				Context:               ctx,
				ProtectPlatformSocket: testCase.protectPlatformSocket,
			})
			if err != nil {
				t.Fatal(err)
			}
			if networkManager.protectRequests != testCase.expectedProtectRequests {
				t.Fatalf("unexpected platform protect requests: got %d, want %d", networkManager.protectRequests, testCase.expectedProtectRequests)
			}
		})
	}
}

type fallbackOnlyManager struct{ socketFamilyNetworkManager }

func (m *fallbackOnlyManager) NetworkInterfaces() []adapter.NetworkInterface {
	return []adapter.NetworkInterface{
		{Interface: *m.monitor.DefaultInterface(), Type: C.InterfaceTypeCellular},
		{Interface: control.Interface{Index: 2, Name: "secondary"}, Type: C.InterfaceTypeEthernet},
	}
}

func TestNoWaitForMissingPreferredInterface(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	d := DefaultDialer{networkManager: &fallbackOnlyManager{}}
	conn, primary, err := d.dialParallelInterface(ctx, net.Dialer{}, "tcp4", listener.Addr().String(), C.NetworkStrategyFallback, []C.InterfaceType{C.InterfaceTypeWIFI}, nil, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if primary {
		t.Fatal("missing Wi-Fi was reported as available")
	}
}

type delayedInterfaceDialer struct {
	ParallelInterfaceDialer
	started, release chan struct{}
}

type dualStackRouter struct{ adapter.DNSRouter }

func (dualStackRouter) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return []netip.Addr{netip.IPv6Loopback(), netip.MustParseAddr("127.0.0.1")}, nil
}

func (d delayedInterfaceDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.DialParallelInterface(ctx, network, destination, nil, nil, nil, 0)
}

func (d delayedInterfaceDialer) DialParallelInterface(_ context.Context, _ string, _ M.Socksaddr, _ *C.NetworkStrategy, _, _ []C.InterfaceType, _ time.Duration) (net.Conn, error) {
	d.started <- struct{}{}
	<-d.release
	return nil, errors.New("late result")
}

func TestDualStackCancellationDoesNotWaitForDial(t *testing.T) {
	d := delayedInterfaceDialer{started: make(chan struct{}, 2), release: make(chan struct{})}
	defer close(d.release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		resolver := NewResolveDialer(service.ContextWith[adapter.DNSRouter](ctx, dualStackRouter{}), d, true, "", adapter.DNSQueryOptions{}, time.Minute)
		_, err := resolver.DialContext(ctx, "tcp", M.Socksaddr{Fqdn: "endpoint.test", Port: 443})
		result <- err
	}()
	select {
	case <-d.started:
	case <-time.After(time.Second):
		t.Fatal("first address never started")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel waited for the pending dial")
	}
}
