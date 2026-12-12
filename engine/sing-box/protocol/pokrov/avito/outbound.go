package avito

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/p1neappleXpress/OpenFlux/transport"
	"github.com/p1neappleXpress/OpenFlux/transport/control"
	"github.com/p1neappleXpress/OpenFlux/tunnel"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.AvitoOptions](registry, "avito", NewOutbound)
}

// The peer exposes a fixed TCP listener. VLESS over this outbound still
// authenticates the subscriber at that listener.
type Outbound struct {
	outbound.Adapter
	ctx    context.Context
	cancel context.CancelCauseFunc
	dialer N.Dialer
	rooms  []string
	key    string
	target string

	mu      sync.Mutex
	peer    *transport.Session
	streams *tunnel.TCPTunnel
}

func NewOutbound(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.AvitoOptions) (adapter.Outbound, error) {
	ip, err := netip.ParseAddr(options.Server)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || options.ServerPort == 0 {
		return nil, errors.New("Avito requires a fixed public IPv4 upstream")
	}
	if len(options.Rooms) != 2 || options.Rooms[0] == options.Rooms[1] {
		return nil, errors.New("Avito requires two distinct rooms")
	}
	for _, id := range options.Rooms {
		parsed, err := uuid.FromString(id)
		if err != nil || parsed.IsNil() || parsed.String() != id {
			return nil, errors.New("invalid Avito room ID")
		}
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(options.SessionKey)
	if err != nil || len(key) != 32 || base64.RawURLEncoding.EncodeToString(key) != options.SessionKey {
		return nil, errors.New("invalid Avito session key")
	}

	d, err := dialer.NewWithOptions(dialer.Options{
		Context: ctx, Options: options.DialerOptions, ProtectPlatformSocket: true, RemoteIsDomain: true,
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions("avito", tag, []string{N.NetworkTCP}, options.DialerOptions),
		ctx:     ctx, cancel: cancel, dialer: d, rooms: append([]string(nil), options.Rooms...),
		key: options.SessionKey, target: netip.AddrPortFrom(ip, options.ServerPort).String(),
	}, nil
}

func (h *Outbound) session() (*transport.Session, *tunnel.TCPTunnel, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := context.Cause(h.ctx); err != nil {
		return nil, nil, err
	}
	if h.peer != nil {
		return h.peer, h.streams, nil
	}
	peer, err := transport.NewSession(transport.PeerParameters{
		Capabilities: control.CapabilityIPv4 | control.CapabilityTCP, MaxPacketSize: 1500,
	}, false)
	if err != nil {
		return nil, nil, errors.New("could not initialize Avito session")
	}
	link := newCarrier(h.ctx, h.cancel, h.rooms, func(ctx context.Context, network, address string) (net.Conn, error) {
		return h.dialer.DialContext(ctx, network, M.ParseSocksaddr(address))
	})
	if err := peer.AddTransport("avito", link, h.key, "pokrov-avito", 100); err != nil {
		_ = link.Stop()
		_ = peer.Stop()
		return nil, nil, errors.New("could not initialize Avito carrier")
	}
	streams := tunnel.NewTCPTunnelMode(peer, false, tunnel.ExitModeL4)
	if streams.Err() != nil {
		streams.Close()
		_ = peer.Stop()
		return nil, nil, errors.New("could not initialize the Avito packet stack")
	}
	if peer.Start() != nil {
		streams.Close()
		_ = peer.Stop()
		return nil, nil, errors.New("Avito peer did not complete the handshake")
	}
	h.peer, h.streams = peer, streams
	return peer, streams, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, N.ErrUnknownNetwork
	}
	if destination.String() != h.target {
		return nil, errors.New("destination is outside the Avito upstream")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	peer, streams, err := h.session()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for !peer.IsConnected() {
		select {
		case <-h.ctx.Done():
			return nil, context.Cause(h.ctx)
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}

	type result struct {
		conn net.Conn
		err  error
	}
	dialed := make(chan result)
	go func() {
		conn, err := streams.DialTCP(h.target)
		select {
		case dialed <- result{conn, err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	select {
	case <-h.ctx.Done():
		return nil, context.Cause(h.ctx)
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-dialed:
		return r.conn, r.err
	}
}

func (h *Outbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, N.ErrUnknownNetwork
}

func (h *Outbound) Close() error {
	h.cancel(nil)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.peer == nil {
		return nil
	}
	h.streams.Close()
	err := h.peer.Stop()
	h.peer, h.streams = nil, nil
	return err
}
