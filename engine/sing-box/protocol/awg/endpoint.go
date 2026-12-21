package awg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/awg"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"go4.org/netipx"
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register(registry, constant.TypeAwg, NewEndpoint)
}

type Endpoint struct {
	*awg.Device
	endpoint.Adapter
	address         []netip.Prefix
	router          adapter.Router
	logger          log.ContextLogger
	dnsRouter       adapter.DNSRouter
	dnsQueryOptions adapter.DNSQueryOptions
	started         bool
	ctx             context.Context
	destinationDNS  atomic.Value
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.AwgEndpointOptions) (adapter.Endpoint, error) {
	options.MTU = adapter.TunnelMTU(ctx, options.MTU, options.Detour != "")
	if err := validateEndpointOptions(options); err != nil {
		return nil, err
	}
	ipc, err := genIpcConfig(options)
	if err != nil {
		return nil, err
	}

	options.UDPFragmentDefault = true
	dial, err := dialer.NewWithOptions(dialer.Options{
		Context:               ctx,
		Options:               options.DialerOptions,
		RemoteIsDomain:        false,
		DirectOutbound:        true,
		ProtectPlatformSocket: true,
	})
	if err != nil {
		return nil, err
	}

	var allowedPrefixBuilder netipx.IPSetBuilder
	var excludedPrefixBuilder netipx.IPSetBuilder
	for _, peer := range options.Peers {
		for _, prefix := range peer.AllowedIPs {
			allowedPrefixBuilder.AddPrefix(prefix)
		}

		if addr, err := netip.ParseAddr(peer.Address); err == nil {
			excludedPrefixBuilder.Add(addr)
		}
	}
	allowedIps, err := allowedPrefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	excludedIps, err := excludedPrefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	dnsQueryOptions, err := defaultDomainDNSQueryOptions(ctx, options.DomainResolver)
	if err != nil {
		return nil, err
	}

	dev, err := awg.NewDevice(ctx, logger, dial, ipc, awg.DeviceOpts{
		UseIntegratedTun: options.UseIntegratedTun,
		Detour:           options.Detour != "",
		Address:          options.Address,
		AllowedIps:       allowedIps.Prefixes(),
		ExcludedIps:      excludedIps.Prefixes(),
		MTU:              options.MTU,
	})
	if err != nil {
		return nil, err
	}

	return &Endpoint{
		Device:          dev,
		Adapter:         endpoint.NewAdapterWithDialerOptions("awg", tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		address:         options.Address,
		router:          router,
		logger:          logger,
		dnsRouter:       service.FromContext[adapter.DNSRouter](ctx),
		dnsQueryOptions: dnsQueryOptions,
		ctx:             ctx,
	}, nil
}

func defaultDomainDNSQueryOptions(ctx context.Context, resolver *option.DomainResolveOptions) (adapter.DNSQueryOptions, error) {
	if resolver != nil && resolver.Server != "" {
		return dialer.NewDNSQueryOptions(ctx, resolver, false)
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	if networkManager == nil {
		return adapter.DNSQueryOptions{}, nil
	}
	defaultOptions := networkManager.DefaultOptions()
	queryOptions := defaultOptions.DomainResolveOptions
	if defaultOptions.DomainResolver == "" {
		return queryOptions, nil
	}
	transportManager := service.FromContext[adapter.DNSTransportManager](ctx)
	if transportManager == nil {
		return adapter.DNSQueryOptions{}, E.New("missing DNS transport manager")
	}
	transport, loaded := transportManager.Transport(defaultOptions.DomainResolver)
	if !loaded {
		return adapter.DNSQueryOptions{}, E.New("domain resolver not found: ", defaultOptions.DomainResolver)
	}
	queryOptions.Transport = transport
	return queryOptions, nil
}

func genIpcConfig(opts option.AwgEndpointOptions) (string, error) {
	privateKeyBytes, err := base64.StdEncoding.DecodeString(opts.PrivateKey)
	if err != nil {
		return "", err
	}
	s := "private_key=" + hex.EncodeToString(privateKeyBytes)
	if opts.ListenPort != 0 {
		s += "\nlisten_port=" + format.ToString(opts.ListenPort)
	}
	if opts.Jc != 0 {
		s += "\njc=" + format.ToString(opts.Jc)
	}
	if opts.Jmin != 0 {
		s += "\njmin=" + format.ToString(opts.Jmin)
	}
	if opts.Jmax != 0 {
		s += "\njmax=" + format.ToString(opts.Jmax)
	}
	if opts.S1 != 0 {
		s += "\ns1=" + format.ToString(opts.S1)
	}
	if opts.S2 != 0 {
		s += "\ns2=" + format.ToString(opts.S2)
	}
	if opts.S3 != 0 {
		s += "\ns3=" + format.ToString(opts.S3)
	}
	if opts.S4 != 0 {
		s += "\ns4=" + format.ToString(opts.S4)
	}
	if opts.H1 != "" {
		s += "\nh1=" + opts.H1
	}
	if opts.H2 != "" {
		s += "\nh2=" + opts.H2
	}
	if opts.H3 != "" {
		s += "\nh3=" + opts.H3
	}
	if opts.H4 != "" {
		s += "\nh4=" + opts.H4
	}
	if opts.I1 != "" {
		s += "\ni1=" + opts.I1
	}
	if opts.I2 != "" {
		s += "\ni2=" + opts.I2
	}
	if opts.I3 != "" {
		s += "\ni3=" + opts.I3
	}
	if opts.I4 != "" {
		s += "\ni4=" + opts.I4
	}
	if opts.I5 != "" {
		s += "\ni5=" + opts.I5
	}
	if opts.HeaderProtectionKey != "" {
		headerProtectionKeyBytes, err := base64.StdEncoding.DecodeString(opts.HeaderProtectionKey)
		if err != nil {
			return "", err
		}
		s += "\nheader_protection_key=" + hex.EncodeToString(headerProtectionKeyBytes)
	}
	if opts.ContentPaddingAddition != "" {
		s += "\ncontent_padding_addition=" + opts.ContentPaddingAddition
	}
	if opts.RekeyAfterTime != "" {
		s += "\nrekey_after_time=" + opts.RekeyAfterTime
	}
	if opts.RekeyTimeout != "" {
		s += "\nrekey_timeout=" + opts.RekeyTimeout
	}
	if opts.RejectAfterTime != "" {
		s += "\nreject_after_time=" + opts.RejectAfterTime
	}
	if opts.KeepaliveTimeout != "" {
		s += "\nkeepalive_timeout=" + opts.KeepaliveTimeout
	}
	if opts.MaxHandshakeAttempts != "" {
		s += "\nmax_handshake_attempts=" + opts.MaxHandshakeAttempts
	}
	if opts.RandomTrailers {
		s += "\nrandom_trailers=true"
	}

	for _, peer := range opts.Peers {
		publicKeyBytes, err := base64.StdEncoding.DecodeString(peer.PublicKey)
		if err != nil {
			return "", err
		}
		s += "\npublic_key=" + hex.EncodeToString(publicKeyBytes)
		if peer.PresharedKey != "" {
			presharedKeyBytes, err := base64.StdEncoding.DecodeString(peer.PresharedKey)
			if err != nil {
				return "", err
			}
			s += "\npreshared_key=" + hex.EncodeToString(presharedKeyBytes)
		}
		if peer.Address != "" && peer.Port != 0 {
			s += "\nendpoint=" + net.JoinHostPort(peer.Address, format.ToString(peer.Port))
		}
		if peer.PersistentKeepaliveIntervalRange != "" {
			s += "\npersistent_keepalive_interval=" + peer.PersistentKeepaliveIntervalRange
		} else if peer.PersistentKeepaliveInterval != 0 {
			s += "\npersistent_keepalive_interval=" + format.ToString(peer.PersistentKeepaliveInterval)
		}
		for _, allowedIp := range peer.AllowedIPs {
			s += "\nallowed_ip=" + allowedIp.String()
		}
	}
	return s, nil
}

func (e *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = e.Tag()
	metadata.InboundType = e.Type()
	metadata.Source = source
	metadata.Destination = destination
	for _, addr := range e.address {
		if addr.Contains(destination.Addr) {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				metadata.Destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				metadata.Destination.Addr = netip.IPv6Loopback()
			}
			conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, metadata.Destination)
		}
	}
	e.logger.InfoContext(ctx, "inbound packet connection from ", source)
	e.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	e.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Source = source
	for _, addr := range w.address {
		if addr.Contains(destination.Addr) {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				destination.Addr = netip.IPv6Loopback()
			}
			break
		}
	}
	metadata.Destination = destination
	w.logger.InfoContext(ctx, "inbound connection from ", source)
	w.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	w.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

// AWGProbeSnapshot is consumed only from the selected isolated candidate.
func (w *Endpoint) AWGProbeSnapshot() map[string]any {
	snapshot := w.Device.AWGHandshakeSnapshot()
	state, _ := w.destinationDNS.Load().(string)
	if state == "" {
		state = "not_started"
	}
	snapshot["destination_dns"] = state
	return snapshot
}

func (w *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		w.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if destination.IsFqdn() {
		w.destinationDNS.Store("lookup")
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, w.dnsQueryOptions)
		if err != nil {
			w.destinationDNS.Store("failed")
			return nil, err
		}
		w.destinationDNS.Store("resolved")
		return N.DialSerial(ctx, w.Device, network, destination, destinationAddresses)
	} else if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	w.destinationDNS.Store("not_needed")
	return w.Device.DialContext(ctx, network, destination)
}

func (w *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if destination.IsFqdn() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, w.dnsQueryOptions)
		if err != nil {
			return nil, err
		}
		packetConn, _, err := N.ListenSerial(ctx, w.Device, destination, destinationAddresses)
		if err != nil {
			return nil, err
		}
		return packetConn, nil
	} else if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return w.Device.ListenPacket(ctx, destination)
}

func (o *Endpoint) Start(stage adapter.StartStage) error {
	switch stage {
	case adapter.StartStateStart:
		if err := o.Device.Start(stage); err != nil {
			return err
		}
		o.started = true
	case adapter.StartStatePostStart:
		if monitor := monitoring.Get(o.ctx); monitor != nil {
			monitor.TestNow(o.Tag())
		}
	}
	return nil
}

func (w *Endpoint) IsReady() bool {
	return w.started
}
