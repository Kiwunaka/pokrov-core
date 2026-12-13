package slipstream

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/pokrov/publicdns"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func (h *Outbound) resolverPool() []netip.AddrPort {
	if len(h.resolvers) == 1 {
		if candidates := publicdns.Candidates(h.resolvers[0]); len(candidates) > 0 {
			return append(candidates, netip.MustParseAddrPort("77.88.8.88:53"), netip.MustParseAddrPort("77.88.8.2:53"))
		}
	}
	pool := append([]netip.AddrPort(nil), h.resolvers...)
	add := func(address netip.AddrPort) {
		if len(pool) >= maxResolvers {
			return
		}
		for _, previous := range pool {
			if previous == address {
				return
			}
		}
		pool = append(pool, address)
	}
	primary := netip.MustParseAddrPort("77.88.8.8:53")
	secondary := netip.MustParseAddrPort("77.88.8.1:53")
	for _, address := range h.resolvers {
		if address == primary || address == secondary {
			add(primary)
			add(secondary)
			add(netip.MustParseAddrPort("77.88.8.88:53"))
			add(netip.MustParseAddrPort("77.88.8.2:53"))
		}
	}
	if manager := service.FromContext[adapter.NetworkManager](h.ctx); manager != nil {
		if network := manager.DefaultNetworkInterface(); network != nil {
			for _, raw := range interfaceDNSServers(network) {
				switch raw {
				case "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4":
					continue
				}
				address, err := netip.ParseAddr(raw)
				if err == nil && address.Is4() && !address.IsUnspecified() && !address.IsLoopback() && !address.IsMulticast() {
					add(netip.AddrPortFrom(address, 53))
				}
			}
		}
	}
	return pool
}

type resolverPath struct {
	address     netip.AddrPort
	conn        net.Conn
	tcp         bool
	unconfirmed bool
	elapsed     time.Duration
}

func (h *Outbound) openResolvers(ctx context.Context) ([]io.ReadWriteCloser, error) {
	pool := h.resolverPool()
	automatic := len(pool) > maxResolvers
	probe, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan resolverPath, len(pool))
	for _, address := range pool {
		go func() {
			start := time.Now()
			path := h.openPath(probe, address, automatic && publicdns.PreferUDP(address))
			path.address = address
			path.elapsed = time.Since(start)
			results <- path
		}()
	}
	var ready []resolverPath
	confirmed := 0
	for range pool {
		path := <-results
		if path.conn == nil {
			continue
		}
		ready = append(ready, path)
		if !path.unconfirmed {
			confirmed++
			// Keep the remaining connection budget for the pinned QUIC handshake.
			// A silent provider otherwise costs both TCP and UDP probe timeouts.
			if automatic && confirmed == 1 {
				grace := time.AfterFunc(500*time.Millisecond, cancel)
				defer grace.Stop()
			}
			if confirmed == maxResolvers {
				cancel()
			}
		}
	}
	sort.SliceStable(ready, func(i, j int) bool { return ready[i].elapsed < ready[j].elapsed })
	// Only selected sockets start workers. Timeouts stay usable for pinned
	// QUIC if every public path suppressed the negative A response.
	connections := make([]io.ReadWriteCloser, 0, min(len(ready), maxResolvers))
	for _, path := range ready {
		if len(connections) == maxResolvers || (automatic && confirmed > 0 && path.unconfirmed) {
			path.conn.Close()
			continue
		}
		if path.tcp {
			connections = append(connections, newTCPDNSPool(h.ctx, h.dialer, M.SocksaddrFromNetIP(path.address), path.conn))
		} else {
			connections = append(connections, path.conn)
		}
	}
	if err := ctx.Err(); err != nil {
		for _, c := range connections {
			c.Close()
		}
		return nil, err
	}
	if len(connections) == 0 {
		return nil, errors.New("no DNS resolver answered the tunnel query")
	}
	return connections, nil
}

// Try both DNS transports without opening a second session on a healthy
// address. The second MSK-IX and NSDI addresses prefer a datagram path.
func (h *Outbound) openPath(ctx context.Context, address netip.AddrPort, udpFirst bool) resolverPath {
	if !udpFirst {
		if tcp, err := h.openTCPResolver(ctx, address); err == nil {
			return resolverPath{conn: tcp, tcp: true}
		}
	}
	if ctx.Err() != nil {
		return resolverPath{}
	}
	udp, err := h.dialer.DialContext(ctx, N.NetworkUDP, M.SocksaddrFromNetIP(address))
	if err == nil {
		stop := context.AfterFunc(ctx, func() { udp.Close() })
		err = probeResolver(ctx, udp, h.domain)
		if !stop() {
			udp.Close()
			return resolverPath{}
		}
		if err == nil {
			return resolverPath{conn: udp}
		}
	}
	if udpFirst && ctx.Err() == nil {
		if tcp, tcpErr := h.openTCPResolver(ctx, address); tcpErr == nil {
			if udp != nil {
				udp.Close()
			}
			return resolverPath{conn: tcp, tcp: true}
		}
	}
	if udp != nil {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return resolverPath{conn: udp, unconfirmed: true}
		}
		udp.Close()
	}
	return resolverPath{}
}

func (h *Outbound) openTCPResolver(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	destination := M.SocksaddrFromNetIP(address)
	connection, err := h.dialer.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { connection.Close() })
	err = probeResolver(ctx, framedDNSConn{connection}, h.domain)
	if err == nil {
		// Some routers answer once, then close TCP. Their DNS path stays on UDP.
		err = probeResolver(ctx, framedDNSConn{connection}, h.domain)
	}
	stopped := stop()
	if err != nil || !stopped {
		connection.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return connection, nil
}

func probeResolver(ctx context.Context, connection net.Conn, domain string) error {
	deadline := time.Now().Add(2 * time.Second)
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	if err := connection.SetDeadline(deadline); err != nil {
		return err
	}
	defer connection.SetDeadline(time.Time{})
	var nonce [4]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	query := new(dns.Msg)
	query.SetQuestion("p-"+hex.EncodeToString(nonce[:])+"."+domain+".", dns.TypeA)
	query.SetEdns0(1232, false)
	packet, err := query.Pack()
	if err != nil {
		return err
	}
	if _, err = connection.Write(packet); err != nil {
		return err
	}
	buffer := make([]byte, 4096)
	for {
		size, err := connection.Read(buffer)
		if err != nil {
			return err
		}
		var reply dns.Msg
		if reply.Unpack(buffer[:size]) == nil && reply.Response && reply.Id == query.Id &&
			len(reply.Question) == 1 && strings.EqualFold(reply.Question[0].Name, query.Question[0].Name) &&
			reply.Question[0].Qtype == dns.TypeA {
			if reply.Rcode == dns.RcodeSuccess || reply.Rcode == dns.RcodeNameError {
				return nil
			}
			return errors.New("DNS resolver rejected the tunnel query")
		}
	}
}
