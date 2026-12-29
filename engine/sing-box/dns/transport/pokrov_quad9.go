package transport

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

// Keep one DNS tag. The router owns catalog admission, filters, TTL and cache.
type protectedDNS struct {
	*TLSTransport
	quad9     *HTTPSTransport
	outbounds adapter.OutboundManager
	detour    string
	lifetime  *queryLifetime
}

func withQuad9(ctx context.Context, logger log.ContextLogger, primary *TLSTransport, options option.RemoteTLSDNSServerOptions) (adapter.DNSTransport, error) {
	if options.Detour == "" || !primary.serverAddr.Addr.IsValid() || primary.serverAddr.Port != 853 ||
		options.TLS == nil || !options.TLS.Enabled || options.TLS.Insecure || options.TLS.DisableSNI || options.TLS.ServerName == "" ||
		strings.HasPrefix(primary.Tag(), "pokrov-smart-access-dns-") || primary.Tag() == "pokrov-user-dns" {
		return nil, errors.New("POKROV DNS reserve requires a verified VPN DoT server")
	}
	// Copy only the VPN detour. The reserve must authenticate its own host
	// and never use a bootstrap resolver, custom Grove pins or credentials.
	var backup option.RemoteHTTPSDNSServerOptions
	backup.Server = "9.9.9.9"
	backup.Detour = options.Detour
	backup.TLS = &option.OutboundTLSOptions{Enabled: true, ServerName: "dns.quad9.net"}
	quad9, err := NewHTTPS(ctx, logger, primary.Tag(), backup)
	if err != nil {
		return nil, err
	}
	// Grove supports pipelining. Do not send duplicate A/AAAA reuse probes.
	primary.multiplexer.options.probeReuse = false
	return &protectedDNS{
		TLSTransport: primary, quad9: quad9.(*HTTPSTransport),
		outbounds: service.FromContext[adapter.OutboundManager](ctx),
		detour:    options.Detour, lifetime: newQueryLifetime(),
	}, nil
}

func (t *protectedDNS) Start(stage adapter.StartStage) error {
	if stage == adapter.StartStateStart && !t.protected(t.detour, make(map[string]bool)) {
		return errors.New("POKROV DNS reserve requires a protected outbound")
	}
	if err := t.TLSTransport.Start(stage); err != nil {
		return err
	}
	return t.quad9.Start(stage)
}

func (t *protectedDNS) protected(tag string, seen map[string]bool) bool {
	if valid, known := seen[tag]; known {
		return valid
	}
	seen[tag] = false
	path, ok := t.outbounds.Outbound(tag)
	if !ok {
		return false
	}
	switch path.Type() {
	case C.TypeVLESS, C.TypeHysteria2, C.TypeNaive, C.TypeAwg, C.TypeWireGuard, C.TypeWARP:
	case C.TypeURLTest, C.TypeSelector:
		group, ok := path.(adapter.OutboundGroup)
		if !ok || len(group.All()) == 0 {
			return false
		}
		for _, child := range group.All() {
			if !t.protected(child, seen) {
				return false
			}
		}
	default:
		return false
	}
	seen[tag] = true
	return true
}

func (t *protectedDNS) Close() error {
	t.lifetime.close()
	return errors.Join(t.TLSTransport.Close(), t.quad9.Close())
}

func (t *protectedDNS) Reset() {
	t.lifetime.reset()
	t.TLSTransport.Reset()
	t.quad9.Reset()
}

func (t *protectedDNS) CloseIdleConnections() {
	t.TLSTransport.CloseIdleConnections()
	t.quad9.CloseIdleConnections()
}

func (t *protectedDNS) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	// Bind before dispatch so a concurrent Reset cannot move an old query to
	// the next VPN session.
	ctx, release, err := t.lifetime.bind(ctx)
	if err != nil {
		callback(nil, err)
		return
	}
	go func() {
		defer release()
		callback(t.exchange(ctx, message))
	}()
}

func (t *protectedDNS) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	ctx, release, err := t.lifetime.bind(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	return t.exchange(ctx, message)
}

func (t *protectedDNS) exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	// A failure for one name cannot disable the primary's policy for another.
	// Keep part of the caller's budget available for a single sequential retry.
	budget := 3 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)*3/5)
	}
	first, cancel := context.WithTimeout(ctx, budget)
	response, err := t.TLSTransport.Exchange(first, message)
	cancel()
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	if !retryQuad9(response, err) {
		return response, err
	}
	return t.quad9.Exchange(ctx, message)
}

func retryQuad9(response *mDNS.Msg, err error) bool {
	if response == nil {
		var code dns.RcodeError
		if errors.As(err, &code) {
			return code == dns.RcodeServerFailure
		}
		return err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, dns.ErrResponseRejected) && !errors.Is(err, dns.ErrResponseRejectedCached)
	}
	if response.Rcode != mDNS.RcodeServerFailure {
		return false
	}
	// A SERVFAIL can carry a policy or DNSSEC rejection. Retry only plain
	// failures and explicit upstream availability errors.
	if opt := response.IsEdns0(); opt != nil {
		for _, field := range opt.Option {
			if ede, ok := field.(*mDNS.EDNS0_EDE); ok {
				switch ede.InfoCode {
				case mDNS.ExtendedErrorCodeNotReady, mDNS.ExtendedErrorCodeNoReachableAuthority, mDNS.ExtendedErrorCodeNetworkError:
				default:
					return false
				}
			}
		}
	}
	return true
}
