package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

type testDNSOutbound struct {
	adapter.Outbound
	kind    string
	members []string
	dial    func(context.Context, M.Socksaddr) (net.Conn, error)
}

func (o *testDNSOutbound) Type() string  { return o.kind }
func (o *testDNSOutbound) All() []string { return o.members }
func (o *testDNSOutbound) Now() string   { return o.members[0] }
func (o *testDNSOutbound) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	if network != "tcp" {
		return nil, errors.New("unexpected network")
	}
	return o.dial(ctx, dst)
}

type testDNSManager struct {
	adapter.OutboundManager
	paths map[string]*testDNSOutbound
}

func (m testDNSManager) Outbound(tag string) (adapter.Outbound, bool) {
	p, ok := m.paths[tag]
	return p, ok
}

type testDNSRoots struct {
	adapter.CertificateStore
	pool *x509.CertPool
}

func (r testDNSRoots) Pool() *x509.CertPool   { return r.pool }
func (r testDNSRoots) ExclusiveAnchors() bool { return true }

func dnsServerCert(t *testing.T, name string, pool *x509.CertPool) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestPokrovQuad9Admission(t *testing.T) {
	paths := map[string]*testDNSOutbound{
		"direct": {kind: C.TypeDirect},
		"wg":     {kind: C.TypeAwg},
		"vpn":    {kind: C.TypeVLESS},
		"auto":   {kind: C.TypeURLTest, members: []string{"vpn", "wg"}},
		"select": {kind: C.TypeSelector, members: []string{"auto", "vpn"}},
		"mixed":  {kind: C.TypeSelector, members: []string{"vpn", "direct"}},
		"cycle":  {kind: C.TypeSelector, members: []string{"cycle"}},
	}
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), testDNSManager{paths: paths})
	var opts option.RemoteTLSDNSServerOptions
	opts.Server = "192.0.2.1"
	opts.Detour = "select"
	opts.TLS = &option.OutboundTLSOptions{Enabled: true, ServerName: "grove.test"}
	manual, err := NewTLS(ctx, nil, "pokrov-user-dns", opts)
	if err != nil {
		t.Fatal(err)
	}
	defer manual.Close()
	if _, ok := manual.(*TLSTransport); !ok {
		t.Fatal("ordinary DoT gained a reserve")
	}
	opts.PokrovQuad9Fallback = true
	for _, tag := range []string{"pokrov-user-dns", "pokrov-smart-access-dns-lease"} {
		if _, err := NewTLS(ctx, nil, tag, opts); err == nil {
			t.Fatal("reserved DNS tag accepted")
		}
	}
	opts.TLS.Insecure = true
	if _, err := NewTLS(ctx, nil, "remote", opts); err == nil {
		t.Fatal("insecure primary accepted")
	}
	opts.TLS.Insecure = false
	for route, want := range map[string]bool{"select": true, "direct": false, "mixed": false, "cycle": false, "absent": false} {
		opts.Detour = route
		tr, err := NewTLS(ctx, nil, "dns-local", opts)
		if err != nil {
			t.Fatal(err)
		}
		err = tr.Start(adapter.StartStateStart)
		_ = tr.Close()
		if (err == nil) != want {
			t.Fatalf("detour %s: %v", route, err)
		}
	}
	for _, err := range []error{context.Canceled, dns.ErrResponseRejected, dns.ErrResponseRejectedCached, dns.RcodeRefused, dns.RcodeNameError} {
		if retryQuad9(nil, err) {
			t.Fatalf("retried %v", err)
		}
	}
	registry := dns.NewTransportRegistry()
	RegisterHTTPS(registry)
	ctx = service.ContextWith[option.DNSTransportOptionsRegistry](ctx, registry)
	var server option.DNSServerOptions
	if err := json.UnmarshalContext(ctx, []byte(`{"type":"https","server":"192.0.2.1","pokrov_quad9_fallback":true}`), &server); err == nil {
		t.Fatal("enabled reserve on an unsupported transport")
	}
}

func TestPokrovQuad9ProtectedFallback(t *testing.T) {
	roots := x509.NewCertPool()
	grove := dnsServerCert(t, "grove.test", roots)
	quad9 := dnsServerCert(t, "dns.quad9.net", roots)
	var failTLS, wrongDoHCert atomic.Bool
	var dotRequests, dohRequests atomic.Int32
	waiting := make(chan struct{}, 2)
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != "POST" || r.URL.Path != "/dns-query" ||
			r.TLS.ServerName != "dns.quad9.net" || r.Host != "dns.quad9.net" {
			t.Error("unexpected reserve HTTP/TLS handshake")
		}
		raw, err := io.ReadAll(r.Body)
		var question mDNS.Msg
		if err != nil || question.Unpack(raw) != nil || len(question.Question) != 1 {
			t.Error("invalid DoH query")
			return
		}
		dohRequests.Add(1)
		reply, _ := new(mDNS.Msg).SetReply(&question).Pack()
		w.Header().Set("Content-Type", MimeType)
		_, _ = w.Write(reply)
	}))
	doh.EnableHTTP2 = true
	doh.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if wrongDoHCert.Load() {
			return &grove, nil
		}
		return &quad9, nil
	}}
	doh.StartTLS()
	defer doh.Close()

	// Both logical destinations are intercepted by the same test VPN.
	// Only the local HTTP/2 fixture opens a real listening socket.
	vpn := &testDNSOutbound{kind: C.TypeVLESS}
	vpn.dial = func(ctx context.Context, dst M.Socksaddr) (net.Conn, error) {
		switch dst.String() {
		case "9.9.9.9:443":
			return (&net.Dialer{}).DialContext(ctx, "tcp", doh.Listener.Addr().String())
		case "192.0.2.1:853":
		default:
			t.Error("unexpected destination")
			return nil, net.ErrClosed
		}
		left, right := net.Pipe()
		go func() {
			defer right.Close()
			server := tls.Server(right, &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if hello.ServerName != "grove.test" {
					t.Error("unexpected DoT SNI")
				}
				if failTLS.Load() {
					return &quad9, nil
				}
				return &grove, nil
			}})
			for {
				q, err := ReadMessage(server)
				if err != nil {
					return
				}
				dotRequests.Add(1)
				reply := new(mDNS.Msg).SetReply(q)
				switch q.Question[0].Name {
				case "refused.test.":
					reply.Rcode = mDNS.RcodeRefused
				case "missing.test.":
					reply.Rcode = mDNS.RcodeNameError
				case "failure.test.":
					reply.Rcode = mDNS.RcodeServerFailure
				case "blocked.test.":
					reply.Rcode = mDNS.RcodeServerFailure
					reply.SetEdns0(1232, false)
					reply.IsEdns0().Option = []mDNS.EDNS0{&mDNS.EDNS0_EDE{InfoCode: mDNS.ExtendedErrorCodeFiltered}}
				case "wait.test.":
					waiting <- struct{}{}
					continue
				}
				if WriteMessage(server, q.Id, reply) != nil {
					return
				}
			}
		}()
		return left, nil
	}
	ctx := service.ContextWith[adapter.CertificateStore](t.Context(), testDNSRoots{pool: roots})
	ctx = service.ContextWith[adapter.OutboundManager](ctx, testDNSManager{paths: map[string]*testDNSOutbound{"vpn": vpn}})
	registry := dns.NewTransportRegistry()
	RegisterTLS(registry)
	ctx = service.ContextWith[option.DNSTransportOptionsRegistry](ctx, registry)
	var server option.DNSServerOptions
	err := json.UnmarshalContext(ctx, []byte(`{"type":"tls","tag":"remote","server":"192.0.2.1","detour":"vpn","tls":{"enabled":true,"server_name":"grove.test"},"pokrov_quad9_fallback":true}`), &server)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := registry.CreateDNSTransport(ctx, nil, server.Tag, server.Type, server.Options)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if err := tr.Start(adapter.StartStateStart); err != nil {
		t.Fatal(err)
	}
	query := func(name string, code int, wantReserve int32) {
		t.Helper()
		child, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		answer, err := tr.Exchange(child, new(mDNS.Msg).SetQuestion(name+".test.", mDNS.TypeA))
		if err != nil || answer == nil || answer.Rcode != code || dohRequests.Load() != wantReserve {
			t.Fatalf("%s: err=%v, got %d reserve queries, want %d", name, err, dohRequests.Load(), wantReserve)
		}
	}
	query("ok", 0, 0)
	query("refused", mDNS.RcodeRefused, 0)
	query("missing", mDNS.RcodeNameError, 0)
	query("blocked", mDNS.RcodeServerFailure, 0)
	query("failure", 0, 1)
	query("refused", mDNS.RcodeRefused, 1)
	query("wait", 0, 2)
	<-waiting
	if dotRequests.Load() != 7 {
		t.Fatal("unexpected primary query count")
	}
	tr.Reset()
	failTLS.Store(true)
	query("tls-failure", 0, 3)
	tr.Reset()
	wrongDoHCert.Store(true)
	if _, err := tr.Exchange(ctx, new(mDNS.Msg).SetQuestion("invalid.test.", mDNS.TypeA)); err == nil {
		t.Fatal("accepted incorrect DoH certificate")
	}
	wrongDoHCert.Store(false)
	failTLS.Store(false)
	query("recovered", 0, 3)
	done := make(chan error, 1)
	tr.ExchangeAsync(ctx, new(mDNS.Msg).SetQuestion("wait.test.", mDNS.TypeA), func(_ *mDNS.Msg, err error) { done <- err })
	select {
	case <-waiting:
	case <-time.After(2 * time.Second):
		t.Fatal("async exchange never started")
	}
	tr.Reset()
	if err := <-done; !errors.Is(err, net.ErrClosed) || dohRequests.Load() != 3 {
		t.Fatalf("reset retried query: %v", err)
	}
}
