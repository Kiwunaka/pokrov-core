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
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/interrupt"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type selectionTestOutbound struct {
	adapter.Outbound
	tag  string
	kind string
	hop  string
}

func (o selectionTestOutbound) Dependencies() []string { return []string{o.hop} }
func (o selectionTestOutbound) Type() string           { return o.kind }
func (o selectionTestOutbound) Tag() string            { return o.tag }
func (o selectionTestOutbound) Network() []string      { return []string{"tcp"} }

type probeTestOutbound struct {
	selectionTestOutbound
	attempts chan string
}

func (o probeTestOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	o.attempts <- o.tag
	return nil, io.EOF
}

func TestURLTestNextTickRechecksFailedRoute(t *testing.T) {
	attempts := make(chan string, 2)
	failed := probeTestOutbound{selectionTestOutbound{tag: "failed"}, attempts}
	healthy := probeTestOutbound{selectionTestOutbound{tag: "healthy"}, attempts}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory(healthy.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 10})
	history.DeleteURLTestHistory(failed.Tag())
	URLTestOutbounds(context.Background(), nil, history, log.NewNOPFactory().Logger(),
		[]adapter.Outbound{failed, healthy}, "http://example.test/", time.Minute, false)
	if len(attempts) != 1 || <-attempts != failed.Tag() {
		t.Fatal("expected only the failed route to be probed")
	}
}

func TestURLTestDialRetriesOnlyVerifiedVPN(t *testing.T) {
	first := selectionTestOutbound{tag: "first", kind: "vless", hop: "a"}
	second := selectionTestOutbound{tag: "second", kind: "vless", hop: "a"}
	third := selectionTestOutbound{tag: "third", kind: "vless", hop: "b"}
	history := urltest.NewHistoryStorage()
	group := &URLTestGroup{
		outbounds: []adapter.Outbound{first, second, third}, history: history,
		interruptGroup: interrupt.NewGroup(),
	}
	firstErr := io.EOF
	check := func(ctx context.Context, want string) {
		t.Helper()
		var calls string
		_, err := dialWithReserve(ctx, group, first, "tcp", func(target adapter.Outbound) (string, error) {
			calls += target.Tag()
			if target.Tag() == first.Tag() {
				return "", firstErr
			}
			return "", io.EOF
		})
		if calls != want || err != io.EOF {
			t.Fatalf("dial attempts %q, want %q, error %v", calls, want, err)
		}
	}
	check(context.Background(), "first")
	history.StoreURLTestHistory(second.Tag(), &adapter.URLTestHistory{Delay: 10})
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	check(cancelled, "first")
	group.outbounds[1] = selectionTestOutbound{tag: "second", kind: "direct"}
	check(context.Background(), "first")
	group.outbounds[1] = second
	group.selection.Store(urlTestSelection{tcp: first})
	history.StoreURLTestHistory(third.Tag(), &adapter.URLTestHistory{Delay: 100})
	check(context.Background(), "firstsecond")
	history.StoreURLTestHistory(second.Tag(), &adapter.URLTestHistory{Delay: 10})
	firstErr = &dialer.DetourError{Tag: "a", Err: io.EOF}
	check(context.Background(), "firstthird")
}

func TestURLTestFailureDoesNotReplaceHealthyOutbound(t *testing.T) {
	healthy := selectionTestOutbound{tag: "healthy-path"}
	failed := selectionTestOutbound{tag: "failed-path"}
	history := urltest.NewHistoryStorage()
	group := &URLTestGroup{
		outbounds: []adapter.Outbound{healthy, failed}, history: history, tolerance: 50,
	}
	fallback, live := group.Select("tcp")
	if live || fallback == nil || fallback.Tag() != healthy.Tag() {
		t.Fatal("cold group did not provide its TCP fallback")
	}
	if current := (&URLTest{group: group}).Now(); current != fallback.Tag() {
		t.Fatal("cold current tag did not match the TCP dial fallback")
	}
	if selection := group.selection.Load(); selection.tcp != nil || selection.udp != nil ||
		history.LoadURLTestHistory(healthy.Tag()) != nil {
		t.Fatal("reading the cold current tag published selection or probe history")
	}
	history.StoreURLTestHistory(healthy.Tag(), &adapter.URLTestHistory{Delay: 100})
	history.DeleteURLTestHistory(failed.Tag())
	group.selection.Store(urlTestSelection{tcp: healthy})
	assertHealthy := func() {
		t.Helper()
		selected, live := group.Select("tcp")
		if !live || selected == nil || selected.Tag() != healthy.Tag() {
			t.Fatal("failed probe displaced the healthy outbound")
		}
	}
	assertHealthy()
	group.selection.Store(urlTestSelection{tcp: failed})
	assertHealthy()
}

func TestURLTestPreferredDirectSurvivesFasterBridgeAndRecovers(t *testing.T) {
	direct := selectionTestOutbound{tag: "direct-path"}
	directAlt := selectionTestOutbound{tag: "direct-alternate"}
	bridge := selectionTestOutbound{tag: "bridge-path"}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory(direct.Tag(), &adapter.URLTestHistory{Delay: 300})
	history.StoreURLTestHistory(directAlt.Tag(), &adapter.URLTestHistory{Delay: 270})
	history.StoreURLTestHistory(bridge.Tag(), &adapter.URLTestHistory{Delay: 100})
	group := &URLTestGroup{
		outbounds: []adapter.Outbound{bridge, direct, directAlt}, history: history, tolerance: 50,
		interruptGroup: interrupt.NewGroup(),
	}
	group.selection.Store(urlTestSelection{tcp: bridge})
	if selected, live := group.Select("tcp"); !live || selected.Tag() != bridge.Tag() {
		t.Fatal("unannotated group lost its latency selection")
	}
	group.preferredTags = []string{direct.Tag(), directAlt.Tag()}
	assertSelected := func(expected string) {
		t.Helper()
		selected, live := group.Select("tcp")
		if !live || selected == nil || selected.Tag() != expected {
			t.Fatalf("wrong live tier selection, expected %s", expected)
		}
		group.selection.Store(urlTestSelection{tcp: selected})
	}
	assertSelected(direct.Tag())
	// The slightly faster direct sibling stays within the existing hysteresis.
	assertSelected(direct.Tag())
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	group.dialFailed(canceled, direct.Tag(), io.EOF)
	assertPublished := func(tag string) {
		t.Helper()
		if got := group.selection.Load().tcp.Tag(); got != tag {
			t.Fatalf("published selection: got %s, want %s", got, tag)
		}
	}
	assertPublished(direct.Tag())
	group.dialFailed(context.Background(), direct.Tag(), io.EOF)
	assertPublished(directAlt.Tag())
	group.dialFailed(context.Background(), directAlt.Tag(), io.EOF)
	assertPublished(bridge.Tag())
	history.StoreURLTestHistory(direct.Tag(), &adapter.URLTestHistory{Delay: 300})
	assertSelected(direct.Tag())
}

type bridgeTestRoots struct {
	adapter.CertificateStore
	roots *x509.CertPool
}

func (s bridgeTestRoots) Pool() *x509.CertPool { return s.roots }

type bridgeTestPath struct {
	selectionTestOutbound
	address string
}

func (o bridgeTestPath) Network() []string { return []string{"tcp", "udp"} }

func (o bridgeTestPath) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if dest.Fqdn == "sequoia.portal-privacy.online" {
		// Hold this vote open so both the complete and truncated fixtures
		// require two distinct transfers to decide the result.
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if dest.Fqdn != "api.pokrov.space" && dest.Fqdn != "birch.portal-privacy.online" {
		return nil, io.EOF
	}
	return (&net.Dialer{}).DialContext(ctx, network, o.address)
}

func TestURLTestBridgeReturnRequiresTransfer(t *testing.T) {
	pair, err := boxTLS.GenerateKeyPair(nil, nil, nil, "api.pokrov.space")
	if err != nil {
		t.Fatal(err)
	}
	other, err := boxTLS.GenerateKeyPair(nil, nil, nil, "birch.portal-privacy.online")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(other.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	var complete, changeNetwork atomic.Bool
	g := &URLTestGroup{}
	var payloads atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Pokrov-Egress-Probe", urltest.ProtectedProbeMarker)
		if r.URL.Path == "/api/public/authenticated-egress-probe" || r.URL.Path == "/.well-known/pokrov/egress-probe" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet || (r.URL.Path != "/api/public/egress-probe-64k" && r.URL.Path != "/.well-known/pokrov/egress-probe-64k.bin") {
			t.Error("unexpected probe")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		payloads.Add(1)
		w.Header().Set("Content-Length", "65536")
		if complete.Load() {
			if changeNetwork.Swap(false) {
				g.networkEpoch.Add(1)
			}
			_, _ = w.Write(make([]byte, urltest.ProtectedPayloadBytes))
		} else {
			_, _ = w.Write([]byte("truncated"))
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{*pair, *other}}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	roots.AddCert(cert)
	ctx := service.ContextWith[adapter.CertificateStore](t.Context(), bridgeTestRoots{roots: roots})
	direct := bridgeTestPath{selectionTestOutbound{tag: "direct-path", kind: "vless"}, server.Listener.Addr().String()}
	bridge := bridgeTestPath{selectionTestOutbound{tag: "bridge-path", kind: "vless", hop: "via"}, direct.address}
	g.ctx, g.logger, g.history = ctx, log.NewNOPFactory().Logger(), urltest.NewHistoryStorage()
	g.outbounds, g.preferredTags = []adapter.Outbound{direct, bridge}, []string{bridge.Tag()}
	g.link, g.interval, g.interruptGroup = urltest.ProtectedProbeURL, time.Minute, interrupt.NewGroup()
	check := func(want bridgeTestPath, count int32) {
		t.Helper()
		g.CheckOutbounds(ctx, true)
		published := g.selection.Load()
		if published.tcp != want || published.udp != want || payloads.Load() != count*2 {
			t.Fatalf("TCP %s, UDP %s, payloads %d; expected %s and %d", published.tcp.Tag(), published.udp.Tag(), payloads.Load(), want.Tag(), count*2)
		}
	}
	// The app started on its tested direct path after the preferred bridge failed.
	check(direct, 1)
	g.performUpdateCheck()
	if next, _ := g.Select("tcp"); next != direct {
		t.Fatal("short probe history bypassed the failed transfer")
	}
	complete.Store(true)
	changeNetwork.Store(true)
	check(direct, 2)
	check(bridge, 3)
	check(bridge, 3)
	g.dialFailed(ctx, bridge.Tag(), io.EOF)
	complete.Store(false)
	check(direct, 4)
	g.dialFailed(ctx, direct.Tag(), io.EOF)
	if got := g.selection.Load(); got.tcp != bridge || got.udp != bridge {
		t.Fatal("dead reserve prevented normal failover")
	}
}

func TestURLTestBridgeReturnScope(t *testing.T) {
	direct := selectionTestOutbound{tag: "direct-path", kind: "vless"}
	bridge := selectionTestOutbound{tag: "bridge-path", kind: "vless", hop: "via"}
	g := &URLTestGroup{
		history: urltest.NewHistoryStorage(), preferredTags: []string{bridge.Tag()},
		outbounds: []adapter.Outbound{bridge, direct},
	}
	for _, path := range g.outbounds {
		g.history.StoreURLTestHistory(path.Tag(), &adapter.URLTestHistory{Time: time.Now(), Delay: 10})
	}
	if next, _ := g.Select("tcp"); next != bridge {
		t.Fatal("app-selected bridge lost its initial priority")
	}
	g.selection.Store(urlTestSelection{tcp: direct})
	g.link = "https://example.test/"
	if next, _ := g.Select("tcp"); next != bridge {
		t.Fatal("overrode a third-party probe")
	}
	g.link = urltest.ProtectedReserveProbeURL
	if next, _ := g.Select("tcp"); next != direct {
		t.Fatal("owned reserve HEAD replaced a working direct path")
	}
}

func TestURLTestPublishesSelectionDuringConcurrentReads(t *testing.T) {
	first := selectionTestOutbound{tag: "first-path"}
	second := selectionTestOutbound{tag: "second-path"}
	history := urltest.NewHistoryStorage()
	group := &URLTestGroup{
		outbounds: []adapter.Outbound{first, second}, history: history, tolerance: 50,
		interruptGroup: interrupt.NewGroup(),
	}
	current := &URLTest{group: group}
	history.StoreURLTestHistory(first.Tag(), &adapter.URLTestHistory{Delay: 10})
	group.performUpdateCheck()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for range 32 {
			history.DeleteURLTestHistory(first.Tag())
			history.StoreURLTestHistory(second.Tag(), &adapter.URLTestHistory{Delay: 10})
			group.performUpdateCheck()
			history.DeleteURLTestHistory(second.Tag())
			history.StoreURLTestHistory(first.Tag(), &adapter.URLTestHistory{Delay: 10})
			group.performUpdateCheck()
		}
	}()
	for range 64 {
		if tag := current.Now(); tag != first.Tag() && tag != second.Tag() {
			t.Errorf("current outbound has an unexpected tag %q", tag)
		}
		group.Select("tcp")
	}
	<-finished
	if tag := current.Now(); tag != first.Tag() {
		t.Fatalf("final outbound is %q, want %q", tag, first.Tag())
	}
}

func TestTransferChoiceRespectsPriorityAndRecovery(t *testing.T) {
	h := urltest.NewHistoryStorage()
	a := selectionTestOutbound{tag: "a"}
	b := selectionTestOutbound{tag: "b"}
	c := selectionTestOutbound{tag: "c"}
	d := selectionTestOutbound{tag: "d"}
	group := &URLTestGroup{history: h, outbounds: []adapter.Outbound{a, b, c, d}, interval: time.Minute, lastFull: time.Now(), preferredTags: []string{"a", "b"}}
	for name, delay := range map[string]uint16{"a": 100, "b": 120, "c": 10, "d": 20} {
		h.StoreURLTestHistory(name, &adapter.URLTestHistory{Time: time.Now(), Delay: delay})
	}
	group.transfer.Store(&transferChoice{faster: b, slower: "a", gain: 200, at: time.Now()})
	if got, _ := group.Select("tcp"); got.Tag() != "b" {
		t.Fatal("failed to choose faster preferred route")
	}
	if kept := group.probeMembers(false); len(kept) != 3 || kept[2].Tag() != "c" {
		t.Fatal("wrong standby set")
	}
	group.networkEpoch.Add(1)
	if got, _ := group.Select("tcp"); got.Tag() != "a" {
		t.Fatal("carried transfer result across networks")
	}
	h.DeleteURLTestHistory("b")
	if len(group.probeMembers(false)) != 4 {
		t.Fatal("failed candidate parked")
	}
}
