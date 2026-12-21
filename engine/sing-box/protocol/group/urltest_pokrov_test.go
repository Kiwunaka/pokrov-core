package group

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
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
