package group

import (
	"context"
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
)

type transferChoice struct {
	faster adapter.Outbound
	slower string
	gain   uint16
	at     time.Time
	epoch  uint64
}

type rankedMember struct {
	member    adapter.Outbound
	preferred bool
	delay     int
}

// An app that started on the direct VLESS exit puts it first but retains the
// failed bridge as the preferred member. Shared HEAD history alone must not
// displace that working path. Keep normal failover if the reserve itself fails.
func (g *URLTestGroup) returningBridge(network string) adapter.Outbound {
	if len(g.preferredTags) != 1 || len(g.outbounds) < 2 {
		return nil
	}
	switch g.probeURL() {
	case "", urltest.ProtectedProbeURL, urltest.ProtectedReserveProbeURL:
	default:
		return nil
	}
	selected := g.selection.Load()
	current := selected.tcp
	if network == "udp" {
		current = selected.udp
	}
	if current == nil {
		current = g.outbounds[0]
	}
	if current.Tag() == g.preferredTags[0] || current.Type() != C.TypeVLESS || !common.Contains(current.Network(), network) {
		return nil
	}
	if h := g.history.LoadURLTestHistory(current.Tag()); h != nil && h.Delay == 65535 {
		return nil
	}
	for _, path := range g.outbounds {
		if path.Tag() != g.preferredTags[0] || path.Type() != C.TypeVLESS ||
			!common.Contains(path.Network(), "tcp") || !common.Contains(path.Network(), network) {
			continue
		}
		if hops := path.Dependencies(); len(hops) == 1 && hops[0] != "" {
			return path
		}
	}
	return nil
}

func (g *URLTestGroup) checkBridgeReturn(ctx context.Context, epoch uint64, result map[string]uint16) {
	bridge := g.returningBridge("tcp")
	if bridge == nil {
		bridge = g.returningBridge("udp")
	}
	if bridge == nil {
		return
	}
	if _, tested := result[bridge.Tag()]; !tested || epoch != g.networkEpoch.Load() || ctx.Err() != nil {
		return
	}
	h := g.history.LoadURLTestHistory(bridge.Tag())
	if h == nil || h.Delay == 65535 {
		return
	}
	probe, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if _, err := urltest.ProtectedURLTest(probe, bridge, nil); err != nil {
		return
	}
	// A dial failure, a different network or a newer probe invalidates this result.
	g.updateAccess.Lock()
	defer g.updateAccess.Unlock()
	if epoch == g.networkEpoch.Load() && probe.Err() == nil && g.ctx.Err() == nil &&
		g.history.LoadURLTestHistory(bridge.Tag()) == h {
		g.updateSelectionLocked(bridge.Tag())
	}
}

// Limit active probes only for flat POKROV groups. Never test direct or
// nested routes against the private tunnel proof endpoint.
func (g *URLTestGroup) rankedMembers() []rankedMember {
	if g.link != "" && g.link != urltest.ProtectedProbeURL {
		return nil
	}
	var ranked []rankedMember
	for _, o := range g.outbounds {
		if _, nested := o.(adapter.OutboundGroup); nested || o.Type() == C.TypeDirect || o.Type() == C.TypeBlock || o.Type() == C.TypeDNS || !common.Contains(o.Network(), "tcp") {
			return nil
		}
		h := g.history.LoadURLTestHistory(o.Tag())
		if h != nil && h.Delay > 0 && h.Delay != 65535 && time.Since(h.Time) < 2*g.interval {
			ranked = append(ranked, rankedMember{o, common.Contains(g.preferredTags, o.Tag()), int(h.Delay)})
		}
	}
	slices.SortStableFunc(ranked, func(a, b rankedMember) int {
		if a.preferred != b.preferred {
			if a.preferred {
				return -1
			}
			return 1
		}
		return a.delay - b.delay
	})
	return ranked
}

func (g *URLTestGroup) probeMembers(force bool) []adapter.Outbound {
	if len(g.outbounds) <= 3 {
		return g.outbounds
	}
	if force || time.Since(g.lastFull) >= time.Hour {
		g.lastFull = time.Now()
		return g.outbounds
	}
	ranked := g.rankedMembers()
	if len(ranked) < 3 {
		return g.outbounds
	}
	selected := g.selection.Load()
	kept := []adapter.Outbound{ranked[0].member, ranked[1].member, ranked[2].member}
	for _, active := range []adapter.Outbound{selected.tcp, selected.udp} {
		if active != nil && !slices.ContainsFunc(kept, func(o adapter.Outbound) bool { return o.Tag() == active.Tag() }) {
			kept = append(kept, active)
		}
	}
	// Retest failures on the next tick, even when the remaining routes are healthy.
	for _, o := range g.outbounds {
		if h := g.history.LoadURLTestHistory(o.Tag()); h == nil || h.Delay == 65535 {
			kept = append(kept, o)
		}
	}
	return kept
}

// Compare completed transfers, not unverified throughput estimates. These
// probes run only on an active group's timer, never on the startup path.
func (g *URLTestGroup) compareTransfers() {
	if time.Since(g.lastTransfer) < 15*time.Minute || g.pause.IsPaused() || g.checking.Load() || g.refresh.Load() || g.ctx.Err() != nil {
		return
	}
	epoch := g.networkEpoch.Load()
	ranked := g.rankedMembers()
	if len(ranked) < 2 || ranked[0].preferred != ranked[1].preferred {
		return
	}
	g.lastTransfer = time.Now()
	ctx, cancel := context.WithTimeout(g.ctx, 8*time.Second)
	defer cancel()
	a, b := ranked[0].member, ranked[1].member
	first, err := urltest.ProtectedURLTest(ctx, a, nil)
	if err != nil || g.pause.IsPaused() || epoch != g.networkEpoch.Load() {
		return
	}
	second, err := urltest.ProtectedURLTest(ctx, b, nil)
	if err != nil || ctx.Err() != nil || epoch != g.networkEpoch.Load() {
		return
	}
	if second < first {
		a, b = b, a
		first, second = second, first
	}
	if second-first > g.tolerance {
		g.transfer.Store(&transferChoice{a, b.Tag(), second - first, time.Now(), epoch})
	} else {
		g.transfer.Store(nil)
	}
	g.performUpdateCheck()
}
