package group

import (
	"context"
	"errors"
	"maps"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/batch"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func RegisterURLTest(registry *outbound.Registry) {
	outbound.Register[option.URLTestOutboundOptions](registry, C.TypeURLTest, NewURLTest)
}

var (
	_ adapter.OutboundGroup           = (*URLTest)(nil)
	_ adapter.InterfaceUpdateListener = (*URLTest)(nil)
)

type URLTest struct {
	outbound.Adapter
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	connection                   adapter.ConnectionManager
	logger                       log.ContextLogger
	tags                         []string
	preferredTags                []string
	link                         string
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	group                        *URLTestGroup
	checkAccess                  sync.Mutex
	interruptExternalConnections bool
}

func NewURLTest(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.URLTestOutboundOptions) (adapter.Outbound, error) {
	outbound := &URLTest{
		Adapter:                      outbound.NewAdapter(C.TypeURLTest, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		connection:                   service.FromContext[adapter.ConnectionManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		preferredTags:                options.PreferredOutbounds,
		link:                         options.URL,
		interval:                     time.Duration(options.Interval),
		tolerance:                    options.Tolerance,
		idleTimeout:                  time.Duration(options.IdleTimeout),
		interruptExternalConnections: options.InterruptExistConnections,
	}
	if len(outbound.tags) == 0 {
		return nil, E.New("missing tags")
	}
	for _, preferred := range outbound.preferredTags {
		if !common.Contains(outbound.tags, preferred) {
			return nil, E.New("preferred outbound is not a group member")
		}
	}
	return outbound, nil
}

func (s *URLTest) Start() error {
	outbounds := make([]adapter.Outbound, 0, len(s.tags))
	for i, tag := range s.tags {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		outbounds = append(outbounds, detour)
	}
	group, err := NewURLTestGroup(s.ctx, s.outbound, s.logger, outbounds, s.link, s.interval, s.tolerance, s.idleTimeout, s.interruptExternalConnections)
	if err != nil {
		return err
	}
	group.preferredTags = s.preferredTags
	s.group = group
	return nil
}

func (s *URLTest) PostStart() error {
	s.group.PostStart()
	return nil
}

func (s *URLTest) Close() error {
	return common.Close(
		common.PtrOrNil(s.group),
	)
}

func (s *URLTest) Now() string {
	selected := s.group.selection.Load()
	if selected.tcp != nil {
		return selected.tcp.Tag()
	} else if selected.udp != nil {
		return selected.udp.Tag()
	}
	if outbound, _ := s.group.Select(N.NetworkTCP); outbound != nil {
		return outbound.Tag()
	}
	return ""
}

func (s *URLTest) All() []string {
	return s.tags
}

func (s *URLTest) URLTest(ctx context.Context) (map[string]uint16, error) {
	return s.group.URLTest(ctx)
}

func (s *URLTest) CheckOutbounds() {
	s.group.CheckOutbounds(s.ctx, true)
}

func (s *URLTest) PerformUpdateCheck() {
	s.group.performUpdateCheck()
}

func (g *URLTestGroup) probeURL() string {
	if override := g.probeOverride.Load(); override != nil {
		return *override
	}
	return g.link
}

func (s *URLTest) UpdateProbeURL(link string) {
	s.group.probeOverride.Store(&link)
	s.InterfaceUpdated(s.group.ctx)
}

func (s *URLTest) InterfaceUpdated(ctx context.Context) {
	group := s.group
	if group == nil {
		return
	}
	group.networkEpoch.Add(1)
	group.transfer.Store(nil)
	group.refresh.Store(true)
	if group.pause.IsDevicePaused() || group.pause.IsNetworkPaused() {
		return
	}
	go func() {
		s.checkAccess.Lock()
		defer s.checkAccess.Unlock()
		if ctx.Err() != nil {
			return
		}
		group.CheckOutbounds(group.ctx, true)
	}()
}

func (s *URLTest) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.group.Touch()
	selected := s.group.selection.Load()
	var outbound adapter.Outbound
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		outbound = selected.tcp
	case N.NetworkUDP:
		outbound = selected.udp
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	if outbound == nil {
		outbound, _ = s.group.Select(network)
	}
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	conn, err := dialWithReserve(ctx, s.group, outbound, N.NetworkName(network), func(target adapter.Outbound) (net.Conn, error) {
		return target.DialContext(ctx, network, destination)
	})
	if err == nil {
		return s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	s.logger.ErrorContext(ctx, err)
	return nil, err
}

func (s *URLTest) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.group.Touch()
	outbound := s.group.selection.Load().udp
	if outbound == nil {
		outbound, _ = s.group.Select(N.NetworkUDP)
	}
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	conn, err := dialWithReserve(ctx, s.group, outbound, N.NetworkUDP, func(target adapter.Outbound) (net.PacketConn, error) {
		return target.ListenPacket(ctx, destination)
	})
	if err == nil {
		return s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	s.logger.ErrorContext(ctx, err)
	return nil, err
}

// Retry only connection setup, before the caller can send any payload.
func dialWithReserve[T any](ctx context.Context, g *URLTestGroup, first adapter.Outbound, network string, dial func(adapter.Outbound) (T, error)) (T, error) {
	tag := RealTag(g.outbound, first)
	conn, err := dial(first)
	if err == nil || ctx.Err() != nil {
		return conn, err
	}
	g.dialFailed(ctx, tag, err)
	if first.Type() != C.TypeVLESS {
		return conn, err
	}
	reserve, verified := g.Select(network)
	if !verified || reserve.Type() != C.TypeVLESS || reserve.Tag() == tag || ctx.Err() != nil {
		return conn, err
	}
	conn, err = dial(reserve)
	if err != nil {
		g.dialFailed(ctx, reserve.Tag(), err)
	}
	return conn, err
}

func (g *URLTestGroup) dialFailed(ctx context.Context, tag string, err error) {
	if ctx.Err() != nil {
		return
	}
	g.transfer.Store(nil)
	g.history.DeleteURLTestHistory(tag)
	var hop *dialer.DetourError
	if errors.As(err, &hop) {
		for _, member := range g.outbounds {
			if member.Tag() != tag && member.Type() == C.TypeVLESS && common.Contains(member.Dependencies(), hop.Tag) {
				g.history.DeleteURLTestHistory(member.Tag())
			}
		}
	}
	// Move new flows to an already verified alternative before the next probe.
	g.performUpdateCheck()
}

func (s *URLTest) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx)
	s.connection.NewConnection(ctx, s, conn, metadata, onClose)
}

func (s *URLTest) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx)
	s.connection.NewPacketConnection(ctx, s, conn, metadata, onClose)
}

type urlTestSelection struct {
	tcp, udp adapter.Outbound
}

type URLTestGroup struct {
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	pause                        pause.Manager
	pauseCallback                *list.Element[pause.Callback]
	logger                       log.Logger
	outbounds                    []adapter.Outbound
	preferredTags                []string
	link                         string
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	history                      *urltest.HistoryStorage
	checking                     atomic.Bool
	cancel                       context.CancelFunc
	refresh                      atomic.Bool
	networkEpoch                 atomic.Uint64
	probeOverride                atomic.Pointer[string]
	lastFull                     time.Time
	lastTransfer                 time.Time
	transfer                     atomic.Pointer[transferChoice]
	selection                    common.TypedValue[urlTestSelection]
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
	access                       sync.Mutex
	updateAccess                 sync.Mutex
	ticker                       *time.Ticker
	close                        chan struct{}
	started                      bool
	lastActive                   common.TypedValue[time.Time]
}

func NewURLTestGroup(ctx context.Context, outboundManager adapter.OutboundManager, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, tolerance uint16, idleTimeout time.Duration, interruptExternalConnections bool) (*URLTestGroup, error) {
	if interval == 0 {
		interval = C.DefaultURLTestInterval
	}
	if tolerance == 0 {
		tolerance = 50
	}
	if idleTimeout == 0 {
		idleTimeout = C.DefaultURLTestIdleTimeout
	}
	if interval > idleTimeout {
		return nil, E.New("interval must be less or equal than idle_timeout")
	}
	history := service.PtrFromContext[urltest.HistoryStorage](ctx)
	if history == nil {
		return nil, E.New("missing URL test history storage")
	}
	ctx, cancel := context.WithCancel(ctx)
	return &URLTestGroup{
		cancel:                       cancel,
		ctx:                          ctx,
		outbound:                     outboundManager,
		logger:                       logger,
		outbounds:                    outbounds,
		link:                         link,
		interval:                     interval,
		tolerance:                    tolerance,
		idleTimeout:                  idleTimeout,
		history:                      history,
		close:                        make(chan struct{}),
		pause:                        service.FromContext[pause.Manager](ctx),
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: interruptExternalConnections,
	}, nil
}

func (g *URLTestGroup) PostStart() {
	g.access.Lock()
	defer g.access.Unlock()
	g.started = true
	g.lastActive.Store(time.Now())
	go g.CheckOutbounds(g.ctx, false)
}

func (g *URLTestGroup) Touch() {
	g.access.Lock()
	defer g.access.Unlock()
	if !g.started {
		return
	}
	if g.ticker != nil {
		g.lastActive.Store(time.Now())
		return
	}
	ticker := time.NewTicker(g.interval)
	g.ticker = ticker
	g.pauseCallback = pause.RegisterTicker(g.pause, ticker, g.interval, func() {
		go func() {
			if g.refresh.Load() && !g.pause.IsPaused() && g.ctx.Err() == nil {
				g.CheckOutbounds(g.ctx, true)
			}
		}()
	})
	go g.loopCheck(ticker, g.close)
}

func (g *URLTestGroup) Close() error {
	g.access.Lock()
	defer g.access.Unlock()
	g.started = false
	if g.cancel != nil {
		g.cancel()
	}
	if g.ticker == nil {
		return nil
	}
	g.ticker.Stop()
	g.ticker = nil
	g.pause.UnregisterCallback(g.pauseCallback)
	g.pauseCallback = nil
	close(g.close)
	return nil
}

func (g *URLTestGroup) freshHistory(tag string) *adapter.URLTestHistory {
	h := g.history.LoadURLTestHistory(tag)
	if h != nil && len(g.outbounds) > 3 && g.interval > 0 && (g.link == "" || g.link == urltest.ProtectedProbeURL) && !h.Time.IsZero() && time.Since(h.Time) > 2*g.interval {
		return nil
	}
	return h
}

func (g *URLTestGroup) Select(network string) (adapter.Outbound, bool) {
	return g.selectOutbound(network, "")
}

func (g *URLTestGroup) selectOutbound(network, verifiedBridge string) (adapter.Outbound, bool) {
	var minDelay uint16
	var minOutbound adapter.Outbound
	withheld := g.returningBridge(network)
	if withheld != nil && withheld.Tag() == verifiedBridge {
		withheld = nil
	}
	preferredAvailable := false
	for _, detour := range g.outbounds {
		if withheld != nil || !common.Contains(g.preferredTags, detour.Tag()) || !common.Contains(detour.Network(), network) {
			continue
		}
		if history := g.freshHistory(RealTag(g.outbound, detour)); history != nil && history.Delay != 65535 {
			preferredAvailable = true
			break
		}
	}
	selected := g.selection.Load()
	var current adapter.Outbound
	switch network {
	case N.NetworkTCP:
		current = selected.tcp
	case N.NetworkUDP:
		current = selected.udp
	}
	if current != nil {
		if history := g.freshHistory(RealTag(g.outbound, current)); history != nil && history.Delay != 65535 {
			minOutbound = current
			minDelay = history.Delay
		}
	}
	if preferredAvailable && minOutbound != nil && !common.Contains(g.preferredTags, minOutbound.Tag()) {
		minOutbound = nil
		minDelay = 0
	}
	for _, detour := range g.outbounds {
		if (withheld != nil && detour.Tag() == withheld.Tag()) || !common.Contains(detour.Network(), network) {
			continue
		}
		if preferredAvailable && !common.Contains(g.preferredTags, detour.Tag()) {
			continue
		}
		history := g.freshHistory(RealTag(g.outbound, detour))
		if history == nil || history.Delay == 65535 {
			continue
		}
		if minDelay == 0 || uint32(minDelay) > uint32(history.Delay)+uint32(g.tolerance) {
			minDelay = history.Delay
			minOutbound = detour
		}
	}
	if minOutbound == nil {
		for _, detour := range g.outbounds {
			if !common.Contains(detour.Network(), network) {
				continue
			}
			return detour, false
		}
		return nil, false
	}
	if network == N.NetworkTCP {
		if choice := g.transfer.Load(); choice != nil && choice.epoch == g.networkEpoch.Load() && time.Since(choice.at) < 15*time.Minute && minOutbound.Tag() == choice.slower {
			if h := g.freshHistory(choice.faster.Tag()); h != nil && h.Delay != 65535 && uint32(h.Delay) < uint32(minDelay)+uint32(choice.gain) {
				return choice.faster, true
			}
		}
	}
	return minOutbound, true
}

func (g *URLTestGroup) loopCheck(ticker *time.Ticker, closeChan <-chan struct{}) {
	if !g.pause.IsPaused() && (g.refresh.Load() || time.Since(g.lastActive.Load()) > g.interval) {
		g.lastActive.Store(time.Now())
		g.CheckOutbounds(g.ctx, false)
	}
	for {
		select {
		case <-closeChan:
			return
		case <-ticker.C:
		}
		if time.Since(g.lastActive.Load()) > g.idleTimeout {
			g.access.Lock()
			if g.ticker == ticker {
				g.ticker.Stop()
				g.ticker = nil
				g.pause.UnregisterCallback(g.pauseCallback)
				g.pauseCallback = nil
			}
			g.access.Unlock()
			return
		}
		g.CheckOutbounds(g.ctx, false)
		g.compareTransfers()
	}
}

func (g *URLTestGroup) CheckOutbounds(ctx context.Context, force bool) {
	_, _ = g.urlTest(ctx, force)
}

func (g *URLTestGroup) URLTest(ctx context.Context) (map[string]uint16, error) {
	return g.urlTest(ctx, true)
}

func (g *URLTestGroup) urlTest(ctx context.Context, force bool) (map[string]uint16, error) {
	if g.checking.Swap(true) {
		return make(map[string]uint16), nil
	}
	defer func() {
		g.checking.Store(false)
		if g.refresh.Load() && g.ctx.Err() == nil && !g.pause.IsPaused() {
			go g.CheckOutbounds(g.ctx, true)
		}
	}()
	force = g.refresh.Swap(false) || force
	epoch := g.networkEpoch.Load()
	members := g.probeMembers(force)
	result := URLTestOutbounds(ctx, g.outbound, g.history, g.logger, members, g.probeURL(), g.interval, force)
	g.performUpdateCheck()
	g.checkBridgeReturn(ctx, epoch, result)
	return result, nil
}

type urlTestResult struct {
	delay uint16
	err   error
}

type urlTestBatch struct {
	ctx      context.Context
	outbound adapter.OutboundManager
	history  *urltest.HistoryStorage
	logger   log.Logger
	batch    *batch.Batch[any]
	checked  map[string]bool
	groups   []adapter.OutboundGroup
	access   sync.Mutex
	result   map[string]uint16
}

func URLTestOutbounds(ctx context.Context, outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, force bool) map[string]uint16 {
	b, _ := batch.New(ctx, batch.WithConcurrencyNum[any](10))
	testBatch := &urlTestBatch{
		ctx:      ctx,
		outbound: outboundManager,
		history:  history,
		logger:   logger,
		batch:    b,
		checked:  make(map[string]bool),
		result:   make(map[string]uint16),
	}
	testBatch.test(outbounds, link, interval, force)
	b.Wait()
	for _, outboundGroup := range testBatch.groups {
		groupHistory := history.LoadURLTestHistory(RealTag(outboundManager, outboundGroup))
		if groupHistory != nil {
			testBatch.result[outboundGroup.Tag()] = groupHistory.Delay
		}
	}
	return testBatch.result
}

func (b *urlTestBatch) test(outbounds []adapter.Outbound, link string, interval time.Duration, force bool) {
	for _, detour := range outbounds {
		tag := detour.Tag()
		if b.checked[tag] {
			continue
		}
		switch nested := detour.(type) {
		case *URLTest:
			b.checked[tag] = true
			b.groups = append(b.groups, nested)
			b.batch.Go(tag, func() (any, error) {
				nestedResult, _ := nested.group.urlTest(b.ctx, force)
				b.access.Lock()
				maps.Copy(b.result, nestedResult)
				b.access.Unlock()
				return nil, nil
			})
		case adapter.OutboundGroup:
			b.checked[tag] = true
			b.groups = append(b.groups, nested)
			b.test(common.FilterNotNil(common.Map(nested.All(), func(it string) adapter.Outbound {
				member, _ := b.outbound.Outbound(it)
				return member
			})), link, interval, force)
		default:
			history := b.history.LoadURLTestHistory(tag)
			// A dial failure between ticks must not suppress the next recovery probe.
			if !force && history != nil && history.Delay != 65535 && time.Since(history.Time) < interval {
				continue
			}
			b.checked[tag] = true
			b.batch.Go(tag, func() (any, error) {
				testCtx, cancel := context.WithTimeout(b.ctx, C.TCPTimeout)
				defer cancel()
				testChan := make(chan urlTestResult, 1)
				go func() {
					delay, testErr := urltest.URLTest(testCtx, link, detour)
					testChan <- urlTestResult{delay, testErr}
				}()
				var testResult urlTestResult
				select {
				case testResult = <-testChan:
				case <-testCtx.Done():
					testResult.err = testCtx.Err()
				}
				if testResult.err != nil {
					if b.ctx.Err() != nil {
						return nil, nil
					}
					b.logger.Debug("outbound ", tag, " unavailable: ", testResult.err)
					b.history.DeleteURLTestHistory(tag)
				} else {
					b.logger.Debug("outbound ", tag, " available: ", testResult.delay, "ms")
					b.history.StoreURLTestHistory(tag, &adapter.URLTestHistory{
						Time:  time.Now(),
						Delay: testResult.delay,
					})
					b.access.Lock()
					b.result[tag] = testResult.delay
					b.access.Unlock()
				}
				return nil, nil
			})
		}
	}
}

func (g *URLTestGroup) performUpdateCheck() {
	g.updateAccess.Lock()
	defer g.updateAccess.Unlock()
	g.updateSelectionLocked("")
}

func (g *URLTestGroup) updateSelectionLocked(verifiedBridge string) {
	selected := g.selection.Load()
	var changed, interruptExisting bool
	if outbound, exists := g.selectOutbound(N.NetworkTCP, verifiedBridge); outbound != nil && (selected.tcp == nil || (exists && outbound != selected.tcp)) {
		changed = true
		interruptExisting = selected.tcp != nil
		selected.tcp = outbound
	}
	if outbound, exists := g.selectOutbound(N.NetworkUDP, verifiedBridge); outbound != nil && (selected.udp == nil || (exists && outbound != selected.udp)) {
		changed = true
		interruptExisting = interruptExisting || selected.udp != nil
		selected.udp = outbound
	}
	if changed {
		g.selection.Store(selected)
	}
	if interruptExisting {
		g.interruptGroup.Interrupt(g.interruptExternalConnections)
	}
}
