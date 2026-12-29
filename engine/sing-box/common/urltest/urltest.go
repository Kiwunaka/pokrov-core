package urltest

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/common/observable"
)

var _ adapter.URLTestHistoryStorage = (*HistoryStorage)(nil)

type ProbeStage uint32

const (
	ProbeStageConnect ProbeStage = iota
	ProbeStageTLS
	ProbeStageResponse
	ProbeStageDNS
	ProbeStageLeaseExpired
)

// ProbeError retains the observed stage without exposing the target or the
// underlying transport message through Error(). errors.Is/As still work.
type ProbeError struct {
	Stage ProbeStage
	Err   error
}

func (e *ProbeError) Error() string {
	switch e.Stage {
	case ProbeStageConnect:
		return "URL probe connection failed"
	case ProbeStageTLS:
		return "URL probe TLS negotiation failed"
	case ProbeStageResponse:
		return "URL probe response failed"
	case ProbeStageDNS:
		return "URL probe DNS resolution failed"
	case ProbeStageLeaseExpired:
		return "Smart Access lease expired"
	default:
		return "URL probe failed"
	}
}

func (e *ProbeError) Unwrap() error { return e.Err }

// ObservedFailure returns only facts carried by typed errors and probe stages.
// An unqualified timeout contains no evidence of transport or filtering cause.
func ObservedFailure(err error) string {
	if err == nil || errors.Is(err, context.Canceled) {
		return ""
	}
	var dnsError *net.DNSError
	if errors.As(err, &dnsError) {
		return "dns_lookup"
	}
	var networkError net.Error
	if !errors.Is(err, context.DeadlineExceeded) &&
		!(errors.As(err, &networkError) && networkError.Timeout()) {
		return ""
	}
	var operationError *net.OpError
	if errors.As(err, &operationError) &&
		(operationError.Net == "udp" || operationError.Net == "udp4" || operationError.Net == "udp6") {
		return "udp_timeout"
	}
	var probeError *ProbeError
	if errors.As(err, &probeError) {
		switch probeError.Stage {
		case ProbeStageTLS:
			return "tls_timeout"
		case ProbeStageResponse:
			return "response_timeout"
		}
	}
	return ""
}

type HistoryStorage struct {
	access       sync.RWMutex
	delayHistory map[string]*adapter.URLTestHistory
	updateHook   *observable.Subscriber[struct{}]
	updateHooks  []*observable.Subscriber[struct{}]
}

func NewHistoryStorage() *HistoryStorage {
	return &HistoryStorage{
		delayHistory: make(map[string]*adapter.URLTestHistory),
	}
}

func (s *HistoryStorage) SetHook(hook *observable.Subscriber[struct{}]) {
	s.access.Lock()
	s.updateHook = hook
	s.access.Unlock()
}

func (s *HistoryStorage) LoadURLTestHistory(tag string) *adapter.URLTestHistory {
	if s == nil {
		return nil
	}
	s.access.RLock()
	defer s.access.RUnlock()
	return s.delayHistory[tag]
}

func (s *HistoryStorage) DeleteURLTestHistory(tag string) {
	s.StoreURLTestHistory(tag, &adapter.URLTestHistory{
		Delay: 65535,
		Time:  time.Now(),
	})
	// s.access.Lock()
	// // delete(s.delayHistory, tag)
	// s.access.Unlock()
	// s.notifyUpdated()
}

func (s *HistoryStorage) StoreURLTestHistory(tag string, history *adapter.URLTestHistory) *adapter.URLTestHistory {
	s.access.Lock()
	if history != nil {
		updated := *history
		if old := s.delayHistory[tag]; old != nil {
			updated = *old
			updated.Delay = history.Delay
			updated.Time = history.Time
			if history.IpInfo != nil {
				updated.IpInfo = history.IpInfo
			}
		}
		history = &updated
	}
	// Readers keep this snapshot after unlocking; producers may reuse their input.
	s.delayHistory[tag] = history
	s.access.Unlock()
	s.notifyUpdated()
	return history
}

func (s *HistoryStorage) AddOnlyIpToHistory(tag string, history *adapter.URLTestHistory) {
	s.access.Lock()
	if history != nil {
		updated := *history
		if old := s.delayHistory[tag]; old != nil {
			updated = *old
			updated.IpInfo = history.IpInfo
		}
		history = &updated
	}
	s.delayHistory[tag] = history
	s.access.Unlock()
	s.notifyUpdated()
}

func (s *HistoryStorage) notifyUpdated() {
	s.access.RLock()
	updateHook := s.updateHook
	updateHooks := append([]*observable.Subscriber[struct{}](nil), s.updateHooks...)
	s.access.RUnlock()
	if updateHook != nil {
		updateHook.Emit(struct{}{})
	}
	for _, hook := range updateHooks {
		hook.Emit(struct{}{})
	}
}

func (s *HistoryStorage) Close() error {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHook = nil
	s.updateHooks = nil
	return nil
}

func URLTest(ctx context.Context, link string, detour N.Dialer) (t uint16, err error) {
	if IsOwnedProbe(link) {
		return OwnedURLTest(ctx, detour)
	}
	return singleURLTest(ctx, link, detour)
}

func singleURLTest(ctx context.Context, link string, detour N.Dialer) (t uint16, err error) {
	// The deadline and the stage observation must share one boundary. A caller
	// racing this result with ctx.Done() would discard the TLS/response stage.
	var stage atomic.Uint32
	type result struct {
		delay uint16
		err   error
	}
	done := make(chan result, 1)
	go func() {
		delay, probeErr := urlTest(ctx, link, detour, &stage)
		done <- result{delay, probeErr}
	}()
	select {
	case value := <-done:
		t, err = value.delay, value.err
	case <-ctx.Done():
		err = context.Cause(ctx)
	}
	if err == nil && ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	if err != nil {
		err = &ProbeError{Stage: ProbeStage(stage.Load()), Err: err}
	}
	return
}

func urlTest(ctx context.Context, link string, detour N.Dialer, stage *atomic.Uint32) (t uint16, err error) {
	if detour == nil {
		err = fmt.Errorf("urltest dialer is nil")
		return
	}
	link = resolveURLTestLink(link)
	ownedEgressProbe := IsOwnedProbe(link)
	linkURL, err := url.Parse(link)
	if err != nil {
		return
	}
	hostname := linkURL.Hostname()
	port := linkURL.Port()
	if port == "" {
		switch linkURL.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}

	start := time.Now()
	instance, err := detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
	if err != nil {
		return
	}
	defer instance.Close()
	if N.NeedHandshakeForWrite(instance) {
		start = time.Now()
	}
	req, err := http.NewRequest(http.MethodHead, link, nil)
	if err != nil {
		return
	}
	select {
	case <-ctx.Done():
		err = context.Cause(ctx)
		return
	default:
	}
	stage.Store(uint32(ProbeStageResponse))
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { stage.Store(uint32(ProbeStageTLS)) },
		TLSHandshakeDone: func(_ tls.ConnectionState, handshakeErr error) {
			if handshakeErr == nil {
				stage.Store(uint32(ProbeStageResponse))
			}
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(ctx, trace))
	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return instance, nil
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(ctx),
				RootCAs: adapter.RootPoolFromContext(ctx),
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: C.TCPTimeout,
	}
	defer client.CloseIdleConnections()
	select {
	case <-ctx.Done():
		err = context.Cause(ctx)
		return
	default:
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	if err = acceptURLTestResponse(resp, ownedEgressProbe); err != nil {
		return
	}

	t = uint16(time.Since(start) / time.Millisecond)

	if IsUnifiedDelayFromContext(ctx) {
		select {
		case <-ctx.Done():
			err = context.Cause(ctx)
			return
		default:
		}
		second := time.Now()
		resp, err = client.Do(req)
		if err != nil {
			return
		}
		if err = acceptURLTestResponse(resp, ownedEgressProbe); err != nil {
			return
		}
		t = uint16(time.Since(second) / time.Millisecond) //to avid timeout in the second call
	}
	return
}

func acceptURLTestResponse(response *http.Response, ownedEgressProbe bool) error {
	defer response.Body.Close()
	if !ownedEgressProbe && (response.StatusCode < 200 || response.StatusCode >= 300) {
		return fmt.Errorf("URL probe HTTP status %d", response.StatusCode)
	}
	if ownedEgressProbe && (response.StatusCode != http.StatusNoContent ||
		response.Header.Get("X-Pokrov-Egress-Probe") != ProtectedProbeMarker) {
		return errOwnedProbeResponseInvalid
	}
	return nil
}

const defaultURLTestLink = "https://api.pokrov.space/api/public/authenticated-egress-probe"

func resolveURLTestLink(link string) string {
	if link != "" {
		return link
	}
	return defaultURLTestLink
}

func (s *HistoryStorage) AddUpdateHook(hook *observable.Subscriber[struct{}]) {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = append(s.updateHooks, hook)
}
func (s *HistoryStorage) NotifyUpdated() { s.notifyUpdated() }
