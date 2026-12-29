package hcore

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"sync"
	"time"

	coreconfig "github.com/Kiwunaka/POKROV-core/v2/config"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
	SJSON "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
)

const (
	candidateProbeURL     = urltest.ProtectedProbeURL
	candidatePayloadURL   = urltest.ProtectedPayloadURL
	candidateProbeMarker  = urltest.ProtectedProbeMarker
	candidatePayloadBytes = urltest.ProtectedPayloadBytes
)

type candidateProbeTarget struct {
	host, probeURL, payloadURL string
}

type CandidateProbeError struct {
	urltest.ProbeFailure
	PrimaryError *urltest.ProbeFailure `json:"primary_error,omitempty"`
	AWG          map[string]any        `json:"awg,omitempty"`
}

type CandidateProbeResult struct {
	Success               bool                        `json:"success"`
	FailureKind           string                      `json:"failure_kind"`
	ProbeError            *CandidateProbeError        `json:"probe_error,omitempty"`
	HTTP64KFailure        string                      `json:"http_64k_failure,omitempty"`
	HTTP64KObservation    *urltest.HTTP64KObservation `json:"http_64k_observation,omitempty"`
	DurationMS            int64                       `json:"duration_ms"`
	UDPStatus             string                      `json:"udp_status,omitempty"`
	Stage                 string                      `json:"stage,omitempty"`
	StageStartedMS        int64                       `json:"stage_started_ms"`
	ParseDurationMS       int64                       `json:"parse_duration_ms"`
	CreateDurationMS      int64                       `json:"create_duration_ms"`
	CertificateDurationMS int64                       `json:"certificate_duration_ms"`
}

func (r CandidateProbeResult) JSON() string {
	value, _ := json.Marshal(r)
	return string(value)
}

type candidateProbeCall struct {
	cancel context.CancelFunc
}

var candidateProbes = struct {
	sync.Mutex
	calls map[string]*candidateProbeCall
}{calls: make(map[string]*candidateProbeCall)}
var candidateProbeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// CancelCandidateProbe signals cancellation without waiting for transport Close.
// ProbeCandidate still joins its sockets and instance before returning. The host's
// interruption callback covers cancellation before registration.
func CancelCandidateProbe(id string) {
	candidateProbes.Lock()
	call := candidateProbes.calls[id]
	candidateProbes.Unlock()
	if call != nil {
		call.cancel()
	}
}

// ProbeCandidate never touches the active Core, TUN, routes, or command server.
// interrupted must be thread-safe and remain callable until this call returns.
// stage, when supplied, receives only fixed phase names and runs synchronously.
func ProbeCandidate(config, id string, timeout time.Duration, bindInterface string,
	platform libbox.PlatformInterface, interrupted func() bool, stage ...func(string)) (result CandidateProbeResult) {
	return probeCandidate(libbox.BaseContext(platform), config, id, timeout, bindInterface, platform, interrupted, stage...)
}

func ProbeCandidateWithVkCaptcha(config, id string, timeout time.Duration,
	platform libbox.PlatformInterface, interrupted func() bool, session *libbox.VkCaptchaSession) CandidateProbeResult {
	return probeCandidate(libbox.WithVkCaptcha(libbox.BaseContext(platform), session), config, id, timeout, "", platform, interrupted)
}

func probeCandidate(baseContext context.Context, config, id string, timeout time.Duration, bindInterface string,
	platform libbox.PlatformInterface, interrupted func() bool, stage ...func(string)) (result CandidateProbeResult) {
	started := time.Now()
	finished := false
	var operationError error
	defer func() {
		if !finished {
			result.finish(nil, started, operationError)
		}
	}()
	reportStage := func(name string) {
		result.Stage = name
		result.StageStartedMS = time.Since(started).Milliseconds()
		if len(stage) > 0 && stage[0] != nil {
			stage[0](name)
		}
	}
	result.FailureKind = "invalid_request"
	if !candidateProbeID.MatchString(id) || timeout <= 0 || timeout > 60*time.Second {
		return
	}
	ctx, cancel := context.WithTimeout(baseContext, timeout)
	defer cancel()
	finish := func() {
		if !finished {
			finished = true
			result.finish(ctx, started, operationError)
		}
	}
	if platform != nil {
		ctx = service.ContextWith[adapter.PlatformInterface](ctx, libbox.WrapPlatformInterface(platform))
	}
	call := &candidateProbeCall{cancel: cancel}
	candidateProbes.Lock()
	if candidateProbes.calls[id] != nil {
		candidateProbes.Unlock()
		result.FailureKind = "duplicate_probe"
		return
	}
	candidateProbes.calls[id] = call
	candidateProbes.Unlock()
	defer func() {
		candidateProbes.Lock()
		delete(candidateProbes.calls, id)
		candidateProbes.Unlock()
	}()
	watchDone := make(chan struct{})
	watchStop := make(chan struct{})
	if interrupted != nil && interrupted() {
		cancel()
	}
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-watchStop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if interrupted != nil && interrupted() {
					cancel()
					return
				}
			}
		}
	}()
	defer func() {
		finish()
		close(watchStop)
		<-watchDone
	}()
	if ctx.Err() != nil {
		return
	}
	reportStage("parse_profile")
	parseStarted := time.Now()
	options, target, err := candidateOptions(ctx, config, bindInterface)
	result.ParseDurationMS = time.Since(parseStarted).Milliseconds()
	if err != nil {
		operationError = err
		result.FailureKind = "invalid_profile"
		return
	}
	reportStage("create_instance")
	createStarted := time.Now()
	var certificateDuration time.Duration
	instance, err := box.New(box.Options{Context: ctx, Options: options,
		CertificateStoreDuration: &certificateDuration})
	result.CreateDurationMS = time.Since(createStarted).Milliseconds()
	result.CertificateDurationMS = certificateDuration.Milliseconds()
	if err != nil {
		operationError = err
		result.FailureKind = "invalid_profile"
		return
	}
	var closeOnce sync.Once
	closeInstance := func() { closeOnce.Do(func() { _ = instance.Close() }) }
	var closeDone, closeStop chan struct{}
	var awg interface{ AWGProbeSnapshot() map[string]any }
	defer func() {
		// Freeze the HTTP/setup verdict before any component shutdown consumes the
		// remaining request budget. Close may take longer than that budget.
		finish()
		if closeStop != nil {
			close(closeStop)
			<-closeDone
		}
		closeInstance()
		if awg != nil && result.ProbeError != nil {
			result.ProbeError.AWG = awg.AWGProbeSnapshot()
		}
	}()
	reportStage("start_instance")
	if err = instance.Start(); err != nil {
		operationError = err
		result.FailureKind = "start_failed"
		return
	}
	// Close the isolated transport on cancellation, then join the request below.
	closeDone = make(chan struct{})
	closeStop = make(chan struct{})
	go func() {
		defer close(closeDone)
		select {
		case <-ctx.Done():
			closeInstance()
		case <-closeStop:
		}
	}()
	reportStage("select_outbound")
	selected := candidateProtectedLeaf(target, instance.Outbound().Outbound)
	if selected == nil {
		result.FailureKind = "invalid_profile"
		return
	}
	awg, _ = selected.(interface{ AWGProbeSnapshot() map[string]any })
	var http64kDiagnostic urltest.HTTP64KDiagnostic
	var probeError CandidateProbeError
	result.FailureKind = candidateHTTPProbe(ctx, started, selected.DialContext, reportStage, &http64kDiagnostic, &probeError)
	if probeError.Cause != "" {
		result.ProbeError = &probeError
		// The final stage notification selected this worker after its peers
		// stopped. Retain the actual start of the failed operation.
		result.StageStartedMS = probeError.StageStartedMS
	}
	result.HTTP64KFailure = http64kDiagnostic.Failure
	result.HTTP64KObservation = http64kDiagnostic.Observation
	result.Success = result.FailureKind == ""
	if result.Success {
		result.UDPStatus = candidateUDPStatus(ctx, selected.Network(), http64kDiagnostic.UDPProbeEnabled, selected.DialContext)
	}
	return
}

func (r *CandidateProbeResult) finish(ctx context.Context, started time.Time, operationError error) {
	// A real TLS/HTTP failure remains useful even when cancellation races it.
	// Only cancellation-shaped IO and unfinished setup inherit the caller state.
	if ctx != nil && !r.Success && r.FailureKind != "data_stalled" &&
		(r.FailureKind == "invalid_request" || operationError != nil && errors.Is(operationError, ctx.Err()) ||
			r.ProbeError != nil && (r.ProbeError.Cause == "timeout" ||
				r.ProbeError.Cause == "cancelled" || r.ProbeError.Cause == "closed")) {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			r.FailureKind = "timeout"
		} else if ctx.Err() != nil {
			r.FailureKind = "cancelled"
		}
	}
	if r.FailureKind != "probe_failed" || r.Stage != "http_64k" {
		r.HTTP64KFailure = ""
		r.HTTP64KObservation = nil
	}
	r.DurationMS = time.Since(started).Milliseconds()
	if r.ProbeError != nil {
		r.ProbeError.StageStartedMS = r.StageStartedMS
		r.ProbeError.DurationMS = r.DurationMS
	}
}

// Remove host-owned state, while retaining the exact transport and DNS material.
func candidateOptions(ctx context.Context, config, bindInterface string) (option.Options, string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(config), &raw); err != nil || raw == nil {
		return option.Options{}, "", errors.New("invalid profile")
	}
	for _, key := range []string{"_meta", "inbounds", "services", "experimental", "ntp", "custom"} {
		delete(raw, key)
	}
	raw["log"] = json.RawMessage(`{"disabled":true}`)
	encoded, _ := json.Marshal(raw)
	encoded, err := coreconfig.NormalizeLegacyDNS(encoded)
	if err != nil {
		return option.Options{}, "", err
	}
	options, err := SJSON.UnmarshalExtendedContext[option.Options](ctx, encoded)
	if err != nil {
		return option.Options{}, "", err
	}
	if options.Route == nil {
		options.Route = &option.RouteOptions{}
	}
	protectedTag := func(tag string) bool {
		if tag == "" {
			return false
		}
		for _, outbound := range options.Outbounds {
			if outbound.Tag == tag {
				switch outbound.Type {
				case C.TypeDirect, C.TypeBlock, C.TypeDNS:
					return false
				default:
					return true
				}
			}
		}
		for _, endpoint := range options.Endpoints {
			if endpoint.Tag == tag {
				return true
			}
		}
		return false
	}
	target := options.Route.Final
	// Selected-apps routes other traffic directly. Probe the process rule's
	// protected outbound before removing host-owned route rules below.
	if !protectedTag(target) {
		target = ""
		for _, rule := range options.Route.Rules {
			if rule.Type != C.RuleTypeDefault || len(rule.DefaultOptions.ProcessName) == 0 {
				continue
			}
			candidate := rule.DefaultOptions.RouteOptions.Outbound
			if protectedTag(candidate) {
				target = candidate
				break
			}
		}
	}
	if target == "" {
		for _, outbound := range options.Outbounds {
			if outbound.Type == C.TypeSelector || outbound.Type == C.TypeURLTest {
				target = outbound.Tag
				break
			}
		}
	}
	if target == "" && len(options.Outbounds) > 0 {
		target = options.Outbounds[0].Tag
	}
	options.Route = &option.RouteOptions{Final: target, AutoDetectInterface: bindInterface == "",
		DefaultInterface: bindInterface, DefaultDomainResolver: options.Route.DefaultDomainResolver}
	// Bootstrap already materializes Russia/app DNS routing before probing.
	// Those client rule sets belong to the TUN profile, not this one-request instance.
	if options.DNS != nil {
		rules := options.DNS.Rules[:0]
		for _, rule := range options.DNS.Rules {
			if !candidateDNSUsesRuleSet(rule) {
				rules = append(rules, rule)
			}
		}
		options.DNS.Rules = rules
	}
	// Background URL tests must not race the exact candidate chosen by the host.
	for i := range options.Outbounds {
		outbound := &options.Outbounds[i]
		if group, ok := outbound.Options.(*option.URLTestOutboundOptions); ok {
			outbound.Type = C.TypeSelector
			outbound.Options = &option.SelectorOutboundOptions{Outbounds: group.Outbounds}
		}
		if wg, ok := outbound.Options.(*option.LegacyWireGuardOutboundOptions); ok {
			wg.SystemInterface = false
		}
	}
	for i := range options.Endpoints {
		switch endpoint := options.Endpoints[i].Options.(type) {
		case *option.WireGuardEndpointOptions:
			endpoint.System = false
			endpoint.ListenPort = 0
		case *option.WireGuardWARPEndpointOptions:
			endpoint.System = false
			endpoint.ListenPort = 0
		case *option.AwgEndpointOptions:
			endpoint.UseIntegratedTun = false
			endpoint.ListenPort = 0
		}
	}
	return options, target, nil
}

func candidateDNSUsesRuleSet(rule option.DNSRule) bool {
	if len(rule.DefaultOptions.RuleSet) > 0 {
		return true
	}
	for _, child := range rule.LogicalOptions.Rules {
		if candidateDNSUsesRuleSet(child) {
			return true
		}
	}
	return false
}

func candidateProtectedLeaf(tag string, lookup func(string) (adapter.Outbound, bool)) adapter.Outbound {
	seen := make(map[string]bool)
	for tag != "" && !seen[tag] {
		seen[tag] = true
		outbound, found := lookup(tag)
		if !found {
			return nil
		}
		if group, ok := outbound.(adapter.OutboundGroup); ok {
			if outbound.Type() != C.TypeSelector {
				return nil
			}
			tag = group.Now()
			continue
		}
		switch outbound.Type() {
		case C.TypeDirect, C.TypeBlock, C.TypeDNS:
			return nil
		}
		return outbound
	}
	return nil
}

func candidateHTTPProbe(ctx context.Context, started time.Time, dial func(context.Context, string, M.Socksaddr) (net.Conn, error), reportStage func(string), detail *urltest.HTTP64KDiagnostic, failure *CandidateProbeError) string {
	type observation struct {
		kind, stage string
		failure     urltest.ProbeFailure
		detail      urltest.HTTP64KDiagnostic
	}
	var attempts [urltest.OwnedTargetCount]observation
	var progress sync.Mutex
	index, err := urltest.ProbeOwnedTargets(ctx, func(attempt context.Context, i int, target urltest.OwnedProbeTarget) error {
		result := &attempts[i]
		var stageStarted int64
		report := func(stage string) {
			progress.Lock()
			defer progress.Unlock()
			stageStarted = time.Since(started).Milliseconds()
			result.stage = stage
			if attempt.Err() == nil {
				reportStage(stage)
			}
		}
		report("proxy_dial")
		probeDial := func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			conn, err := dial(ctx, network, destination)
			if err == nil {
				report("egress_check")
			}
			return conn, err
		}
		result.kind = candidateProbeAt(attempt, probeDial, candidateProbeTarget{target.Host, target.ProbeURL, target.PayloadURL}, report, &result.detail, &result.failure)
		if result.kind == "" {
			return nil
		}
		result.failure.StageStartedMS = stageStarted
		result.failure.DurationMS = time.Since(started).Milliseconds()
		return errors.New(result.kind)
	})
	*failure = CandidateProbeError{}
	if index < 0 {
		if errors.Is(err, context.DeadlineExceeded) {
			return "timeout"
		}
		return "cancelled"
	}
	result := &attempts[index]
	reportStage(result.stage)
	if detail != nil {
		*detail = result.detail
		// Only an authenticated response may opt in to the separate UDP test.
		for _, attempt := range attempts {
			if attempt.kind == "" && attempt.detail.UDPProbeEnabled {
				detail.UDPProbeEnabled = true
			}
		}
	}
	if err == nil {
		return ""
	}
	*failure = CandidateProbeError{ProbeFailure: result.failure}
	primary := attempts[0].failure
	if index != 0 && primary.Cause != "" && (primary.Context == "active" || ctx.Err() != nil) {
		failure.PrimaryError = &primary
	}
	for _, attempt := range attempts {
		if attempt.failure.Cause == "invalid_response" {
			return "unavailable"
		}
	}
	return result.kind
}

func candidateProbeAt(ctx context.Context, dial func(context.Context, string, M.Socksaddr) (net.Conn, error), target candidateProbeTarget, reportStage func(string), detail *urltest.HTTP64KDiagnostic, failure ...*urltest.ProbeFailure) string {
	return candidateHTTPSProbe(ctx, dial, target, &tls.Config{
		ServerName: target.host,
		MinVersion: tls.VersionTLS12,
		RootCAs:    adapter.RootPoolFromContext(ctx),
		Time:       ntp.TimeFuncFromContext(ctx),
		// This callback runs after the default CA and hostname verification.
		VerifyConnection: func(tls.ConnectionState) error {
			reportStage("tls_certificate_verified")
			return nil
		},
	}, reportStage, detail, failure...)
}

func candidateHTTPSProbe(ctx context.Context, dial func(context.Context, string, M.Socksaddr) (net.Conn, error), target candidateProbeTarget, tlsConfig *tls.Config, reportStage func(string), detail *urltest.HTTP64KDiagnostic, failure ...*urltest.ProbeFailure) string {
	if detail != nil {
		*detail = urltest.HTTP64KDiagnostic{}
	}
	var diagnostic *urltest.ProbeFailure
	if len(failure) > 0 {
		diagnostic = failure[0]
		*diagnostic = urltest.ProbeFailure{}
	}
	// Keep dial, TLS and HTTP synchronous so no transport worker outlives cancel.
	started := time.Now()
	conn, err := dial(ctx, "tcp", M.ParseSocksaddr(target.host+":443"))
	if err != nil {
		diagnostic.Capture(ctx, "dial", target.probeURL, err, 0, started)
		return "connect_failed"
	}
	defer conn.Close()
	closeDone := make(chan struct{})
	closeStop := make(chan struct{})
	go func() {
		defer close(closeDone)
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-closeStop:
		}
	}()
	defer func() { close(closeStop); <-closeDone }()
	reportStage("tls_handshake")
	tracked := &candidateTLSConn{Conn: conn, reportStage: reportStage}
	secured := tls.Client(tracked, tlsConfig)
	started = time.Now()
	if err := secured.HandshakeContext(ctx); err != nil {
		diagnostic.Capture(ctx, "tls", target.probeURL, err, 0, started)
		return "tls_failed"
	}
	tracked.reportStage = nil
	reportStage("tls_complete")
	reader := bufio.NewReader(secured)
	reportStage("http_204")
	if kind := candidateGET204(ctx, secured, reader, target.probeURL, diagnostic); kind != "" {
		return kind
	}
	reportStage("http_64k")
	if detail != nil {
		detail.ProbeError = diagnostic
	}
	return candidateGET64K(ctx, secured, reader, target.payloadURL, detail)
}

// Observe only synchronous TLS IO; Close and deadlines still belong to the
// underlying transport. HTTP IO retains its own stage after the handshake.
type candidateTLSConn struct {
	net.Conn
	reportStage func(string)
}

func (c *candidateTLSConn) Read(p []byte) (n int, err error) {
	if c.reportStage == nil {
		return c.Conn.Read(p)
	}
	c.reportStage("tls_read")
	n, err = c.Conn.Read(p)
	if n > 0 {
		c.reportStage("tls_processing")
	}
	return
}

func (c *candidateTLSConn) Write(p []byte) (n int, err error) {
	if c.reportStage == nil {
		return c.Conn.Write(p)
	}
	c.reportStage("tls_write")
	n, err = c.Conn.Write(p)
	if n > 0 {
		c.reportStage("tls_processing")
	}
	return
}

func candidateGET204(ctx context.Context, conn net.Conn, reader *bufio.Reader, endpoint string, detail ...*urltest.ProbeFailure) string {
	kind, _ := urltest.ProbeGET204(ctx, conn, reader, endpoint, detail...)
	return kind
}

func candidateGET64K(ctx context.Context, conn net.Conn, reader *bufio.Reader, endpoint string, detail ...*urltest.HTTP64KDiagnostic) string {
	kind, _ := urltest.ProbeGET64K(ctx, conn, reader, endpoint, detail...)
	return kind
}
