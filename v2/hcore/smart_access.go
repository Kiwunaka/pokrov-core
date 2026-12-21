package hcore

import (
	"errors"
	"time"

	"github.com/Kiwunaka/POKROV-core/internal/observability"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/daemon"
)

func ProbeSelectedOutbound(tag string) (bool, error) {
	static.lock.Lock()
	started := static.StartedService
	static.lock.Unlock()
	if started == nil {
		return false, errors.New("selected route probe unavailable")
	}
	emit := operationalEventEmitter.CaptureContext()
	healthy, err := started.ProbeSelectedOutboundResult(tag)
	static.lock.Lock()
	current := static.StartedService == started
	static.lock.Unlock()
	if !current {
		return false, errors.New("selected route probe unavailable")
	}
	// The C result intentionally exposes only the probe stage. Preserve the
	// typed dial failure in the existing closed event channel before truncation;
	// the captured context rejects a late result from a replaced attempt.
	var probeError *urltest.ProbeError
	if emit != nil && errors.As(err, &probeError) && probeError.Stage == urltest.ProbeStageConnect {
		emit(observability.EgressProbe, observability.OutcomeFailed, observability.ClassifyStartError(err))
	}
	return healthy, err
}

func ProbeRuntimeEgress(tag string, timeout time.Duration, interrupted func() bool) (bool, error) {
	if !static.lock.TryLock() {
		return false, errors.New("runtime egress probe unavailable")
	}
	started := static.StartedService
	static.lock.Unlock()
	if started == nil {
		return false, errors.New("runtime egress probe unavailable")
	}
	emit := operationalEventEmitter.CaptureContext()
	healthy, err := started.ProbeRuntimeEgressResult(tag, timeout, interrupted)
	static.lock.Lock()
	current := static.StartedService == started
	static.lock.Unlock()
	if !current {
		return false, errors.New("runtime egress probe unavailable")
	}
	var probeError *urltest.ProbeError
	if emit != nil && errors.As(err, &probeError) && probeError.Stage == urltest.ProbeStageConnect {
		emit(observability.EgressProbe, observability.OutcomeFailed, observability.ClassifyStartError(err))
	}
	return healthy, err
}

func ConnectionSpeedTest(interrupted func() bool) (string, error) {
	if !static.lock.TryLock() {
		return "", errors.New("speed_test_unavailable")
	}
	started := static.StartedService
	static.lock.Unlock()
	if started == nil {
		return "", errors.New("speed_test_unavailable")
	}
	return started.ConnectionSpeedTest(interrupted)
}

func CheckServices(interrupted func() bool) (string, error) {
	if !static.lock.TryLock() {
		return "", errors.New("service_check_unavailable")
	}
	started := static.StartedService
	static.lock.Unlock()
	if started == nil {
		return "", errors.New("service_check_unavailable")
	}
	return started.CheckServices(interrupted)
}

func ConfigureSmartAccessRuntimeControl(profileDigest, configJSON string) (bool, error) {
	static.lock.Lock()
	defer static.lock.Unlock()
	if static.StartedService == nil {
		return false, errors.New("smart_access_runtime_unavailable")
	}
	return static.StartedService.ConfigureSmartAccessRuntimeControl(profileDigest, configJSON, sWorkingPath)
}

func ReadSmartAccessRestrictions() (string, error) {
	static.lock.Lock()
	defer static.lock.Unlock()
	return daemon.ReadSmartAccessRestrictions(sWorkingPath)
}

func ConfigureSmartAccessRenewal(profileDigest, configJSON string) (bool, error) {
	static.lock.Lock()
	defer static.lock.Unlock()
	if static.StartedService == nil {
		return false, errors.New("smart_access_runtime_unavailable")
	}
	return static.StartedService.ConfigureSmartAccessRenewal(profileDigest, configJSON)
}

func ReadSmartAccessLeases() (string, error) {
	static.lock.Lock()
	defer static.lock.Unlock()
	if static.StartedService == nil {
		return "", errors.New("smart_access_runtime_unavailable")
	}
	return static.StartedService.ReadSmartAccessLeases()
}

func AcknowledgeSmartAccessRestrictions(snapshotSHA256 string) (bool, error) {
	static.lock.Lock()
	defer static.lock.Unlock()
	return daemon.AcknowledgeSmartAccessRestrictions(sWorkingPath, snapshotSHA256)
}

func RenewSmartAccessLease(expectedID, nextID, issuedAt, newFlowsUntil, activeFlowsUntil string) (bool, error) {
	static.lock.Lock()
	defer static.lock.Unlock()
	if static.StartedService == nil {
		return false, errors.New("smart_access_runtime_unavailable")
	}
	return static.StartedService.RenewSmartAccessLease(expectedID, nextID, issuedAt, newFlowsUntil, activeFlowsUntil)
}

func RevokeSmartAccessPolicy(terminateActive bool) (bool, error) {
	static.lock.Lock()
	defer static.lock.Unlock()
	if static.StartedService == nil {
		return false, errors.New("smart_access_runtime_unavailable")
	}
	return static.StartedService.RevokeSmartAccessPolicy(terminateActive)
}

func RevokeSmartAccessLease(leaseID string, terminateActive bool) (bool, error) {
	static.lock.Lock()
	defer static.lock.Unlock()
	if static.StartedService == nil {
		return false, errors.New("smart_access_runtime_unavailable")
	}
	return static.StartedService.RevokeSmartAccessLease(leaseID, terminateActive)
}
