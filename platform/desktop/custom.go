package main

/*
#include <stdlib.h>
#include <signal.h>
#include "stdint.h"

#if defined(_WIN32)
#define POKROV_CALL __cdecl
#else
#define POKROV_CALL
#endif

typedef int (POKROV_CALL *pokrov_core_interrupted_v1)(void* owner);
static int pokrov_core_is_interrupted_v1(pokrov_core_interrupted_v1 callback, void* owner) {
  return callback == NULL || callback(owner) != 0;
}

typedef void (POKROV_CALL *pokrov_core_event_callback_v1)(
    int schema_version,
    int event_abi,
    const char* occurred_at_utc,
    const char* run_id,
    const char* attempt_id,
    long long generation,
    long long sequence,
    const char* name,
    const char* subsystem,
    const char* stage,
    const char* severity,
    const char* outcome,
    const char* error_code,
    const char* phase);

static int pokrov_core_event_callback_is_null(
    pokrov_core_event_callback_v1 callback) {
  return callback == NULL;
}

static void pokrov_core_emit_event_v1(
    pokrov_core_event_callback_v1 callback,
    int schema_version,
    int event_abi,
    const char* occurred_at_utc,
    const char* run_id,
    const char* attempt_id,
    long long generation,
    long long sequence,
    const char* name,
    const char* subsystem,
    const char* stage,
    const char* severity,
    const char* outcome,
    const char* error_code,
    const char* phase) {
  if (callback != NULL) {
    callback(schema_version, event_abi, occurred_at_utc, run_id, attempt_id,
             generation, sequence, name, subsystem, stage, severity, outcome,
             error_code, phase);
  }
}
*/
import "C"

import (
	"context"
	"errors"
	// "os"
	// "os/signal"

	"runtime"
	"time"

	// "syscall"
	"unsafe"

	"github.com/Kiwunaka/POKROV-core/v2/hcommon/constants"
	hcore "github.com/Kiwunaka/POKROV-core/v2/hcore"
	"github.com/Kiwunaka/POKROV-core/v2/hutils"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/experimental/libbox"
)

// func init() {
// 	runtime.LockOSThread()
// 	C.init_signals()
// 	runtime.UnlockOSThread()

// 	go handleSignals()

// 	// Your other initialization code can go here
// }

// // Signal handling function
// func handleSignals() {
// 	signalChan := make(chan os.Signal, 1)
// 	signal.Notify(signalChan, syscall.SIGINT, syscall.SIGURG)

// 	for {
// 		<-signalChan
// 		// switch sig {
// 		// case syscall.SIGINT, syscall.SIGTERM:
// 		// 	// runtime.LockOSThread() // Lock to the current OS thread
// 		// 	// defer runtime.UnlockOSThread()
// 		// 	log.Info("Received signal:", sig)

// 		// 	// Call stop function or perform cleanup
// 		// 	if err := stop(); err != nil {
// 		// 		log.Error("Error stopping the application:", err)
// 		// 	}
// 		// 	log.Info("Application stopped gracefully.")
// 		// }
// 	}
// }

func main() {}

//export cleanup
func cleanup() {
	// runtime.LockOSThread()
	// defer runtime.UnlockOSThread()
	// C.cleanup_signals()
}

func emptyOrErrorC(err error) *C.char {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err == nil {
		return C.CString("")
	}
	return C.CString(err.Error())
}

const pokrovDesktopABIVersion = 2
const pokrovCoreCapabilitiesJSON = `{"schema_version":1,"desktop_abi":2,"event_abi":1,"routing_catalog_window_version":1,"smart_access_lease_version":1,"smart_access_runtime_control_version":1,"routing_catalog_control_version":4,"smart_access_probe_version":1,"local_dpi_admission_version":1,"capabilities":["bounded_stop_reason","core_start_stop","materialized_profile","secure_profile_file","structured_operational_events","typed_lifecycle_events"],"lifecycle_events":["initialization","profile","core_start","tun","routes","dns","egress","recovery","stop"],"operational_events":{"contract":"config/core-event-abi.json","schema_version":1,"event_abi":1,"callback_symbol":"pokrovCoreSetEventCallback","context_symbol":"pokrovCoreSetEventContext","maximum_pending_events":128}}`
const pokrovCoreWindowsCapabilitiesJSON = `{"schema_version":1,"desktop_abi":2,"event_abi":1,"routing_catalog_window_version":1,"smart_access_lease_version":1,"smart_access_runtime_control_version":1,"routing_catalog_control_version":4,"smart_access_probe_version":1,"local_dpi_admission_version":1,"windows_local_dpi_admission_version":1,"windows_local_dpi_observation_version":1,"windows_local_dpi_runtime_retry_version":1,"telegram_ws_admission_version":1,"capabilities":["bounded_stop_reason","core_start_stop","materialized_profile","secure_profile_file","structured_operational_events","typed_lifecycle_events"],"lifecycle_events":["initialization","profile","core_start","tun","routes","dns","egress","recovery","stop"],"operational_events":{"contract":"config/core-event-abi.json","schema_version":1,"event_abi":1,"callback_symbol":"pokrovCoreSetEventCallback","context_symbol":"pokrovCoreSetEventContext","maximum_pending_events":128}}`

//export pokrovCoreAbiVersion
func pokrovCoreAbiVersion() C.int {
	return C.int(pokrovDesktopABIVersion)
}

//export pokrovCoreVersion
func pokrovCoreVersion() *C.char {
	return C.CString(constants.Version)
}

//export pokrovCoreCapabilities
func pokrovCoreCapabilities() *C.char {
	if hcore.WindowsLocalDpiAdmissionVersion() == 1 {
		return C.CString(pokrovCoreWindowsCapabilitiesJSON)
	}
	return C.CString(pokrovCoreCapabilitiesJSON)
}

//export pokrovCoreTransportCapabilities
func pokrovCoreTransportCapabilities() *C.char {
	return C.CString(libbox.TransportCapabilities())
}

//export pokrovCoreSetSlipstreamClientPath
func pokrovCoreSetSlipstreamClientPath(path *C.char) *C.char {
	return emptyOrErrorC(libbox.SetSlipstreamClientPath(C.GoString(path)))
}

//export pokrovCoreLocalDpiAdmissionVersion
func pokrovCoreLocalDpiAdmissionVersion() C.int {
	return C.int(libbox.LocalDpiAdmissionVersion())
}

//export pokrovCoreWindowsLocalDpiAdmissionVersion
func pokrovCoreWindowsLocalDpiAdmissionVersion() C.int {
	return C.int(hcore.WindowsLocalDpiAdmissionVersion())
}

//export pokrovCorePrepareWindowsLocalDpiProfile
func pokrovCorePrepareWindowsLocalDpiProfile(config, publicKeys, audience, bindInterface *C.char) *C.char {
	if config == nil || publicKeys == nil || audience == nil || bindInterface == nil {
		return C.CString("")
	}
	prepared, err := hcore.PrepareWindowsLocalDpiProfile(C.GoString(config), C.GoString(publicKeys), C.GoString(audience), C.GoString(bindInterface))
	if err != nil {
		return C.CString("")
	}
	return C.CString(prepared)
}

//export pokrovCoreReadLocalDpiAdmissionID
func pokrovCoreReadLocalDpiAdmissionID(outboundTag *C.char) *C.char {
	if outboundTag == nil {
		return C.CString("")
	}
	id, err := hcore.ReadLocalDpiAdmissionID(C.GoString(outboundTag))
	if err != nil {
		return C.CString("")
	}
	return C.CString(id)
}

//export pokrovCoreReadLocalDpiObservation
func pokrovCoreReadLocalDpiObservation(admissionID *C.char) *C.char {
	if admissionID == nil {
		return C.CString("")
	}
	encoded, err := hcore.ReadLocalDpiObservation(C.GoString(admissionID))
	if err != nil {
		return C.CString("")
	}
	return C.CString(encoded)
}

//export pokrovCorePrepareWindowsLocalDpiRetry
func pokrovCorePrepareWindowsLocalDpiRetry(expectedIDs *C.char) *C.char {
	if expectedIDs == nil {
		return C.CString("")
	}
	ids, err := hcore.PrepareWindowsLocalDpiRetry(C.GoString(expectedIDs))
	if err != nil {
		return C.CString("")
	}
	return C.CString(ids)
}

//export pokrovCoreAdmitLocalDpiAdmission
func pokrovCoreAdmitLocalDpiAdmission(admissionID *C.char) C.int {
	if admissionID == nil {
		return -1
	}
	changed, err := hcore.AdmitLocalDpiAdmission(C.GoString(admissionID))
	if err != nil {
		return -1
	}
	if changed {
		return 1
	}
	return 0
}

//export pokrovCoreWithdrawLocalDpiAdmission
func pokrovCoreWithdrawLocalDpiAdmission(admissionID *C.char) C.int {
	if admissionID == nil {
		return -1
	}
	changed, err := hcore.WithdrawLocalDpiAdmission(C.GoString(admissionID))
	if err != nil {
		return -1
	}
	if changed {
		return 1
	}
	return 0
}

//export pokrovCoreTelegramWSAdmissionVersion
func pokrovCoreTelegramWSAdmissionVersion() C.int { return C.int(hcore.TelegramWSAdmissionVersion()) }

//export pokrovCorePrepareTelegramWSProfile
func pokrovCorePrepareTelegramWSProfile(config, publicKeys, audience, bindInterface *C.char) *C.char {
	if config == nil || publicKeys == nil || audience == nil || bindInterface == nil {
		return C.CString("")
	}
	prepared, err := hcore.PrepareWindowsTelegramWSProfile(C.GoString(config), C.GoString(publicKeys), C.GoString(audience), C.GoString(bindInterface))
	if err != nil {
		return C.CString("")
	}
	return C.CString(prepared)
}

//export pokrovCoreReadTelegramWSAdmissionID
func pokrovCoreReadTelegramWSAdmissionID(tag *C.char) *C.char {
	if tag == nil {
		return C.CString("")
	}
	id, err := hcore.ReadTelegramWSAdmissionID(C.GoString(tag))
	if err != nil {
		return C.CString("")
	}
	return C.CString(id)
}

//export pokrovCoreAdmitTelegramWSAdmission
func pokrovCoreAdmitTelegramWSAdmission(id *C.char) C.int {
	if id == nil {
		return -1
	}
	changed, err := hcore.AdmitTelegramWSAdmission(C.GoString(id))
	if err != nil {
		return -1
	}
	if changed {
		return 1
	}
	return 0
}

//export pokrovCoreWithdrawTelegramWSAdmission
func pokrovCoreWithdrawTelegramWSAdmission(id *C.char) C.int {
	if id == nil {
		return -1
	}
	changed, err := hcore.WithdrawTelegramWSAdmission(C.GoString(id))
	if err != nil {
		return -1
	}
	if changed {
		return 1
	}
	return 0
}

//export pokrovCoreConfirmATSLease
func pokrovCoreConfirmATSLease(leaseID, issuedAt, newFlowsUntil, activeFlowsUntil *C.char) C.int {
	if leaseID == nil || issuedAt == nil || newFlowsUntil == nil || activeFlowsUntil == nil {
		return -1
	}
	confirmed, err := hcore.ConfirmATSLease(C.GoString(leaseID), C.GoString(issuedAt),
		C.GoString(newFlowsUntil), C.GoString(activeFlowsUntil))
	if err != nil {
		return -1
	}
	if confirmed {
		return 1
	}
	return 0
}

//export pokrovCoreRevokeATSLease
func pokrovCoreRevokeATSLease(leaseID *C.char, terminateActive C.int) C.int {
	if leaseID == nil || (terminateActive != 0 && terminateActive != 1) {
		return -1
	}
	found, err := hcore.RevokeATSLease(C.GoString(leaseID), terminateActive == 1)
	if err != nil {
		return -1
	}
	if found {
		return 1
	}
	return 0
}

//export pokrovCoreRevokeRoutingCatalog
func pokrovCoreRevokeRoutingCatalog() C.int {
	found, err := hcore.RevokeRoutingCatalog()
	if err != nil {
		return -1
	}
	if found {
		return 1
	}
	return 0
}

//export pokrovCoreRevokeSmartAccessPolicy
func pokrovCoreRevokeSmartAccessPolicy(terminateActive C.int) C.int {
	if terminateActive != 0 && terminateActive != 1 {
		return -1
	}
	found, err := hcore.RevokeSmartAccessPolicy(terminateActive == 1)
	if err != nil {
		return -1
	}
	if found {
		return 1
	}
	return 0
}

//export pokrovCoreRevokeRoutingCatalogService
func pokrovCoreRevokeRoutingCatalogService(serviceID *C.char) C.int {
	if serviceID == nil {
		return -1
	}
	found, err := hcore.RevokeRoutingCatalogService(C.GoString(serviceID))
	if err != nil {
		return -1
	}
	if found {
		return 1
	}
	return 0
}

//export pokrovCoreRevokeSmartAccessLease
func pokrovCoreRevokeSmartAccessLease(leaseID *C.char, terminateActive C.int) C.int {
	if leaseID == nil || (terminateActive != 0 && terminateActive != 1) {
		return -1
	}
	found, err := hcore.RevokeSmartAccessLease(C.GoString(leaseID), terminateActive == 1)
	if err != nil {
		return -1
	}
	if found {
		return 1
	}
	return 0
}

//export pokrovCoreRenewSmartAccessLease
func pokrovCoreRenewSmartAccessLease(expectedID, nextID, issuedAt, newFlowsUntil, activeFlowsUntil *C.char) C.int {
	if expectedID == nil || nextID == nil || issuedAt == nil || newFlowsUntil == nil || activeFlowsUntil == nil {
		return -1
	}
	found, err := hcore.RenewSmartAccessLease(C.GoString(expectedID), C.GoString(nextID),
		C.GoString(issuedAt), C.GoString(newFlowsUntil), C.GoString(activeFlowsUntil))
	if err != nil {
		return -1
	}
	if found {
		return 1
	}
	return 0
}

//export pokrovCoreConfigureSmartAccessRuntimeControl
func pokrovCoreConfigureSmartAccessRuntimeControl(profileDigest, configJSON *C.char) C.int {
	if profileDigest == nil || configJSON == nil {
		return -1
	}
	configured, err := hcore.ConfigureSmartAccessRuntimeControl(C.GoString(profileDigest), C.GoString(configJSON))
	if err != nil {
		return -1
	}
	if configured {
		return 1
	}
	return 0
}

//export pokrovCoreConfigureSmartAccessRenewal
func pokrovCoreConfigureSmartAccessRenewal(profileDigest, configJSON *C.char) C.int {
	if profileDigest == nil || configJSON == nil {
		return -1
	}
	configured, err := hcore.ConfigureSmartAccessRenewal(C.GoString(profileDigest), C.GoString(configJSON))
	if err != nil {
		return -1
	}
	if configured {
		return 1
	}
	return 0
}

//export pokrovCoreReadSmartAccessLeases
func pokrovCoreReadSmartAccessLeases() *C.char {
	value, err := hcore.ReadSmartAccessLeases()
	if err != nil {
		return nil
	}
	return C.CString(value)
}

//export pokrovCoreReadSmartAccessRestrictions
func pokrovCoreReadSmartAccessRestrictions() *C.char {
	encoded, err := hcore.ReadSmartAccessRestrictions()
	if err != nil {
		return nil
	}
	return C.CString(encoded)
}

//export pokrovCoreAcknowledgeSmartAccessRestrictions
func pokrovCoreAcknowledgeSmartAccessRestrictions(snapshotSHA256 *C.char) C.int {
	if snapshotSHA256 == nil {
		return -1
	}
	acknowledged, err := hcore.AcknowledgeSmartAccessRestrictions(C.GoString(snapshotSHA256))
	if err != nil {
		return -1
	}
	if acknowledged {
		return 1
	}
	return 0
}

//export pokrovCoreSetEventCallback
func pokrovCoreSetEventCallback(callback C.pokrov_core_event_callback_v1) {
	if C.pokrov_core_event_callback_is_null(callback) != 0 {
		hcore.SetOperationalEventSink(nil)
		return
	}
	hcore.SetOperationalEventSink(func(event hcore.OperationalEvent) {
		occurredAt := C.CString(event.OccurredAtRFC3339())
		runID := C.CString(event.RunID)
		attemptID := C.CString(event.AttemptID)
		name := C.CString(event.Name)
		subsystem := C.CString(event.Subsystem)
		stage := C.CString(event.Stage)
		severity := C.CString(string(event.Severity))
		outcome := C.CString(string(event.Outcome))
		errorCode := C.CString(event.ErrorCode)
		phase := C.CString(event.Phase)
		defer func() {
			for _, value := range []*C.char{
				occurredAt, runID, attemptID, name, subsystem, stage,
				severity, outcome, errorCode, phase,
			} {
				C.free(unsafe.Pointer(value))
			}
		}()
		C.pokrov_core_emit_event_v1(
			callback,
			C.int(event.SchemaVersion),
			C.int(event.EventABI),
			occurredAt,
			runID,
			attemptID,
			C.longlong(event.Generation),
			C.longlong(event.Sequence),
			name,
			subsystem,
			stage,
			severity,
			outcome,
			errorCode,
			phase,
		)
	})
}

//export pokrovCoreSetEventContext
func pokrovCoreSetEventContext(runID *C.char, attemptID *C.char, generation C.longlong) *C.char {
	return emptyOrErrorC(hcore.ConfigureOperationalEventContext(
		C.GoString(runID),
		C.GoString(attemptID),
		int64(generation),
	))
}

//export pokrovSecureFile
func pokrovSecureFile(path *C.char) *C.char {
	return emptyOrErrorC(hutils.Chmod(C.GoString(path), 0o600))
}

//export setup
func setup(baseDir *C.char, workingDir *C.char, tempDir *C.char, mode C.int, listen *C.char, secret *C.char, statusPort C.longlong, debug bool) *C.char {
	// runtime.LockOSThread()
	// defer runtime.UnlockOSThread()

	// // Ensure signals are initialized
	// C.init_signals()

	params := hcore.SetupRequest{
		BasePath:          C.GoString(baseDir),
		WorkingDir:        C.GoString(workingDir),
		TempDir:           C.GoString(tempDir),
		FlutterStatusPort: int64(statusPort),
		Debug:             bool(debug),
		Mode:              hcore.SetupMode(mode),
		Listen:            C.GoString(listen),
		Secret:            C.GoString(secret),
	}

	err := hcore.Setup(&params, nil)
	return emptyOrErrorC(err)
}

//export freeString
func freeString(str *C.char) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	C.free(unsafe.Pointer(str))
}

//export start
func start(configPath *C.char, disableMemoryLimit bool) *C.char {
	// runtime.LockOSThread()
	// defer runtime.UnlockOSThread()
	ctx := libbox.BaseContext(nil)
	_, err := hcore.Start(ctx, &hcore.StartRequest{
		ConfigPath:             C.GoString(configPath),
		EnableOldCommandServer: false,
		EnableRawConfig:        true,
		DisableMemoryLimit:     bool(disableMemoryLimit),
	})
	return emptyOrErrorC(err)
}

//export pokrovCoreStartInterruptibleV1
func pokrovCoreStartInterruptibleV1(configPath *C.char, disableMemoryLimit bool, callback C.pokrov_core_interrupted_v1, owner unsafe.Pointer) *C.char {
	if configPath == nil {
		return C.CString("core_start_failed")
	}
	_, err := hcore.StartInterruptible(libbox.BaseContext(nil), &hcore.StartRequest{
		ConfigPath:             C.GoString(configPath),
		EnableOldCommandServer: false,
		EnableRawConfig:        true,
		DisableMemoryLimit:     bool(disableMemoryLimit),
	}, func() bool { return C.pokrov_core_is_interrupted_v1(callback, owner) != 0 })
	if err != nil {
		if err.Error() == "CORE-005" {
			return C.CString("CORE-005")
		}
		return C.CString("core_start_failed")
	}
	return C.CString("")
}

//export stop
func stop() *C.char {
	// runtime.LockOSThread()
	// defer runtime.UnlockOSThread()

	_, err := hcore.Stop()
	return emptyOrErrorC(err)
}

//export pokrovCoreSelectOutboundV1
func pokrovCoreSelectOutboundV1(groupTag, outboundTag *C.char) *C.char {
	if groupTag == nil || outboundTag == nil {
		return C.CString("invalid selector request")
	}
	return emptyOrErrorC(hcore.SelectOutbound(C.GoString(groupTag), C.GoString(outboundTag)))
}

//export pokrovCoreResetNetworkV1
func pokrovCoreResetNetworkV1() *C.char {
	return emptyOrErrorC(hcore.ResetNetwork())
}

// Both probe exports return caller-owned strings, released by freeString.
// Only typed probe stages and closed lifecycle outcomes cross the C boundary.
func protectedProbeResult(healthy bool, err error) *C.char {
	if err == nil && healthy {
		return C.CString("")
	}
	if errors.Is(err, context.Canceled) {
		return C.CString("context canceled")
	}
	var probeError *urltest.ProbeError
	if errors.As(err, &probeError) {
		return C.CString(probeError.Error())
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return C.CString("context deadline exceeded")
	}
	return C.CString("selected route probe unavailable")
}

//export pokrovCoreProbeSelectedOutbound
func pokrovCoreProbeSelectedOutbound(tag *C.char) *C.char {
	if tag == nil {
		return C.CString("selected route probe unavailable")
	}
	return protectedProbeResult(hcore.ProbeSelectedOutbound(C.GoString(tag)))
}

//export pokrovCoreProbeRuntimeEgressV1
func pokrovCoreProbeRuntimeEgressV1(tag *C.char, timeoutMs C.int, callback C.pokrov_core_interrupted_v1, owner unsafe.Pointer) *C.char {
	if tag == nil {
		return C.CString("selected route probe unavailable")
	}
	return protectedProbeResult(hcore.ProbeRuntimeEgress(C.GoString(tag), time.Duration(timeoutMs)*time.Millisecond,
		func() bool { return C.pokrov_core_is_interrupted_v1(callback, owner) != 0 }))
}

//export pokrovCoreTunnelTrafficV1
func pokrovCoreTunnelTrafficV1(up, down, since *C.longlong) C.int {
	if up == nil || down == nil || since == nil {
		return 0
	}
	tx, rx, start := hcore.TunnelTraffic()
	if start <= 0 || tx < 0 || rx < 0 {
		return 0
	}
	*up, *down, *since = C.longlong(tx), C.longlong(rx), C.longlong(start)
	return 1
}

//export pokrovCoreConnectionSpeedTestV1
func pokrovCoreConnectionSpeedTestV1(callback C.pokrov_core_interrupted_v1, owner unsafe.Pointer) *C.char {
	result, err := hcore.ConnectionSpeedTest(func() bool { return C.pokrov_core_is_interrupted_v1(callback, owner) != 0 })
	if err != nil {
		return C.CString("")
	}
	return C.CString(result)
}

//export pokrovCoreCheckServicesV1
func pokrovCoreCheckServicesV1(callback C.pokrov_core_interrupted_v1, owner unsafe.Pointer) *C.char {
	result, err := hcore.CheckServices(func() bool { return C.pokrov_core_is_interrupted_v1(callback, owner) != 0 })
	if err != nil {
		return C.CString("")
	}
	return C.CString(result)
}

//export pokrovCoreProbeCandidateV1
func pokrovCoreProbeCandidateV1(config *C.char, probeID *C.char, timeoutMs C.int, bindInterface *C.char, callback C.pokrov_core_interrupted_v1, owner unsafe.Pointer) *C.char {
	if config == nil || probeID == nil || bindInterface == nil || C.GoString(bindInterface) == "" {
		return C.CString((hcore.CandidateProbeResult{FailureKind: "invalid_request"}).JSON())
	}
	result := hcore.ProbeCandidate(C.GoString(config), C.GoString(probeID), time.Duration(timeoutMs)*time.Millisecond,
		C.GoString(bindInterface), nil, func() bool { return C.pokrov_core_is_interrupted_v1(callback, owner) != 0 })
	return C.CString(result.JSON())
}

//export pokrovCoreCancelCandidateProbeV1
func pokrovCoreCancelCandidateProbeV1(probeID *C.char) *C.char {
	if probeID != nil {
		hcore.CancelCandidateProbe(C.GoString(probeID))
	}
	return C.CString("")
}

//export restart
func restart(configPath *C.char, disableMemoryLimit bool) *C.char {
	// runtime.LockOSThread()
	// defer runtime.UnlockOSThread()
	ctx := libbox.BaseContext(nil)
	_, err := hcore.Restart(ctx, &hcore.StartRequest{
		ConfigPath:             C.GoString(configPath),
		EnableOldCommandServer: false,
		EnableRawConfig:        true,
		DisableMemoryLimit:     bool(disableMemoryLimit),
	})
	return emptyOrErrorC(err)
}

//export GetServerPublicKey
func GetServerPublicKey() *C.char {
	// runtime.LockOSThread()
	// defer runtime.UnlockOSThread()

	publicKey := hcore.GetGrpcServerPublicKey()
	return C.CString(string(publicKey)) // Return as C string, caller must free
}

//export AddGrpcClientPublicKey
func AddGrpcClientPublicKey(clientPublicKey *C.char) *C.char {
	// runtime.LockOSThread()
	// defer runtime.UnlockOSThread()

	// Convert C string to Go byte slice
	clientKey := C.GoBytes(unsafe.Pointer(clientPublicKey), C.int(len(C.GoString(clientPublicKey))))
	err := hcore.AddGrpcClientPublicKey(clientKey)
	return emptyOrErrorC(err)
}

//export closeGrpc
func closeGrpc(mode C.int) {
	// runtime.LockOSThread()
	// defer runtime.UnlockOSThread()

	hcore.Close(hcore.SetupMode(mode))
}
