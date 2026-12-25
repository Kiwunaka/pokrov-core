package include

import (
	"encoding/json"
	"runtime"
	"sort"

	"github.com/sagernet/sing-box/protocol/pokrov/room"
)

// TransportCapabilities reports compiled client features, never reachability,
// profile validity, signed policy references or host/TUN readiness. Registry
// presence is insufficient: disabled protocols also register error stubs.
func TransportCapabilities() string {
	features := []string{"dnstt_vless_v1", "mts_vless_v1", "pokrov_ats_lease_v1", "pokrov_telegram_ws_v1", "singbox_grpc_v1", "singbox_tls_v1", "singbox_vless_v1", "singbox_xhttp_v1"}
	features = append(features, "pokrov_psiphon_tcp_v1", "pokrov_youtube_failover_v1")
	if runtime.GOOS == "android" || runtime.GOOS == "windows" {
		features = append(features, "avito_vless_v1")
	}
	if pokrovTransportWarpH2 {
		features = append(features, "pokrov_warp_masque_h2_v1")
	}
	if pokrovTransportUTLS {
		if room.RTCEnabled && pokrovTransportSlipstream {
			features = append(features, "pokrov_room_vless_v1")
		}
		features = append(features, "singbox_utls_v1", "singbox_reality_v1")
		if runtime.GOOS == "android" {
			features = append(features, "vk_vless_v1")
		}
	}
	if pokrovTransportQUIC {
		features = append(features, "singbox_hysteria2_v1")
		if pokrovTransportRoom && pokrovTransportSlipstream {
			features = append(features, "pokrov_room_hy2_v1", "pokrov_bitrix_board_hy2_v1")
		}
	}
	if pokrovTransportNaiveH2 {
		features = append(features, "singbox_naive_h2_v1")
	}
	if pokrovTransportSlipstream {
		features = append(features, "slipstream_vless_v1")
	}
	if pokrovTransportAWG {
		features = append(features, "pokrov_awg31_endpoint_v1")
	}
	sort.Strings(features)
	// Only fixed ASCII strings and an integer enter this bounded descriptor.
	encoded, _ := json.Marshal(struct {
		Schema   int      `json:"schema"`
		Features []string `json:"features"`
	}{1, features})
	return string(encoded)
}
