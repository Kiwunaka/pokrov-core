package room

import (
	"github.com/sagernet/sing-box/option"
	"strings"
	"testing"
)

func TestRoomReadinessFollowsProviderOutput(t *testing.T) {
	if readyPort(strings.NewReader("provider joining\nready 43210\n")) != 43210 ||
		readyPort(strings.NewReader("provider joining\nready 76543\n")) != 0 {
		t.Fatal("only a valid readiness record may select a local port")
	}
}

func TestRoomRequiresBoundEndpointAndTLS(t *testing.T) {
	var opt option.Hysteria2OutboundOptions
	opt.Server, opt.ServerPort, opt.Password = "room.invalid", 443, "test"
	opt.TLS = &option.OutboundTLSOptions{Enabled: true, ServerName: "test.invalid"}
	opt.DisablePathMTUDiscovery = true
	opt.PokrovRoom = &option.PokrovRoomOptions{Provider: "vk_teams", Invitation: "https://calls.myteam.mail.ru/join/" + strings.Repeat("x", 24), Pairing: strings.Repeat("1", 64)}
	if !validProfile(opt) {
		t.Fatal("valid paired room rejected")
	}
	opt.TLS.Insecure = true
	if validProfile(opt) {
		t.Fatal("accepted unverified TLS")
	}
	opt.TLS.Insecure = false
	opt.Server = "example.org"
	if validProfile(opt) {
		t.Fatal("accepted a direct fallback")
	}
	opt.Server = "room.invalid"
	opt.PokrovRoom.Invitation += "\nsecond"
	if validProfile(opt) {
		t.Fatal("accepted additional pipe input")
	}
	opt.PokrovRoom.Provider = "bitrix_board"
	const boardPath = "/example.bitrix24.ru/docs/pub/s/11111111111111111111111111111111/"
	opt.PokrovRoom.Invitation = "https://bitrix24public.com" + boardPath
	if !validProfile(opt) {
		t.Fatal("valid paired Bitrix Board rejected")
	}
	opt.PokrovRoom.Invitation = "https://bitrix24public.com.other.invalid" + boardPath
	if validProfile(opt) {
		t.Fatal("accepted another Bitrix Board origin")
	}
}
