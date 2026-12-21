package adapter

import (
	"context"
	"github.com/sagernet/sing/service"
)

// Use the physical link's advertised MTU, never transient packet loss.
// Reserve room for IPv6, UDP and WireGuard and preserve the IPv6 minimum.
func TunnelMTU(ctx context.Context, configured uint32, detour bool) uint32 {
	if configured != 0 {
		return configured
	}
	if detour {
		return 1280
	}
	if manager := service.FromContext[NetworkManager](ctx); manager != nil && manager.InterfaceMonitor() != nil {
		if link := manager.DefaultNetworkInterface(); link != nil && link.MTU > 0 {
			return linkTunnelMTU(link.MTU)
		}
	}
	return 1408
}

func linkTunnelMTU(mtu int) uint32 { return uint32(max(1280, min(1408, mtu-80))) }
