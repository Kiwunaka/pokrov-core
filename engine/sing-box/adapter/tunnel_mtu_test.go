package adapter

import (
	"context"
	"testing"
)

func TestLinkMTURespectsTunnelLimits(t *testing.T) {
	if linkTunnelMTU(1500) != 1408 || linkTunnelMTU(1440) != 1360 || linkTunnelMTU(1300) != 1280 || TunnelMTU(context.Background(), 1320, true) != 1320 {
		t.Fatal("invalid tunnel MTU")
	}
}
