package wireguard

import (
	"slices"
	"testing"
)

func TestWarpPortsHonorPinAndBoundCandidates(t *testing.T) {
	offered := []int{0, 70000, 900, 900, 901, 902, 903}
	if !slices.Equal(warpPorts(0, offered), []uint16{900, 901, 902}) || !slices.Equal(warpPorts(904, offered), []uint16{904}) {
		t.Fatal("unexpected WARP ports")
	}
}
