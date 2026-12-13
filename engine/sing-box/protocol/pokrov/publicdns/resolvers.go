// Package publicdns lists the public DNS services used by POKROV's
// standard DNS tunnel profiles. Custom DNS addresses stay explicit.
package publicdns

import (
	"net/netip"
	"runtime"
)

var (
	yandex    = netip.MustParseAddrPort("77.88.8.8:53")
	yandexAlt = netip.MustParseAddrPort("77.88.8.1:53")
	msk       = netip.MustParseAddrPort("62.76.76.62:53")
	mskAlt    = netip.MustParseAddrPort("62.76.62.76:53")
	nsdi      = netip.MustParseAddrPort("195.208.4.1:53")
	nsdiAlt   = netip.MustParseAddrPort("195.208.5.1:53")
)

// Candidates returns one address per operator, then the second addresses.
// Only the single Yandex Basic profile opts into automatic selection.
func Candidates(base netip.AddrPort) []netip.AddrPort {
	if runtime.GOOS != "windows" && runtime.GOOS != "android" {
		return nil
	}
	other := yandexAlt
	switch base {
	case yandexAlt:
		other = yandex
	case yandex:
	default:
		return nil
	}
	return []netip.AddrPort{base, msk, nsdi, other, mskAlt, nsdiAlt}
}

// IsMSKOrNSDI identifies the two services that use short TCP batches on both clients.
func IsMSKOrNSDI(address netip.AddrPort) bool {
	return address == msk || address == mskAlt || address == nsdi || address == nsdiAlt
}

// PreferUDP keeps a datagram path alongside each primary TCP resolver.
func PreferUDP(address netip.AddrPort) bool { return address == mskAlt || address == nsdiAlt }
