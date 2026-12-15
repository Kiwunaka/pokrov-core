package hcore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"slices"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

type candidateDial func(context.Context, string, M.Socksaddr) (net.Conn, error)

// The outer transport network does not establish support for UDP payloads.
// Keep a successful protected HTTPS result even if the UDP evidence is incomplete.
func candidateUDPStatus(ctx context.Context, networks []string, enabled bool, dial candidateDial) string {
	if !slices.Contains(networks, "udp") {
		if slices.Contains(networks, "tcp") {
			return "limited"
		}
		return ""
	}
	if !enabled {
		return ""
	}
	const budget = 650 * time.Millisecond
	if end, ok := ctx.Deadline(); ok && time.Until(end) < budget+100*time.Millisecond {
		return ""
	}
	check, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	replies := make(chan string, 2)
	for _, host := range []string{"udp-a.pokrov.space", "udp-b.pokrov.space"} {
		go func() { replies <- probeUDPAddress(check, dial, host) }()
	}
	var passed bool
	missed := 0
	for range 2 {
		switch <-replies {
		case "verified":
			passed = true
			cancel()
		case "missed":
			missed++
		}
	}
	if ctx.Err() != nil {
		return ""
	}
	if passed {
		return "verified"
	}
	if missed == 2 {
		return "limited"
	}
	return ""
}

func probeUDPAddress(ctx context.Context, dial candidateDial, host string) string {
	conn, err := dial(ctx, "udp", M.Socksaddr{Fqdn: host, Port: 40443})
	if err != nil {
		return ""
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { conn.Close(); close(done) })
	defer func() {
		if stop() {
			conn.Close()
		} else {
			<-done
		}
	}()
	var request [32]byte
	copy(request[:], "PKRUDP01")
	rand.Read(request[8:])
	if n, err := conn.Write(request[:]); err != nil || n != len(request) {
		return ""
	}
	digest := sha256.Sum256(request[:])
	var reply [17]byte
	n, err := conn.Read(reply[:])
	if err == nil && bytes.Equal(reply[:n], digest[:16]) {
		return "verified"
	}
	if ctx.Err() == context.DeadlineExceeded {
		return "missed"
	}
	return ""
}
