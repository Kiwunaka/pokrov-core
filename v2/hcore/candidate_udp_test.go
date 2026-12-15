package hcore

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestCandidateUDPStatus(t *testing.T) {
	// Existing Windows service versions recognize the success prefix in their journal.
	result := CandidateProbeResult{Success: true, UDPStatus: "limited"}
	if !strings.HasPrefix(result.JSON(), `{"success":true,"failure_kind":"","duration_ms":`) {
		t.Fatal("Windows success prefix changed")
	}
	networks := []string{"tcp", "udp"}
	if candidateUDPStatus(t.Context(), networks, false, nil) != "" ||
		candidateUDPStatus(t.Context(), []string{"tcp"}, false, nil) != "limited" {
		t.Fatal("unannounced responder or TCP-only route misclassified")
	}
	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if candidateUDPStatus(short, networks, true, nil) != "" {
		t.Fatal("insufficient remaining time must not downgrade HTTPS")
	}
	for _, tc := range []struct{ a, b, want string }{
		{"bad", "ok", "verified"}, {"ok", "timeout", "verified"}, {"timeout", "timeout", "limited"},
		{"bad", "timeout", ""}, {"cancel", "timeout", ""},
	} {
		t.Run(tc.a+"-"+tc.b, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dial := func(_ context.Context, network string, to M.Socksaddr) (net.Conn, error) {
				mode := map[string]string{"udp-a.pokrov.space": tc.a, "udp-b.pokrov.space": tc.b}[to.Fqdn]
				if network != "udp" || to.Port != 40443 || mode == "" {
					t.Error("wrong UDP target")
					return nil, net.ErrClosed
				}
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					var packet [32]byte
					if _, err := io.ReadFull(server, packet[:]); err != nil {
						return
					}
					switch mode {
					case "ok":
						digest := sha256.Sum256(packet[:])
						server.Write(digest[:16])
					case "bad":
						server.Write(packet[:16])
					case "timeout":
						server.Read(packet[:])
					case "cancel":
						cancel()
					}
				}()
				return client, nil
			}
			if got := candidateUDPStatus(ctx, networks, true, dial); got != tc.want {
				t.Errorf("status %q, want %q", got, tc.want)
			}
		})
	}
}
