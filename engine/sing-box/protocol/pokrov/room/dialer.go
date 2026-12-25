// Package room opens the bundled, per-installation room client for HY2.
// The client only accepts connections from the port reserved by this process.
package room

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/pokrov/slipstream"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var invitations = map[string]*regexp.Regexp{
	"vk_teams":     regexp.MustCompile("^https://calls\\.myteam\\.mail\\.ru/join/[A-Za-z0-9_-]{20,256}$"),
	"yandex_board": regexp.MustCompile("^https://boards\\.yandex\\.ru/whiteboard/\\?hash=[a-f0-9]{32}$"),
	"bitrix_board": regexp.MustCompile(`^https://bitrix24public\.com/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.bitrix24\.ru/docs/pub/s/[a-f0-9]{32}/?$`),
}

type dialer struct {
	client  string
	options option.PokrovRoomOptions
}

func validProfile(o option.Hysteria2OutboundOptions) bool {
	p := o.PokrovRoom
	if p == nil || invitations[p.Provider] == nil || !invitations[p.Provider].MatchString(p.Invitation) || len(p.Pairing) != 64 {
		return false
	}
	_, err := hex.DecodeString(p.Pairing)
	return err == nil && o.Server == "room.invalid" && o.ServerPort == 443 && len(o.ServerPorts) == 0 && o.Detour == "" && o.Realm == nil &&
		o.TLS != nil && o.TLS.Enabled && !o.TLS.Insecure && o.TLS.ServerName != "" && o.Password != "" && o.DisablePathMTUDiscovery
}

func NewDialer(ctx context.Context, o option.Hysteria2OutboundOptions) (N.Dialer, error) {
	if !validProfile(o) {
		return nil, errors.New("invalid room profile")
	}
	return newHelper(ctx, *o.PokrovRoom, "room")
}

func newHelper(ctx context.Context, profile option.PokrovRoomOptions, kind string) (*dialer, error) {
	// Both helpers live in the host's immutable native library directory.
	sibling := string(service.FromContext[slipstream.ExecutablePath](ctx))
	name := map[string]string{"android": "libpokrov_" + kind + ".so", "windows": "pokrov-" + kind + ".exe"}[runtime.GOOS]
	if name == "" || !filepath.IsAbs(sibling) {
		return nil, errors.New("room client unavailable")
	}
	path := filepath.Join(filepath.Dir(sibling), name)
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("room client missing")
	}
	return &dialer{path, profile}, nil
}

func (d *dialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

type session struct {
	net.Conn
	cmd   *exec.Cmd
	input io.WriteCloser
	done  chan struct{}
	once  sync.Once
}

func (s *session) Close() error {
	s.once.Do(func() {
		if s.Conn != nil {
			s.Conn.Close()
		}
		// Closing the private pipe lets the worker finish its own pending cleanup.
		s.input.Close()
		select {
		case <-s.done:
		case <-time.After(2 * time.Second):
			s.cmd.Process.Kill()
			<-s.done
		}
	})
	return nil
}

func readyPort(output io.Reader) uint16 {
	sc := bufio.NewScanner(output)
	for sc.Scan() {
		if value, ok := strings.CutPrefix(sc.Text(), "ready "); ok {
			n, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return 0
			}
			return uint16(n)
		}
	}
	return 0
}

func (d *dialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network != "udp" || destination.Fqdn != "room.invalid" || destination.Port != 443 {
		return nil, os.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, port, err := d.start(ctx, "")
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, errors.New("room socket unavailable")
	}
	s.Conn = c
	if _, err = fmt.Fprintln(s.input, c.LocalAddr().(*net.UDPAddr).Port); err != nil {
		return nil, errors.New("room binding failed")
	}
	ok = true
	// HY2 cancels its dial context as soon as the handshake succeeds.
	// The returned connection now owns the worker until Close.
	go func() { <-s.done; c.Close() }()
	return s, nil
}

func (d *dialer) start(ctx context.Context, extra string) (*session, uint16, error) {
	cmd := exec.Command(d.client, "-managed")
	hideWindow(cmd)
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, 0, errors.New("room input unavailable")
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return nil, 0, errors.New("room output unavailable")
	}
	if cmd.Start() != nil {
		input.Close()
		output.Close()
		return nil, 0, errors.New("room client failed to start")
	}
	s := &session{cmd: cmd, input: input, done: make(chan struct{})}
	connected := false
	defer func() {
		if !connected {
			s.Close()
		}
	}()
	ready := make(chan uint16, 1)
	go func() {
		ready <- readyPort(output)
		// Drain and discard output. Child diagnostics must never enter VPN logs.
		io.Copy(io.Discard, output)
		cmd.Wait()
		close(s.done)
	}()
	if _, err = fmt.Fprintln(input, d.options.Invitation+"\n"+d.options.Pairing+extra); err != nil {
		return nil, 0, errors.New("room setup failed")
	}
	var port uint16
	select {
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	case <-time.After(35 * time.Second):
		return nil, 0, errors.New("room connection timed out")
	case port = <-ready:
		if port == 0 {
			return nil, 0, errors.New("room peer unavailable")
		}
	}
	connected = true
	return s, port, nil
}
