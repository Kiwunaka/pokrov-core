package room

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"regexp"
	"strconv"
	"sync"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/proxy"
)

var rtcInvites = map[string]*regexp.Regexp{
	"mtslink": regexp.MustCompile(`^https://my\.mts-link\.ru/j/[0-9]{1,20}/[a-zA-Z0-9_-]{1,96}$`),
	"ktalk":   regexp.MustCompile(`^https://[a-z0-9][a-z0-9-]{0,62}\.ktalk\.ru/[a-z0-9]{1,96}$`),
}

// One authenticated room per outbound, shared by every VLESS and XUDP stream.
type RTC struct {
	*dialer
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	worker *session
	socks  proxy.ContextDialer
}

func NewRTC(ctx context.Context, o option.VLESSOutboundOptions) (*RTC, error) {
	p := o.PokrovRoom
	if !RTCEnabled || p == nil || rtcInvites[p.Provider] == nil || !rtcInvites[p.Provider].MatchString(p.Invitation) ||
		len(p.Pairing) != 64 || o.Server != "room.invalid" || o.ServerPort != 443 || o.Detour != "" || o.Transport != nil ||
		o.Flow != "xtls-rprx-vision" || o.PacketEncoding == nil || *o.PacketEncoding != "xudp" ||
		o.TLS == nil || !o.TLS.Enabled || o.TLS.Insecure || o.TLS.ServerName == "" || o.TLS.Reality == nil || !o.TLS.Reality.Enabled {
		return nil, errors.New("invalid RTC profile")
	}
	if _, err := hex.DecodeString(p.Pairing); err != nil {
		return nil, errors.New("invalid RTC pairing")
	}
	d, err := newHelper(ctx, *p, "rtc")
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	return &RTC{dialer: d, ctx: life, cancel: cancel}, nil
}

func (r *RTC) ready(ctx context.Context) (proxy.ContextDialer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	if r.worker != nil {
		select {
		case <-r.worker.done:
			r.worker.Close()
			r.worker = nil
		default:
			return r.socks, nil
		}
	}
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		return nil, e
	}
	pass := hex.EncodeToString(b[:])
	start, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(r.ctx, cancel)
	defer stop()
	worker, port, err := r.start(start, "\n"+pass)
	if err != nil {
		return nil, err
	}
	auth := &proxy.Auth{User: "pokrov", Password: pass}
	s, err := proxy.SOCKS5("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), auth, proxy.Direct)
	if err != nil {
		worker.Close()
		return nil, err
	}
	r.worker, r.socks = worker, s.(proxy.ContextDialer)
	return r.socks, nil
}

func (r *RTC) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if network != "tcp" || dest.Fqdn != "room.invalid" || dest.Port != 443 {
		return nil, os.ErrInvalid
	}
	via, err := r.ready(ctx)
	if err != nil {
		return nil, err
	}
	return via.DialContext(ctx, "tcp", dest.String())
}

func (r *RTC) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.worker != nil {
		r.worker.Close()
		r.worker = nil
		r.socks = nil
	}
}

func (r *RTC) Close() error {
	r.cancel()
	r.Reset()
	return nil
}
