package avito

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p1neappleXpress/OpenFlux/transport"
	"golang.org/x/time/rate"
)

type dialContext func(context.Context, string, string) (net.Conn, error)

type carrier struct {
	*transport.BaseTransport
	cancel context.CancelFunc
	tx     avitoWS
	rx     avitoWS
	stripe *transport.StripedTransport
}

func newCarrier(ctx context.Context, stopPair context.CancelCauseFunc, rooms []string, dial dialContext) *carrier {
	ctx, cancel := context.WithCancel(ctx)
	c := &carrier{
		BaseTransport: transport.NewBaseTransport(transport.DefaultConfig()),
		cancel:        cancel,
		tx:            avitoWS{roomID: rooms[1], ctx: ctx, dial: dial, stopPair: stopPair, wake: make(chan struct{}, 1), sendQueue: make(chan []byte, 256)},
		rx:            avitoWS{roomID: rooms[0], ctx: ctx, dial: dial, stopPair: stopPair},
	}
	c.stripe = newStripe(c)
	return c
}

func (c *carrier) Start() error {
	if err := c.BaseTransport.Start(); err != nil {
		return err
	}
	if err := c.stripe.Start(); err != nil {
		return err
	}
	go c.tx.run()
	go c.rx.run()
	c.SetConnected(true)
	return nil
}

func (c *carrier) Stop() error {
	c.cancel()
	_ = c.stripe.Stop()
	return c.BaseTransport.Stop()
}

func (c *carrier) Send(packet []byte) error {
	return c.stripe.Send(packet)
}

func (c *carrier) IsConnected() bool {
	return c.BaseTransport.IsConnected() && c.tx.connected.Load() && c.rx.connected.Load()
}

// Both sockets share the provider's connection quota, including room joins.
var processGate = dialGate{budget: rate.NewLimiter(rate.Every(12*time.Second), 4)}

type dialGate struct {
	budget *rate.Limiter
	mu     sync.Mutex
	next   time.Time
}

func (g *dialGate) wait(ctx context.Context) bool {
	if g.budget.Wait(ctx) != nil {
		return false
	}
	for ctx.Err() == nil {
		g.mu.Lock()
		now := time.Now()
		delay := g.next.Sub(now)
		if delay <= 0 {
			g.next = now.Add(250 * time.Millisecond)
			g.mu.Unlock()
			return true
		}
		g.mu.Unlock()
		if !sleepCtx(ctx, delay) {
			return false
		}
	}
	return false
}

func (g *dialGate) limited(retry time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.next = time.Now().Add(max(time.Until(g.next), retry, 30*time.Second))
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.Atoi(value); err == nil {
		return time.Duration(min(max(seconds, 0), 600)) * time.Second
	}
	if stamp, err := http.ParseTime(value); err == nil {
		return min(max(stamp.Sub(now), 0), 10*time.Minute)
	}
	return 0
}
