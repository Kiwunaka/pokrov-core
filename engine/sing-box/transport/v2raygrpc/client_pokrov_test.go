package v2raygrpc

import (
	"context"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"net"
	"testing"
	"time"
)

func TestCloseCancelsPendingDialAndAllowsNewNetwork(t *testing.T) {
	started := make(chan struct{}, 2)
	c := &Client{ctx: context.Background(), serverAddr: "localhost:1234", dialSlot: make(chan struct{}, 1), dialOptions: []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithReturnConnectionError(), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			started <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}),
	}}
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		done := make(chan error, 1)
		go func() { _, err := c.connect(ctx); done <- err }()
		select {
		case <-started:
		case <-ctx.Done():
			cancel()
			t.Fatal("no dial on new network")
		}
		wait, stop := context.WithCancel(ctx)
		stop()
		if _, err := c.connect(wait); err == nil {
			t.Fatal("cancelled caller acquired dial slot")
		}
		c.Close()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("published closed connection")
			}
		case <-ctx.Done():
			t.Fatal("close did not interrupt dial")
		}
		cancel()
	}
}
