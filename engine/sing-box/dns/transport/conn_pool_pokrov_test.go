package transport

import (
	"context"
	"testing"
)

func TestSharedTimeoutDrainsOtherDNSQueries(t *testing.T) {
	closed := map[int]bool{}
	pool := NewConnPool(ConnPoolOptions[int]{Mode: ConnPoolSingle, IsAlive: func(n int) bool { return !closed[n] }, Close: func(n int, _ error) { closed[n] = true }})
	defer pool.Close()
	next := 0
	acquire := func() int {
		n, _, err := pool.Acquire(context.Background(), func(context.Context) (int, error) { next++; return next, nil })
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	a, b := acquire(), acquire()
	pool.Release(a, false)
	pool.CloseIdle()
	if a != b || closed[b] {
		t.Fatal("timeout interrupted sibling query")
	}
	c := acquire()
	if c == a {
		t.Fatal("stalled connection reused")
	}
	pool.Release(b, true)
	if !closed[b] || closed[c] {
		t.Fatal("wrong connection retired")
	}
	pool.Release(c, true)
	pool.CloseIdle()
	if !closed[c] {
		t.Fatal("idle connection retained")
	}
}
