package onion

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// coverCounter is a stub peer that counts cover cells it receives.
type coverCounter struct {
	l     net.Listener
	mu    sync.Mutex
	count int
	sizes []int
}

func newCoverCounter(t *testing.T) *coverCounter {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &coverCounter{l: l}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			cell, err := UnmarshalCell(conn)
			if err == nil {
				c.mu.Lock()
				if cell.Type == TypeCover {
					c.count++
					c.sizes = append(c.sizes, len(cell.Marshal()))
				}
				c.mu.Unlock()
			}
			conn.Close()
		}
	}()
	t.Cleanup(func() { l.Close() })
	return c
}

func (c *coverCounter) addr() string { return c.l.Addr().String() }

func (c *coverCounter) get() (int, []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count, c.sizes
}

// TestBroadcastCoverSendsToAllPeers verifies that every peer receives cover
// cells at the configured rate, and that cells are fixed size.
func TestBroadcastCoverSendsToAllPeers(t *testing.T) {
	a := newCoverCounter(t)
	b := newCoverCounter(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go BroadcastCover(ctx, []string{a.addr(), b.addr()}, 20*time.Millisecond)

	time.Sleep(300 * time.Millisecond)

	ca, sizesA := a.get()
	cb, _ := b.get()
	if ca < 5 || cb < 5 {
		t.Fatalf("expected >=5 cover cells at each peer, got a=%d b=%d", ca, cb)
	}
	// Rough rate check: 300ms / 20ms = ~15 ticks; allow slack.
	if ca > 40 || cb > 40 {
		t.Fatalf("too many cover cells (rate not constant?): a=%d b=%d", ca, cb)
	}
	for _, s := range sizesA {
		if s != 512 {
			t.Fatalf("cover cell size = %d, want 512 (constant size)", s)
		}
	}
}

// TestBroadcastCoverDiscardedByNode verifies that a cover cell arriving at a
// tunnel node is discarded gracefully: the node closes the connection without
// treating it as a circuit.
func TestBroadcastCoverDiscardedByNode(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go RunTunnelNodeWithListener(ctx, l, TunnelNodeConfig{})

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	cell := Cell{Type: TypeCover}
	if _, err := conn.Write(cell.Marshal()); err != nil {
		t.Fatal(err)
	}
	// The node should close the connection; reads must not block forever.
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected the cover connection to be closed, but read succeeded")
	}
}

// TestTunnelNodeBroadcastPeers verifies end-to-end that a tunnel node with
// BroadcastPeers emits cover traffic to every peer.
func TestTunnelNodeBroadcastPeers(t *testing.T) {
	a := newCoverCounter(t)
	b := newCoverCounter(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go RunTunnelNodeWithListener(ctx, l, TunnelNodeConfig{
		BroadcastPeers: []string{a.addr(), b.addr()},
		BroadcastEvery: 20 * time.Millisecond,
	})

	time.Sleep(300 * time.Millisecond)

	ca, _ := a.get()
	cb, _ := b.get()
	if ca < 5 || cb < 5 {
		t.Fatalf("expected >=5 cover cells at each peer, got a=%d b=%d", ca, cb)
	}
}
