package onion

import (
	"context"
	"net"
	"time"
)

// BroadcastCover sends one cover cell to every address in peers at a constant
// rate, independent of real traffic.
//
// This is the broadcast shaping: cells are fixed size (512 bytes) and emitted
// at a fixed rate, so every inter-node link carries uniform traffic no matter
// which role the nodes play. An observer watching the pool cannot tell which
// node is the exit from volume or timing — cover cells and real cells are
// indistinguishable, and every node talks to every other node.
//
// Cover cells carry no circuit state: receivers discard them (the tunnel
// handler expects a SETUP first and drops anything else).
func BroadcastCover(ctx context.Context, peers []string, every time.Duration) {
	if len(peers) == 0 || every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cell := Cell{Type: TypeCover}
			b := cell.Marshal()
			for _, addr := range peers {
				conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					continue // a down peer does not slow the broadcast
				}
				conn.Write(b)
				conn.Close()
			}
		}
	}
}
