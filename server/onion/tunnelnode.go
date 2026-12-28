package onion

import (
	"context"
	"io"
	"log"
	"net"
	"time"
)

// TunnelNodeConfig configures one tunnel node.
type TunnelNodeConfig struct {
	ListenAddr     string                   // address to listen on
	NextAddr       string                   // next hop address; "" = this node is the exit
	ExitPub        []byte                   // this node's static DH public key (exit opens K with it)
	ExitPriv       []byte                   // this node's static DH private key
	ExitRouter     ExitRouter               // exit only: forwards IP packets to the internet
	Logger         *log.Logger              // optional
	OnSetup        func(apiKey string)      // called per circuit with the api key (no logs keep it that way)
	PaymentChecker func(apiKey string) bool // optional: reject the circuit if the api key is not in service

	// BroadcastPeers lists other pool nodes to send constant-rate cover
	// traffic to. With this set, every inter-node link carries uniform
	// traffic and an observer cannot identify the exit from volume or
	// timing. BroadcastEvery is the rate; default 1s when unset.
	BroadcastPeers []string
	BroadcastEvery time.Duration
}

// RunTunnelNode listens and relays tunnel circuits until the context is done.
func RunTunnelNode(ctx context.Context, cfg TunnelNodeConfig) error {
	l, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	return RunTunnelNodeWithListener(ctx, l, cfg)
}

// RunTunnelNodeWithListener serves on an already-bound listener. Use it when
// the caller needs the bound address before the server starts accepting.
func RunTunnelNodeWithListener(ctx context.Context, l net.Listener, cfg TunnelNodeConfig) error {
	if cfg.Logger != nil {
		role := "relay"
		if cfg.NextAddr == "" {
			role = "exit"
		}
		cfg.Logger.Printf("enfarfega: tunnel node (%s) listening on %s (next: %q)", role, l.Addr(), cfg.NextAddr)
	}
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	// Broadcast shaping: constant-size, constant-rate cover traffic to every
	// peer so the exit cannot be identified from traffic patterns.
	if len(cfg.BroadcastPeers) > 0 {
		every := cfg.BroadcastEvery
		if every <= 0 {
			every = time.Second
		}
		go BroadcastCover(ctx, cfg.BroadcastPeers, every)
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleTunnelConn(conn, cfg)
	}
}

func handleTunnelConn(conn net.Conn, cfg TunnelNodeConfig) {
	defer conn.Close()

	// Read the SETUP cell.
	cell, err := UnmarshalCell(conn)
	if err != nil {
		return
	}
	if cell.Type != TypeSetupTunnel {
		return
	}
	setup, err := unsealBody(cell.Body)
	if err != nil || len(setup) < 1 {
		return
	}
	apiKeyLen := int(setup[0])
	if len(setup) < 1+apiKeyLen {
		return
	}
	apiKey := string(setup[1 : 1+apiKeyLen])
	kBox := setup[1+apiKeyLen:]
	if cfg.OnSetup != nil {
		cfg.OnSetup(apiKey)
	}
	// Payment gate: reject the circuit if the api key is not in service. The
	// entry sees this first; relays re-check defensively (same result).
	if cfg.PaymentChecker != nil && !cfg.PaymentChecker(apiKey) {
		return
	}

	if cfg.NextAddr == "" {
		// EXIT: open K, then relay between the circuit and the internet.
		wrapKey := DeriveKey(cfg.ExitPub, tunnelKeyInfo)
		K, err := OpenCircuitKey(wrapKey, kBox)
		if err != nil {
			return
		}
		relayExit(conn, K, cfg)
		return
	}

	// RELAY: dial the next hop, forward the SETUP, then relay both directions.
	down, err := net.Dial("tcp", cfg.NextAddr)
	if err != nil {
		return
	}
	defer down.Close()
	if err := writeCell(down, cell); err != nil {
		return
	}
	relayBidir(conn, down)
}

// relayBidir copies bytes both ways between two connections. Cells are fixed
// size, so byte-stream copying preserves framing end to end.
func relayBidir(up, down net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(down, up); done <- struct{}{} }()
	go func() { io.Copy(up, down); done <- struct{}{} }()
	<-done
	<-done
}

// relayExit bridges a tunnel circuit with the internet via an ExitRouter.
func relayExit(conn net.Conn, K []byte, cfg TunnelNodeConfig) {
	router := cfg.ExitRouter
	if router == nil {
		return
	}
	defer router.Close()

	done := make(chan struct{}, 2)
	// Downstream: read tunnel cells from the circuit, deliver IP packets to the
	// router (which forwards them to the internet).
	go func() {
		for {
			cell, err := UnmarshalCell(conn)
			if err != nil {
				break
			}
			if cell.Type != TypeTunnelData {
				continue
			}
			sealed, err := unsealBody(cell.Body)
			if err != nil {
				continue
			}
			plain, err := Open(K, sealed)
			if err != nil || len(plain) == 0 {
				continue
			}
			if err := router.Deliver(plain[1:]); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	// Upstream: read IP packets from the router (internet responses), seal them,
	// write them back to the circuit.
	go func() {
		for {
			pkt, err := router.Fetch()
			if err != nil {
				break
			}
			plain := make([]byte, 1+len(pkt))
			plain[0] = 1
			copy(plain[1:], pkt)
			sealed, err := Seal(K, plain)
			if err != nil {
				continue
			}
			body, err := sealBody(sealed)
			if err != nil {
				continue
			}
			if err := writeCell(conn, Cell{Type: TypeTunnelData, Body: body}); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// ExitRouter forwards IP packets between a tunnel and the internet.
type ExitRouter interface {
	Deliver(pkt []byte) error // tunnel -> internet
	Fetch() ([]byte, error)   // internet -> tunnel
	Close() error
}
