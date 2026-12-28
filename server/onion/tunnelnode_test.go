package onion

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"io"
	"net"
	"testing"
	"time"
)

// noopExitRouter is an ExitRouter that accepts everything and has nothing to
// send back (Fetch returns io.EOF), so relayExit's upstream goroutine exits
// immediately while the circuit stays open.
type noopExitRouter struct{}

func (noopExitRouter) Deliver([]byte) error   { return nil }
func (noopExitRouter) Fetch() ([]byte, error) { return nil, io.EOF }
func (noopExitRouter) Close() error           { return nil }

func startTestExit(t *testing.T, ctx context.Context, checker func(string) bool, router ExitRouter) string {
	t.Helper()
	exitPriv := bytes.Repeat([]byte{0x33}, 32)
	exitDH, err := ecdh.X25519().NewPrivateKey(exitPriv)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	cfg := TunnelNodeConfig{
		ExitPub:        exitDH.PublicKey().Bytes(),
		ExitPriv:       exitPriv,
		ExitRouter:     router,
		PaymentChecker: checker,
	}
	go RunTunnelNodeWithListener(ctx, l, cfg)
	return l.Addr().String()
}

// TestTunnelPaymentGateRejects verifies that a circuit whose api key fails the
// payment check is rejected: the node closes the connection and Recv fails.
func TestTunnelPaymentGateRejects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := startTestExit(t, ctx, func(string) bool { return false }, noopExitRouter{})

	circuit, err := DialTunnel(addr, nil, "unpaid")
	if err != nil {
		t.Fatalf("DialTunnel: %v", err)
	}
	defer circuit.Close()

	if _, err := circuit.Recv(); err == nil {
		t.Fatal("expected Recv to fail on a payment-rejected circuit")
	}
}

// TestTunnelPaymentGateAllows verifies that a circuit whose api key passes the
// payment check is accepted: the exit opens K and the client can send.
func TestTunnelPaymentGateAllows(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := startTestExit(t, ctx, func(string) bool { return true }, noopExitRouter{})

	// Use a real exit pub so DialTunnel can seal K for the exit.
	exitPriv := bytes.Repeat([]byte{0x33}, 32)
	exitDH, err := ecdh.X25519().NewPrivateKey(exitPriv)
	if err != nil {
		t.Fatal(err)
	}
	circuit, err := DialTunnel(addr, exitDH.PublicKey().Bytes(), "paid")
	if err != nil {
		t.Fatalf("DialTunnel: %v", err)
	}
	defer circuit.Close()

	if err := circuit.Send([]byte{0x45, 0x00, 0x00, 0x00}); err != nil {
		t.Fatalf("Send on allowed circuit: %v", err)
	}
	// Let the exit process the cell; the circuit should remain open.
	time.Sleep(100 * time.Millisecond)
}
