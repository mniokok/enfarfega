package main

import (
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mniokok/enfarfega/server/onion"
)

// TestAppConnectDisconnect exercises the GUI tunnel wiring end-to-end: it runs
// a 3-node circuit in-process, points the App at it, and checks that Connect
// brings the tunnel up and Disconnect tears it down.
func TestAppConnectDisconnect(t *testing.T) {
	// --- exit node (test DH key) ---
	exitPriv := make([]byte, 32)
	for i := range exitPriv {
		exitPriv[i] = 0x33
	}
	exitDH, err := ecdh.X25519().NewPrivateKey(exitPriv)
	if err != nil {
		t.Fatal(err)
	}
	exitPub := exitDH.PublicKey().Bytes()

	exitRouter, err := onion.NewTunExitRouter("enf-exit-test")
	if err != nil {
		t.Skipf("tun unavailable: %v", err)
	}
	if err := onion.TunAddr("enf-exit-test", "10.200.0.1/24"); err != nil {
		t.Skipf("tun addr: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go onion.RunTunnelNode(ctx, onion.TunnelNodeConfig{
		ListenAddr: "127.0.0.1:9301",
		NextAddr:   "127.0.0.1:9302",
	})
	go onion.RunTunnelNode(ctx, onion.TunnelNodeConfig{
		ListenAddr: "127.0.0.1:9302",
		NextAddr:   "127.0.0.1:9303",
	})
	go onion.RunTunnelNode(ctx, onion.TunnelNodeConfig{
		ListenAddr: "127.0.0.1:9303",
		ExitPriv:   exitPriv,
		ExitPub:    exitPub,
		ExitRouter: exitRouter,
	})
	time.Sleep(300 * time.Millisecond) // let listeners bind

	// --- config pointing at the entry ---
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfgJSON := `{"api_key":"test","path":[` +
		`{"address":"127.0.0.1:9301","dhpub":"` + hex.EncodeToString(rep(0x11, 32)) + `"},` +
		`{"address":"127.0.0.1:9302","dhpub":"` + hex.EncodeToString(rep(0x22, 32)) + `"},` +
		`{"address":"127.0.0.1:9303","dhpub":"` + hex.EncodeToString(exitPub) + `"}` +
		`]}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ENFARFEGA_CONFIG", cfgPath)

	app := NewApp()
	app.startup(ctx)

	st, err := app.Connect()
	if err != nil {
		t.Fatalf("Connect: %v (msg=%q)", err, st.Message)
	}
	if st.Status != "connected" {
		t.Fatalf("status = %q, want connected", st.Status)
	}
	if len(st.Hops) != 3 {
		t.Fatalf("hops = %d, want 3", len(st.Hops))
	}

	// Connect twice is idempotent.
	st2, err := app.Connect()
	if err != nil {
		t.Fatalf("second Connect: %v", err)
	}
	if st2.Status != "connected" {
		t.Fatalf("second status = %q, want connected", st2.Status)
	}

	st = app.Disconnect()
	if st.Status != "disconnected" {
		t.Fatalf("status = %q, want disconnected", st.Status)
	}
}

func rep(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
