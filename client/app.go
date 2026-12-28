package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"

	"github.com/mniokok/enfarfega/client/internal/config"
	"github.com/mniokok/enfarfega/server/onion"
)

// tunName and tunCIDR are the local TUN device used by the GUI tunnel. They
// match the exit's configured client subnet (10.100.0.0/24) so return traffic
// routes back through the exit TUN.
const (
	tunName = "enf-client"
	tunCIDR = "10.100.0.2/24"
)

// App is the Wails-bound application object. It owns the real VPN tunnel:
// Connect brings up a persistent bidirectional circuit bridged to a local TUN;
// Disconnect tears it down.
type App struct {
	ctx    context.Context
	mu     sync.Mutex
	status string // "disconnected" | "connected"
	msg    string // last status message (error or info)
	cancel context.CancelFunc
	tunnel *onion.TunnelClient
	hops   []string // hop addresses of the current selection (for display)
}

// NewApp creates the app.
func NewApp() *App { return &App{status: "disconnected"} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// configPath returns the config file location.
func configPath() string {
	if p := os.Getenv("ENFARFEGA_CONFIG"); p != "" {
		return p
	}
	return "config.json"
}

// State is the GUI snapshot.
type State struct {
	Status   string   `json:"status"`
	Entry    string   `json:"entry"`
	Hops     []string `json:"hops"`
	Settings []string `json:"settings"`
	Message  string   `json:"message"`
}

// fixedSettings is the privacy posture: always on, never negotiable.
// Users choose enfarfega because they want maximum privacy — there is
// nothing to turn off and nothing to tune.
var fixedSettings = []string{
	"No logs by architecture",
	"Cover traffic always on",
	"SEV-SNP attestation required",
	"Route rule: entry or exit is ours",
	"Reproducible, verifiable images",
	"Crypto payments — no accounts, no email",
}

// GetState returns the current GUI state.
func (a *App) GetState() State {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stateLocked()
}

// Connect brings up the real VPN tunnel: it dials the entry node, performs the
// circuit handshake, creates the local TUN, routes traffic through it, and
// runs the bidirectional bridge in the background.
//
// Requires root (TUN device + ip routing). If the tunnel later drops, the
// status flips back to "disconnected" and Message explains why.
func (a *App) Connect() (State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.tunnel != nil {
		return a.stateLocked(), nil // already connected
	}
	cfg, err := config.Load(configPath())
	if err != nil {
		a.status = "disconnected"
		a.msg = err.Error()
		return a.stateLocked(), err
	}
	hops, err := cfg.SelectPath()
	if err != nil {
		a.status = "disconnected"
		a.msg = err.Error()
		return a.stateLocked(), err
	}
	if len(hops) == 0 {
		err := errors.New("enfarfega: config path is empty")
		a.status = "disconnected"
		a.msg = err.Error()
		return a.stateLocked(), err
	}

	entry := hops[0].Address
	exitPub, err := hex.DecodeString(hops[len(hops)-1].DHPub)
	if err != nil {
		a.status = "disconnected"
		a.msg = "bad exit dhpub: " + err.Error()
		return a.stateLocked(), err
	}

	circuit, err := onion.DialTunnel(entry, exitPub, cfg.APIKey)
	if err != nil {
		a.status = "disconnected"
		a.msg = "dial: " + err.Error()
		return a.stateLocked(), err
	}
	tun, err := onion.NewTunnelClient(tunName, circuit)
	if err != nil {
		circuit.Close()
		a.status = "disconnected"
		a.msg = "tun: " + err.Error()
		return a.stateLocked(), err
	}
	if err := onion.TunAddr(tunName, tunCIDR); err != nil {
		tun.Close()
		a.status = "disconnected"
		a.msg = "tun addr: " + err.Error()
		return a.stateLocked(), err
	}
	// Best-effort default route; a pre-existing default (another VPN) is not
	// fatal — specific routes can still be used.
	drErr := exec.Command("ip", "route", "add", "default", "dev", tunName).Run()

	ctx, cancel := context.WithCancel(a.ctx)
	a.cancel = cancel
	a.tunnel = tun
	a.hops = make([]string, len(hops))
	for i, h := range hops {
		a.hops[i] = h.Address
	}
	a.status = "connected"
	a.msg = "tunnel up via " + entry
	if drErr != nil {
		a.msg += " (default route not set: " + drErr.Error() + "; use specific routes)"
	}

	go func() {
		runErr := tun.Run(ctx)
		a.mu.Lock()
		if a.tunnel == tun { // still the current tunnel
			a.tunnel = nil
			a.cancel = nil
			a.status = "disconnected"
			if runErr != nil {
				a.msg = "tunnel dropped: " + runErr.Error()
			}
		}
		a.mu.Unlock()
	}()

	return a.stateLocked(), nil
}

// Disconnect tears down the tunnel and removes the default route.
func (a *App) Disconnect() State {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.cancel != nil {
		a.cancel()
	}
	if a.tunnel != nil {
		a.tunnel.Close()
		a.tunnel = nil
		a.cancel = nil
	}
	exec.Command("ip", "route", "del", "default", "dev", tunName).Run()
	a.status = "disconnected"
	a.msg = "disconnected"
	return a.stateLocked()
}

func (a *App) stateLocked() State {
	st := State{Status: a.status, Message: a.msg, Settings: fixedSettings}
	if len(a.hops) > 0 {
		st.Entry = a.hops[0]
		st.Hops = a.hops
		return st
	}
	if cfg, err := config.Load(configPath()); err == nil {
		if cfg.UsePool() {
			st.Entry = fmt.Sprintf("pool: %d nodes (epoch %d)", len(cfg.Pool.Nodes), cfg.Pool.Epoch)
		} else if len(cfg.Path) > 0 {
			st.Entry = cfg.Path[0].Address
			for _, h := range cfg.Path {
				st.Hops = append(st.Hops, h.Address)
			}
		}
	}
	return st
}
