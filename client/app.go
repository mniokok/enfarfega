package main

import (
	"context"
	"os"
	"time"

	"github.com/mniokok/enfarfega/client/internal/config"
	"github.com/mniokok/enfarfega/server/onion"
)

// App is the Wails-bound application object.
type App struct {
	ctx    context.Context
	status string // "disconnected" | "connected"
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
	st := State{Status: a.status, Settings: fixedSettings}
	if cfg, err := config.Load(configPath()); err == nil && len(cfg.Path) > 0 {
		st.Entry = cfg.Path[0].Address
		for _, h := range cfg.Path {
			st.Hops = append(st.Hops, h.Address)
		}
	}
	return st
}

// Connect sends one payload through the configured path. Prototype
// semantics: the circuit is exercised for real (CREATE + DH per hop);
// a persistent tunnel comes with M3.
func (a *App) Connect() (State, error) {
	cfg, err := config.Load(configPath())
	if err != nil {
		a.status = "disconnected"
		return a.GetState(), err
	}
	hops, err := cfg.Hops()
	if err != nil {
		a.status = "disconnected"
		return a.GetState(), err
	}
	entry := cfg.Path[0].Address
	payload := []byte("enfarfega connect " + time.Now().UTC().Format(time.RFC3339))
	if err := onion.SendClientPayload(entry, payload, hops, cfg.APIKey); err != nil {
		a.status = "disconnected"
		return a.GetState(), err
	}
	a.status = "connected"
	return a.GetState(), nil
}

// Disconnect resets the status. Prototype: no persistent tunnel yet, so
// disconnecting only resets the indicator.
func (a *App) Disconnect() State {
	a.status = "disconnected"
	return a.GetState()
}