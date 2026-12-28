package main

import (
	"context"
	"os"

	"github.com/mniokok/enfarfega/client/internal/config"
	"github.com/mniokok/enfarfega/server/onion"
)

// App is the Wails-bound application object.
type App struct {
	ctx context.Context
}

// NewApp creates the app.
func NewApp() *App { return &App{} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// configPath returns the config file location.
func configPath() string {
	if p := os.Getenv("ENFARFEGA_CONFIG"); p != "" {
		return p
	}
	return "config.json"
}

// Send sends the payload through the configured path and returns a status
// message for the GUI.
func (a *App) Send(payload string) (string, error) {
	cfg, err := config.Load(configPath())
	if err != nil {
		return "", err
	}
	hops, err := cfg.Hops()
	if err != nil {
		return "", err
	}
	entry := cfg.Path[0].Address
	if err := onion.SendClientPayload(entry, []byte(payload), hops, cfg.APIKey); err != nil {
		return "", err
	}
	return "sent through " + entry, nil
}

// Status reports the configured entry hop (no traffic revealed).
func (a *App) Status() (string, error) {
	cfg, err := config.Load(configPath())
	if err != nil {
		return "", err
	}
	return "entry: " + cfg.Path[0].Address + ", hops: " + itoa(len(cfg.Path)), nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}