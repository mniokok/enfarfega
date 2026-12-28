// Package config loads the enfarfega client configuration.
package config

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/mniokok/enfarfega/server/onion"
)

// HopConfig is one hop in the JSON config.
type HopConfig struct {
	Address string `json:"address"`
	DHPub   string `json:"dhpub"` // hex-encoded 32-byte X25519 public key
}

// Config is the client configuration file.
type Config struct {
	APIKey string      `json:"api_key"`
	Path   []HopConfig `json:"path"`
}

// Load reads and validates the config at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if len(cfg.Path) == 0 {
		return nil, fmt.Errorf("enfarfega: config path is empty")
	}
	return &cfg, nil
}

// Hops converts the config path into onion hops (entry first).
func (c *Config) Hops() ([]onion.Hop, error) {
	hops := make([]onion.Hop, len(c.Path))
	for i, h := range c.Path {
		pub, err := hex.DecodeString(h.DHPub)
		if err != nil {
			return nil, fmt.Errorf("enfarfega: hop %d: bad dhpub: %w", i, err)
		}
		next := ""
		if i < len(hops)-1 {
			next = c.Path[i+1].Address
		}
		hops[i] = onion.Hop{NextAddr: next, DHPub: pub}
	}
	return hops, nil
}