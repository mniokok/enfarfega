// Package config loads the enfarfega client configuration.
package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/mniokok/enfarfega/pool"
	"github.com/mniokok/enfarfega/server/onion"
)

// HopConfig is one hop in the JSON config.
type HopConfig struct {
	Address string `json:"address"`
	DHPub   string `json:"dhpub"` // hex-encoded 32-byte X25519 public key
}

// Config is the client configuration file. It supports two modes:
//
//   - Static: Path lists the hops explicitly (MVP and testing).
//   - Pool: Pool is the operator-signed node list. The client pins
//     OperatorPub and verifies the pool signature on load; SelectPath then
//     picks the hops. Key rotation: the operator re-signs the list with a
//     bumped epoch and clients re-fetch the config.
//
// ExpectedMeasurement, when set, restricts path selection to nodes whose
// attestation measurement matches it (the golden-image baseline from the
// reproducible build): per-hop attestation at connect time.
type Config struct {
	APIKey      string         `json:"api_key"`
	Path        []HopConfig    `json:"path,omitempty"`
	Pool        *pool.PoolList `json:"pool,omitempty"`
	OperatorPub string         `json:"operator_pub,omitempty"` // pinned operator key (hex)
	Hops        int            `json:"hops,omitempty"`         // desired path length (0 = pool.DefaultHops)

	ExpectedMeasurement string `json:"expected_measurement,omitempty"` // required measurement baseline (hex)
}

// Load reads and validates the config at path. When a pool is present its
// signature is verified against the pinned operator key; a pool without a
// pinned key is rejected.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.Pool != nil {
		if cfg.OperatorPub == "" {
			return nil, fmt.Errorf("enfarfega: config has a pool but no pinned operator_pub")
		}
		opPub, err := hex.DecodeString(cfg.OperatorPub)
		if err != nil {
			return nil, fmt.Errorf("enfarfega: bad operator_pub: %w", err)
		}
		if err := cfg.Pool.Verify(opPub); err != nil {
			return nil, fmt.Errorf("enfarfega: pool: %w", err)
		}
	} else if len(cfg.Path) == 0 {
		return nil, fmt.Errorf("enfarfega: config path is empty")
	}
	return &cfg, nil
}

// UsePool reports whether the config carries a usable signed pool.
func (c *Config) UsePool() bool { return c.Pool != nil && len(c.Pool.Nodes) > 0 }

// PoolEpoch returns the pool epoch (0 when there is no pool). The epoch
// bumps on key rotation: the operator re-signs the node list and clients
// re-fetch the config.
func (c *Config) PoolEpoch() int {
	if c.Pool == nil {
		return 0
	}
	return c.Pool.Epoch
}

// SelectPath picks the path to use. In pool mode it runs pool.SelectPath
// (weight-biased, distinct nodes, country diversity) against crypto/rand and
// returns the chosen hops; in static mode it returns the configured path.
//
// When ExpectedMeasurement is set, only nodes whose attestation measurement
// matches it are selectable (per-hop attestation at connect time). If too
// few nodes match, SelectPath fails rather than silently using an unattested
// hop.
func (c *Config) SelectPath() ([]HopConfig, error) {
	if !c.UsePool() {
		out := make([]HopConfig, len(c.Path))
		copy(out, c.Path)
		return out, nil
	}
	hops := c.Hops
	if hops <= 0 {
		hops = pool.DefaultHops
	}
	nodes := c.Pool.Nodes
	if c.ExpectedMeasurement != "" {
		nodes = pool.Attested(nodes, func(address string) bool {
			n := c.findNode(address)
			return n != nil && measurementMatches(n.Measurement, c.ExpectedMeasurement)
		})
		if len(nodes) < hops {
			return nil, fmt.Errorf("enfarfega: %d attested nodes < %d hops (measurement %s)", len(nodes), hops, c.ExpectedMeasurement)
		}
	}
	nodes, err := pool.SelectPath(nodes, hops, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("enfarfega: select path: %w", err)
	}
	out := make([]HopConfig, len(nodes))
	for i, n := range nodes {
		out[i] = HopConfig{Address: n.Address, DHPub: n.DHPub}
	}
	return out, nil
}

// findNode returns the pool node with the given address, or nil.
func (c *Config) findNode(address string) *pool.Node {
	if c.Pool == nil {
		return nil
	}
	for i := range c.Pool.Nodes {
		if c.Pool.Nodes[i].Address == address {
			return &c.Pool.Nodes[i]
		}
	}
	return nil
}

// measurementMatches compares two hex measurement strings case-insensitively.
func measurementMatches(a, b string) bool {
	ab, errA := hex.DecodeString(strings.ToLower(a))
	bb, errB := hex.DecodeString(strings.ToLower(b))
	if errA != nil || errB != nil || len(ab) == 0 || len(bb) == 0 {
		return false
	}
	return bytes.Equal(ab, bb)
}

// OnionHops converts the config path into onion hops (entry first).
func (c *Config) OnionHops() ([]onion.Hop, error) {
	return Hops(c.Path)
}

// Hops converts a hop list into onion hops (entry first).
func Hops(path []HopConfig) ([]onion.Hop, error) {
	hops := make([]onion.Hop, len(path))
	for i, h := range path {
		pub, err := hex.DecodeString(h.DHPub)
		if err != nil {
			return nil, fmt.Errorf("enfarfega: hop %d: bad dhpub: %w", i, err)
		}
		next := ""
		if i < len(hops)-1 {
			next = path[i+1].Address
		}
		hops[i] = onion.Hop{NextAddr: next, DHPub: pub}
	}
	return hops, nil
}
