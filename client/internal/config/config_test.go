package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mniokok/enfarfega/pool"
)

func writeConfig(t *testing.T, v any) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func testPool(t *testing.T, epoch int) (*pool.PoolList, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodes := []pool.Node{
		{Address: "a:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32)), Country: "es", Weight: 1},
		{Address: "b:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32)), Country: "nl", Weight: 1},
		{Address: "c:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{0x33}, 32)), Country: "is", Weight: 1},
		{Address: "d:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{0x44}, 32)), Country: "pt", Weight: 1},
	}
	list, err := pool.Sign(nodes, epoch, priv)
	if err != nil {
		t.Fatal(err)
	}
	return list, pub, priv
}

func TestLoadStatic(t *testing.T) {
	p := writeConfig(t, Config{
		APIKey: "k",
		Path: []HopConfig{
			{Address: "a:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{1}, 32))},
			{Address: "b:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{2}, 32))},
			{Address: "c:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{3}, 32))},
		},
	})
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UsePool() {
		t.Fatal("static config should not use a pool")
	}
	if cfg.PoolEpoch() != 0 {
		t.Fatalf("epoch = %d, want 0", cfg.PoolEpoch())
	}
	hops, err := cfg.SelectPath()
	if err != nil {
		t.Fatal(err)
	}
	if len(hops) != 3 {
		t.Fatalf("hops = %d, want 3", len(hops))
	}
}

func TestLoadPoolVerified(t *testing.T) {
	list, pub, _ := testPool(t, 1)
	p := writeConfig(t, Config{
		APIKey:      "k",
		Pool:        list,
		OperatorPub: hex.EncodeToString(pub),
	})
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.UsePool() {
		t.Fatal("UsePool should be true")
	}
	if cfg.PoolEpoch() != 1 {
		t.Fatalf("epoch = %d, want 1", cfg.PoolEpoch())
	}
	hops, err := cfg.SelectPath()
	if err != nil {
		t.Fatal(err)
	}
	if len(hops) != 3 { // default pool.DefaultHops
		t.Fatalf("hops = %d, want 3", len(hops))
	}
	seen := map[string]bool{}
	for _, h := range hops {
		if seen[h.Address] {
			t.Fatalf("duplicate hop %s", h.Address)
		}
		seen[h.Address] = true
	}
}

func TestLoadPoolNoOperatorPub(t *testing.T) {
	list, _, _ := testPool(t, 1)
	p := writeConfig(t, Config{APIKey: "k", Pool: list})
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for pool without pinned operator_pub")
	}
}

func TestLoadPoolBadSignature(t *testing.T) {
	list, pub, _ := testPool(t, 1)
	list.Signature = hex.EncodeToString(bytes.Repeat([]byte{0xff}, 64))
	p := writeConfig(t, Config{
		APIKey:      "k",
		Pool:        list,
		OperatorPub: hex.EncodeToString(pub),
	})
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for tampered pool signature")
	}
}

func TestLoadPoolWrongOperatorPub(t *testing.T) {
	list, _, _ := testPool(t, 1)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	p := writeConfig(t, Config{
		APIKey:      "k",
		Pool:        list,
		OperatorPub: hex.EncodeToString(otherPub),
	})
	if _, err := Load(p); err == nil {
		t.Fatal("expected error verifying against the wrong operator key")
	}
}

func TestEpochRotation(t *testing.T) {
	list, pub, priv := testPool(t, 1)
	// Rotate: new key material, bumped epoch, re-signed with the same operator key.
	rotated := &pool.PoolList{
		Nodes: []pool.Node{
			{Address: "x:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{0x55}, 32)), Country: "de", Weight: 1},
			{Address: "y:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{0x66}, 32)), Country: "fr", Weight: 1},
			{Address: "z:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{0x77}, 32)), Country: "it", Weight: 1},
		},
		Epoch:       2,
		OperatorPub: list.OperatorPub,
	}
	body, err := json.Marshal(struct {
		Epoch       int         `json:"epoch"`
		OperatorPub string      `json:"operator_pub"`
		Nodes       []pool.Node `json:"nodes"`
	}{Epoch: 2, OperatorPub: list.OperatorPub, Nodes: rotated.Nodes})
	if err != nil {
		t.Fatal(err)
	}
	rotated.Signature = hex.EncodeToString(ed25519.Sign(priv, body))

	p := writeConfig(t, Config{
		APIKey:      "k",
		Pool:        rotated,
		OperatorPub: hex.EncodeToString(pub),
	})
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load rotated pool: %v", err)
	}
	if cfg.PoolEpoch() != 2 {
		t.Fatalf("epoch = %d, want 2", cfg.PoolEpoch())
	}
	hops, err := cfg.SelectPath()
	if err != nil {
		t.Fatal(err)
	}
	if len(hops) != 3 {
		t.Fatalf("hops = %d, want 3", len(hops))
	}
}

func TestSelectPathMeasurementFilter(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	good := hex.EncodeToString(bytes.Repeat([]byte{0xaa}, 32))
	bad := hex.EncodeToString(bytes.Repeat([]byte{0xbb}, 32))
	nodes := []pool.Node{
		{Address: "g1:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{1}, 32)), Country: "es", Weight: 1, Measurement: good},
		{Address: "g2:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{2}, 32)), Country: "nl", Weight: 1, Measurement: good},
		{Address: "g3:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{3}, 32)), Country: "is", Weight: 1, Measurement: good},
		{Address: "b1:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{4}, 32)), Country: "de", Weight: 1, Measurement: bad},
	}
	list, err := pool.Sign(nodes, 1, priv)
	if err != nil {
		t.Fatal(err)
	}
	p := writeConfig(t, Config{
		APIKey:              "k",
		Pool:                list,
		OperatorPub:         hex.EncodeToString(pub),
		ExpectedMeasurement: good,
	})
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	hops, err := cfg.SelectPath()
	if err != nil {
		t.Fatalf("SelectPath: %v", err)
	}
	if len(hops) != 3 {
		t.Fatalf("hops = %d, want 3", len(hops))
	}
	for _, h := range hops {
		if h.Address == "b1:9201" {
			t.Fatal("unattested node b1 selected")
		}
	}
}

func TestSelectPathMeasurementTooFew(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	good := hex.EncodeToString(bytes.Repeat([]byte{0xaa}, 32))
	bad := hex.EncodeToString(bytes.Repeat([]byte{0xbb}, 32))
	nodes := []pool.Node{
		{Address: "g1:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{1}, 32)), Country: "es", Weight: 1, Measurement: good},
		{Address: "b1:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{2}, 32)), Country: "nl", Weight: 1, Measurement: bad},
		{Address: "b2:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{3}, 32)), Country: "is", Weight: 1, Measurement: bad},
	}
	list, err := pool.Sign(nodes, 1, priv)
	if err != nil {
		t.Fatal(err)
	}
	p := writeConfig(t, Config{
		APIKey:              "k",
		Pool:                list,
		OperatorPub:         hex.EncodeToString(pub),
		ExpectedMeasurement: good,
	})
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.SelectPath(); err == nil {
		t.Fatal("expected error when too few nodes match the measurement")
	}
}
