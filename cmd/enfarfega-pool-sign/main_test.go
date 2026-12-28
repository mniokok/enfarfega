package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mniokok/enfarfega/pool"
)

func writeNodes(t *testing.T, nodes []pool.Node) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "nodes.json")
	b, err := json.Marshal(nodes)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadNodesAndSign(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodes := []pool.Node{
		{Address: "a:9201", DHPub: hex.EncodeToString(make([]byte, 32)), Country: "es", Weight: 1},
		{Address: "b:9201", DHPub: hex.EncodeToString(make([]byte, 32)), Country: "nl", Weight: 1},
		{Address: "c:9201", DHPub: hex.EncodeToString(make([]byte, 32)), Country: "is", Weight: 1},
	}
	path := writeNodes(t, nodes)

	got, err := loadNodes(path)
	if err != nil {
		t.Fatalf("loadNodes: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("nodes = %d, want 3", len(got))
	}

	list, err := pool.Sign(got, 1, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := list.Verify(pub); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestLoadPrivFromFile(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "priv.hex")
	if err := os.WriteFile(p, []byte(hex.EncodeToString(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadPriv(p)
	if err != nil {
		t.Fatalf("loadPriv: %v", err)
	}
	if len(got) != len(priv) {
		t.Fatalf("priv length = %d, want %d", len(got), len(priv))
	}
}

func TestLoadPrivFromHex(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	got, err := loadPriv(hex.EncodeToString(priv))
	if err != nil {
		t.Fatalf("loadPriv: %v", err)
	}
	if len(got) != len(priv) {
		t.Fatalf("priv length = %d, want %d", len(got), len(priv))
	}
}

func TestLoadNodesRejectsBadDHPub(t *testing.T) {
	nodes := []pool.Node{{Address: "a:9201", DHPub: "nothex", Country: "es"}}
	path := writeNodes(t, nodes)
	if _, err := loadNodes(path); err == nil {
		t.Fatal("expected error for bad dhpub")
	}
}

func TestLoadNodesRejectsEmpty(t *testing.T) {
	path := writeNodes(t, []pool.Node{})
	if _, err := loadNodes(path); err == nil {
		t.Fatal("expected error for empty node list")
	}
}
