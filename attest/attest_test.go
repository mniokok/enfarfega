package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/mniokok/enfarfega/pool"
)

func testImage() [][]byte {
	return [][]byte{[]byte("kernel-image-bytes"), []byte("initramfs-bytes"), []byte("node-binary-bytes")}
}

func TestMockReportVerifyRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parts := testImage()
	r, err := MockReport("node.example:9201", "enfarfega-exit", parts, priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Measurement) != 32 {
		t.Fatalf("measurement length = %d, want 32", len(r.Measurement))
	}
	expected := Hash(parts...)
	if err := Verify(r, expected, pub); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyMeasurementMismatch(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	r, err := MockReport("node.example:9201", "enfarfega-exit", testImage(), priv)
	if err != nil {
		t.Fatal(err)
	}
	wrong := Hash([]byte("different-image"))
	if err := Verify(r, wrong, pub); err == nil {
		t.Fatal("Verify accepted a wrong measurement")
	}
}

func TestVerifyWrongKey(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	r, err := MockReport("node.example:9201", "enfarfega-exit", testImage(), priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(r, Hash(testImage()...), otherPub); err == nil {
		t.Fatal("Verify accepted a wrong key")
	}
}

func TestVerifyTamperedProduct(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	r, err := MockReport("node.example:9201", "enfarfega-exit", testImage(), priv)
	if err != nil {
		t.Fatal(err)
	}
	r.Product = "enfarfega-entry" // tamper after signing
	if err := Verify(r, Hash(testImage()...), pub); err == nil {
		t.Fatal("Verify accepted a tampered product")
	}
}

func TestVerifyEmptySignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	r, err := MockReport("node.example:9201", "enfarfega-exit", testImage(), priv)
	if err != nil {
		t.Fatal(err)
	}
	r.Signature = nil
	if err := Verify(r, Hash(testImage()...), pub); err == nil {
		t.Fatal("Verify accepted an empty signature")
	}
}

func TestHashDeterministic(t *testing.T) {
	parts := testImage()
	h1 := Hash(parts...)
	h2 := Hash(parts...)
	if !bytes.Equal(h1, h2) {
		t.Fatal("Hash is not deterministic")
	}
	// Different parts -> different hash.
	if bytes.Equal(Hash([]byte("a")), Hash([]byte("b"))) {
		t.Fatal("different parts produced the same hash")
	}
}

// TestAttestedPathSelection demonstrates the full flow: the operator signs the
// pool and emits mock attestation reports; the client verifies the pool
// signature, verifies each report, filters to attested nodes, and selects a
// path only among them (per-hop attestation).
func TestAttestedPathSelection(t *testing.T) {
	opPub, opPriv, _ := ed25519.GenerateKey(rand.Reader)
	attPub, attPriv, _ := ed25519.GenerateKey(rand.Reader)

	nodes := []pool.Node{
		{Address: "a:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32)), Country: "es", Weight: 1},
		{Address: "b:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32)), Country: "nl", Weight: 1},
		{Address: "c:9201", DHPub: hex.EncodeToString(bytes.Repeat([]byte{0x33}, 32)), Country: "is", Weight: 1},
	}
	list, err := pool.Sign(nodes, 1, opPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := list.Verify(opPub); err != nil {
		t.Fatalf("pool verify: %v", err)
	}

	// Mock reports for a and b only; c is unattested.
	parts := testImage()
	expected := Hash(parts...)
	reports := map[string]Report{}
	for _, addr := range []string{"a:9201", "b:9201"} {
		r, err := MockReport(addr, "enfarfega-exit", parts, attPriv)
		if err != nil {
			t.Fatal(err)
		}
		reports[addr] = r
	}

	attested := pool.Attested(list.Nodes, func(addr string) bool {
		r, ok := reports[addr]
		if !ok {
			return false
		}
		return Verify(r, expected, attPub) == nil
	})
	if len(attested) != 2 {
		t.Fatalf("attested = %d, want 2 (c must be excluded)", len(attested))
	}
	for _, n := range attested {
		if n.Address == "c:9201" {
			t.Fatal("unattested node c included")
		}
	}

	// Select a 2-hop path among attested nodes only.
	path, err := pool.SelectPath(attested, pool.MinHops, rand.Reader)
	if err != nil {
		t.Fatalf("SelectPath: %v", err)
	}
	if len(path) != pool.MinHops {
		t.Fatalf("path length = %d, want %d", len(path), pool.MinHops)
	}
	for _, n := range path {
		if n.Address == "c:9201" {
			t.Fatal("path includes unattested node c")
		}
	}
}
