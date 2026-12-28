package onion

import (
	"bytes"
	"testing"
)

// TestCircuitKeySealOpenRoundTrip verifies the exit can recover K from a
// SealCircuitKey blob using the wrap key derived from the exit's public key.
func TestCircuitKeySealOpenRoundTrip(t *testing.T) {
	exitPub := bytes.Repeat([]byte{0x33}, 32)
	wrapKey := DeriveKey(exitPub, tunnelKeyInfo)

	K, err := NewCircuitKey()
	if err != nil {
		t.Fatalf("NewCircuitKey: %v", err)
	}
	if len(K) != 32 {
		t.Fatalf("K length = %d, want 32", len(K))
	}

	box, err := SealCircuitKey(wrapKey, K)
	if err != nil {
		t.Fatalf("SealCircuitKey: %v", err)
	}
	got, err := OpenCircuitKey(wrapKey, box)
	if err != nil {
		t.Fatalf("OpenCircuitKey: %v", err)
	}
	if !bytes.Equal(got, K) {
		t.Fatal("recovered K differs from original")
	}

	// Wrong wrap key must fail to open.
	wrongWrap := DeriveKey(bytes.Repeat([]byte{0x44}, 32), tunnelKeyInfo)
	if _, err := OpenCircuitKey(wrongWrap, box); err == nil {
		t.Fatal("wrong wrap key opened the box")
	}
}

// TestTunnelCellSealOpenRoundTrip verifies the [dir:1][pkt] payload survives a
// Seal/Open cycle with the circuit key.
func TestTunnelCellSealOpenRoundTrip(t *testing.T) {
	K := bytes.Repeat([]byte{0x77}, 32)
	pkt := []byte{0x45, 0x00, 0x00, 0x3c, 0xAB, 0xCD} // minimal IP-ish payload

	for _, dir := range []byte{0, 1} {
		plain := make([]byte, 1+len(pkt))
		plain[0] = dir
		copy(plain[1:], pkt)

		sealed, err := Seal(K, plain)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		body, err := sealBody(sealed)
		if err != nil {
			t.Fatalf("sealBody: %v", err)
		}
		gotSealed, err := unsealBody(body)
		if err != nil {
			t.Fatalf("unsealBody: %v", err)
		}
		gotPlain, err := Open(K, gotSealed)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !bytes.Equal(gotPlain, plain) {
			t.Fatalf("dir %d: round-trip mismatch", dir)
		}
		if gotPlain[0] != dir {
			t.Fatalf("dir %d: direction byte lost", dir)
		}
		if !bytes.Equal(gotPlain[1:], pkt) {
			t.Fatalf("dir %d: packet payload lost", dir)
		}
	}
}
