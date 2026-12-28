// Package attest implements enfarfega node attestation.
//
// Each node attests the image it is running: the boot measurement is compared
// against the expected baseline produced by the reproducible build, and the
// report is signed. On real hardware the signature comes from the AMD SEV-SNP
// processor root key (via the PSP); for the MVP (no SEV VPS yet) the report is
// a mock signed with an Ed25519 key. The Report structure mirrors what a real
// SEV-SNP report carries, so the verifier does not change when real hardware
// arrives — only the signature source does.
package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
)

// Report is a node attestation report.
type Report struct {
	NodeAddress string // node this report is for (host:port)
	Product     string // node product/role identifier
	Version     int    // report format version
	Measurement []byte // boot measurement (SEV-SNP: 48 bytes; MVP: 32-byte SHA-256)
	Signature   []byte // mock signature (real: AMD PSP signature over the report)
}

// signBody is the canonical structure that gets signed. The signature itself is
// excluded (it covers the rest). Field order is fixed by the struct definition.
type signBody struct {
	NodeAddress string `json:"node"`
	Product     string `json:"product"`
	Version     int    `json:"version"`
	Measurement []byte `json:"measurement"`
}

func (r Report) canonical() []byte {
	b, _ := json.Marshal(signBody{
		NodeAddress: r.NodeAddress,
		Product:     r.Product,
		Version:     r.Version,
		Measurement: r.Measurement,
	})
	return b
}

// Sign signs the report with a verifier key. For the MVP this is an Ed25519
// mock key; on real SEV-SNP hardware the AMD root key signs the report and the
// verifier walks the AMD certificate chain instead.
func Sign(r *Report, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("attest: private key must be %d bytes", ed25519.PrivateKeySize)
	}
	r.Signature = ed25519.Sign(priv, r.canonical())
	return nil
}

// Verify checks that the report's signature is valid and that its measurement
// matches the expected baseline. It returns a descriptive error on mismatch.
func Verify(r Report, expectedMeasurement []byte, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("attest: public key must be %d bytes", ed25519.PublicKeySize)
	}
	if !bytes.Equal(r.Measurement, expectedMeasurement) {
		return fmt.Errorf("attest: measurement mismatch for %s (got %x, want %x)",
			r.NodeAddress, r.Measurement, expectedMeasurement)
	}
	if len(r.Signature) == 0 {
		return errors.New("attest: empty signature")
	}
	if !ed25519.Verify(pub, r.canonical(), r.Signature) {
		return fmt.Errorf("attest: bad signature for %s", r.NodeAddress)
	}
	return nil
}

// MockReport builds a signed mock report for the MVP (no SEV hardware). The
// measurement is the SHA-256 of the supplied image parts.
func MockReport(nodeAddress, product string, imageParts [][]byte, priv ed25519.PrivateKey) (Report, error) {
	r := Report{
		NodeAddress: nodeAddress,
		Product:     product,
		Version:     1,
		Measurement: Hash(imageParts...),
	}
	if err := Sign(&r, priv); err != nil {
		return Report{}, err
	}
	return r, nil
}

// Hash returns the SHA-256 of the concatenation of the parts. This is the
// measurement baseline: the same image parts always produce the same hash, so
// a node running the expected build attests to the expected measurement.
func Hash(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
