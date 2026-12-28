// Package pool implements the enfarfega node pool: a signed list of nodes and
// path selection that satisfies the routing rule (decision 0002).
//
// The operator signs the pool list with an Ed25519 key; the client pins that
// public key and verifies the signature before trusting any node. Selecting a
// path of >=3 distinct nodes is what makes "no single node sees both ends"
// structurally true. Epoch supports key rotation: when nodes rotate their
// static keys the operator re-signs the list and bumps the epoch.
package pool

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
)

// MinHops and MaxHops bound the configurable path length (decision 0002).
const (
	MinHops = 2
	MaxHops = 5
	// DefaultHops is the default path length: 3 (entry / middle / exit).
	DefaultHops = 3
)

// Node is one node in the enfarfega pool.
type Node struct {
	Address     string `json:"address"`               // host:port of the node
	DHPub       string `json:"dhpub"`                 // hex-encoded 32-byte X25519 static public key
	Country     string `json:"country"`               // ISO 3166-1 alpha-2 code, for diversity
	Weight      int    `json:"weight"`                // selection weight (capacity / reputation)
	Measurement string `json:"measurement,omitempty"` // attestation measurement baseline (hex); "" = not attested yet
}

// PoolList is the signed list of nodes. Signature is an Ed25519 signature over
// the canonical JSON of {epoch, operator_pub, nodes}.
type PoolList struct {
	Nodes       []Node `json:"nodes"`
	Epoch       int    `json:"epoch"`
	OperatorPub string `json:"operator_pub"` // hex Ed25519 public key
	Signature   string `json:"signature"`    // hex Ed25519 signature
}

// signBody is the canonical structure that gets signed. Field order is fixed by
// the struct definition, so json.Marshal is deterministic.
type signBody struct {
	Epoch       int    `json:"epoch"`
	OperatorPub string `json:"operator_pub"`
	Nodes       []Node `json:"nodes"`
}

// Sign produces a PoolList signed with the operator's Ed25519 private key.
func Sign(nodes []Node, epoch int, priv ed25519.PrivateKey) (*PoolList, error) {
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("pool: private key is not ed25519")
	}
	body := signBody{Epoch: epoch, OperatorPub: hex.EncodeToString(pub), Nodes: nodes}
	canon, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, canon)
	return &PoolList{
		Nodes:       nodes,
		Epoch:       epoch,
		OperatorPub: hex.EncodeToString(pub),
		Signature:   hex.EncodeToString(sig),
	}, nil
}

// canonical recomputes the bytes that were signed.
func (p *PoolList) canonical() ([]byte, error) {
	return json.Marshal(signBody{Epoch: p.Epoch, OperatorPub: p.OperatorPub, Nodes: p.Nodes})
}

// Verify checks the signature against the pinned operator public key. It
// returns the parsed operator key on success.
func (p *PoolList) Verify(operatorPub []byte) error {
	if len(operatorPub) != ed25519.PublicKeySize {
		return fmt.Errorf("pool: operator key must be %d bytes, got %d", ed25519.PublicKeySize, len(operatorPub))
	}
	if p.OperatorPub != "" {
		got, err := hex.DecodeString(p.OperatorPub)
		if err != nil || len(got) != len(operatorPub) {
			return errors.New("pool: operator_pub mismatch")
		}
		for i := range got {
			if got[i] != operatorPub[i] {
				return errors.New("pool: operator_pub mismatch")
			}
		}
	}
	sig, err := hex.DecodeString(p.Signature)
	if err != nil {
		return fmt.Errorf("pool: bad signature: %w", err)
	}
	canon, err := p.canonical()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(operatorPub), canon, sig) {
		return errors.New("pool: bad signature")
	}
	return nil
}

// cand is a selectable candidate: an index into the node slice plus its weight.
type cand struct {
	idx    int
	weight int
}

// SelectPath selects a path of `hops` distinct nodes from the pool, using
// weight-biased sampling without replacement. Distinctness is what enforces the
// routing rule: with >=3 distinct nodes, no single node is both an end and a
// middle, so no node sees both the client and the destination. When enough
// distinct countries exist, the selection prefers one node per country to
// spread the path across independent servers.
func SelectPath(nodes []Node, hops int, rng io.Reader) ([]Node, error) {
	if hops < MinHops {
		return nil, fmt.Errorf("pool: hops %d < min %d", hops, MinHops)
	}
	if hops > MaxHops {
		return nil, fmt.Errorf("pool: hops %d > max %d", hops, MaxHops)
	}
	if len(nodes) < hops {
		return nil, fmt.Errorf("pool: %d nodes < %d hops", len(nodes), hops)
	}
	// Candidate pool (indices), each with its weight.
	cands := make([]cand, len(nodes))
	for i, n := range nodes {
		w := n.Weight
		if w <= 0 {
			w = 1
		}
		cands[i] = cand{idx: i, weight: w}
	}

	var chosen []Node
	usedCountry := make(map[string]bool)
	// First pass: prefer distinct countries (one node per country) when there
	// are enough distinct countries to fill the path.
	distinctCountries := countDistinctCountries(nodes)
	preferDistinct := distinctCountries >= hops
	for len(chosen) < hops && len(cands) > 0 {
		pick := weightedPick(cands, rng) // index into cands
		n := nodes[cands[pick].idx]
		// Skip a repeated country only if there are still enough candidates to
		// fill the rest of the path; otherwise accept it.
		skip := preferDistinct && n.Country != "" && usedCountry[n.Country] &&
			len(cands) > hops-len(chosen)
		cands = removeAt(cands, pick)
		if skip {
			continue // repeated country; candidate removed, try another
		}
		if n.Country != "" {
			usedCountry[n.Country] = true
		}
		chosen = append(chosen, n)
	}
	return chosen, nil
}

func countDistinctCountries(nodes []Node) int {
	seen := make(map[string]bool)
	for _, n := range nodes {
		if n.Country != "" {
			seen[n.Country] = true
		}
	}
	return len(seen)
}

// weightedPick returns the index (within cands) of a weight-biased pick.
func weightedPick(cands []cand, rng io.Reader) int {
	total := 0
	for _, c := range cands {
		total += c.weight
	}
	// uniform 64-bit value in [0, total)
	var b [8]byte
	if _, err := io.ReadFull(rng, b[:]); err != nil {
		// fall back to a deterministic pick
		return 0
	}
	v := uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
	v %= uint64(total)
	var acc int
	for i, c := range cands {
		acc += c.weight
		if v < uint64(acc) {
			return i
		}
	}
	return len(cands) - 1
}

func removeAt(cands []cand, i int) []cand {
	out := make([]cand, 0, len(cands)-1)
	out = append(out, cands[:i]...)
	out = append(out, cands[i+1:]...)
	return out
}

// Attested returns the subset of nodes for which verify(address) is true. The
// caller supplies the attestation check (for example verifying an
// attest.Report against the expected measurement), so the pool package stays
// decoupled from the attestation implementation. Path selection should run on
// the attested subset so every hop is attested (the per-hop attestation goal).
func Attested(nodes []Node, verify func(address string) bool) []Node {
	var out []Node
	for _, n := range nodes {
		if verify != nil && verify(n.Address) {
			out = append(out, n)
		}
	}
	return out
}

// Ensure rng interface is satisfied by *rand.Rand and crypto readers.
var _ io.Reader = (*rand.Rand)(nil)
