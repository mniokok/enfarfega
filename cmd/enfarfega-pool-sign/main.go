// Command enfarfega-pool-sign signs a node pool list (operator side).
//
// It reads a JSON node list, signs it with the operator's Ed25519 private key,
// and writes the signed PoolList JSON that clients verify against their
// pinned operator key. Bump -epoch when node static keys rotate.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/mniokok/enfarfega/pool"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "enfarfega-pool-sign:", err)
		os.Exit(1)
	}
}

func run() error {
	nodesPath := flag.String("nodes", "", "JSON file with the node list: [{address,dhpub,country,weight,measurement}]")
	privArg := flag.String("priv", "", "hex Ed25519 private key (64 bytes) or path to a file containing the hex")
	epoch := flag.Int("epoch", 1, "pool epoch (bump on key rotation)")
	outPath := flag.String("out", "", "output file; default stdout")
	flag.Parse()

	if *nodesPath == "" || *privArg == "" {
		return fmt.Errorf("-nodes and -priv are required")
	}

	nodes, err := loadNodes(*nodesPath)
	if err != nil {
		return err
	}
	priv, err := loadPriv(*privArg)
	if err != nil {
		return err
	}

	list, err := pool.Sign(nodes, *epoch, priv)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')

	if *outPath == "" {
		_, err := os.Stdout.Write(out)
		return err
	}
	return os.WriteFile(*outPath, out, 0o644)
}

// loadNodes reads and validates the node list JSON.
func loadNodes(path string) ([]pool.Node, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var nodes []pool.Node
	if err := json.Unmarshal(data, &nodes); err != nil {
		return nil, fmt.Errorf("bad nodes file: %w", err)
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("empty node list")
	}
	for i, n := range nodes {
		if n.Address == "" {
			return nil, fmt.Errorf("node %d: empty address", i)
		}
		if _, err := hex.DecodeString(n.DHPub); err != nil || len(n.DHPub) != 64 {
			return nil, fmt.Errorf("node %d (%s): dhpub must be 64 hex chars", i, n.Address)
		}
	}
	return nodes, nil
}

// loadPriv reads the operator private key from a hex string or a file.
func loadPriv(arg string) (ed25519.PrivateKey, error) {
	s := strings.TrimSpace(arg)
	data, err := os.ReadFile(s)
	if err == nil {
		s = strings.TrimSpace(string(data))
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("priv: bad hex: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("priv: must be %d bytes, got %d", ed25519.PrivateKeySize, len(raw))
	}
	return ed25519.PrivateKey(raw), nil
}
