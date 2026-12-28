package onion

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// Tunnel cell types.
//
// TypeTunnelData (5): persistent tunnel payload.
//   clear body: [dir:1] then AEAD-sealed [dir:1][pkt] with circuit key K.
//   Middle nodes read the clear direction and forward; they never open K.
//   Only the client and the exit hold K.
//
// TypeSetupTunnel (6): sent once at circuit start.
//   body: [apiKeyLen:1][apiKey][K sealed for the exit].
//   The entry reads the api key (accepted, not logged) and relays the sealed
//   K downstream; middle nodes relay opaque; the exit opens K.
const (
	TypeTunnelData  byte = 5
	TypeSetupTunnel byte = 6
)

// tunnelKeyInfo binds the circuit key to its purpose.
var tunnelKeyInfo = []byte("enfarfega-tunnel-v1")

// NewCircuitKey returns a fresh random 32-byte circuit key. Each tunnel gets
// its own key, so keys do not persist across tunnels (forward secrecy across
// sessions).
func NewCircuitKey() ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// SealCircuitKey seals K so only the holder of `unwrapKey` (derived from the
// exit's static public key) can recover it.
func SealCircuitKey(unwrapKey, K []byte) ([]byte, error) { return Seal(unwrapKey, K) }

// OpenCircuitKey recovers K from a SealCircuitKey blob.
func OpenCircuitKey(unwrapKey, box []byte) ([]byte, error) { return Open(unwrapKey, box) }

// TunnelCircuit is a persistent client-side tunnel: one TCP connection to the
// entry node carrying IP packets in both directions, sealed with circuit key K.
type TunnelCircuit struct {
	conn    net.Conn
	key     []byte
	readMu  sync.Mutex
	writeMu sync.Mutex
}

// DialTunnel connects to the entry node, performs the setup handshake, and
// returns a ready circuit. exitPub is the exit's static DH public key (used to
// seal K so only the exit can open it). apiKey is the billing identifier.
//
// Handshake: client -> entry: SETUP(apiKey || K sealed for exit). The entry
// reads the api key and relays the sealed K down the chain; the exit opens it.
func DialTunnel(entryAddr string, exitPub []byte, apiKey string) (*TunnelCircuit, error) {
	conn, err := net.Dial("tcp", entryAddr)
	if err != nil {
		return nil, err
	}
	K, err := NewCircuitKey()
	if err != nil {
		conn.Close()
		return nil, err
	}
	wrapKey := DeriveKey(exitPub, tunnelKeyInfo)
	kBox, err := Seal(wrapKey, K)
	if err != nil {
		conn.Close()
		return nil, err
	}
	// SETUP body: [apiKeyLen:1][apiKey][kBox]
	setup := make([]byte, 0, 1+len(apiKey)+len(kBox))
	setup = append(setup, byte(len(apiKey)))
	setup = append(setup, apiKey...)
	setup = append(setup, kBox...)
	body, err := sealBody(setup)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := writeCell(conn, Cell{Type: TypeSetupTunnel, Body: body}); err != nil {
		conn.Close()
		return nil, err
	}
	return &TunnelCircuit{conn: conn, key: K}, nil
}

// Send writes one outbound IP packet (client -> exit).
func (t *TunnelCircuit) Send(pkt []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	plain := make([]byte, 1+len(pkt))
	plain[0] = 0
	copy(plain[1:], pkt)
	sealed, err := Seal(t.key, plain)
	if err != nil {
		return err
	}
	body, err := sealBody(sealed)
	if err != nil {
		return err
	}
	return writeCell(t.conn, Cell{Type: TypeTunnelData, Body: body})
}

// Recv reads one inbound IP packet (exit -> client).
func (t *TunnelCircuit) Recv() ([]byte, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	cell, err := UnmarshalCell(t.conn)
	if err != nil {
		return nil, err
	}
	if cell.Type != TypeTunnelData {
		return nil, fmt.Errorf("onion: unexpected cell type %d", cell.Type)
	}
	sealed, err := unsealBody(cell.Body)
	if err != nil {
		return nil, err
	}
	plain, err := Open(t.key, sealed)
	if err != nil {
		return nil, err
	}
	if len(plain) == 0 {
		return nil, errors.New("onion: empty tunnel cell")
	}
	return plain[1:], nil
}

// Close terminates the circuit.
func (t *TunnelCircuit) Close() error { return t.conn.Close() }

func writeCell(w io.Writer, c Cell) error {
	_, err := w.Write(c.Marshal())
	return err
}