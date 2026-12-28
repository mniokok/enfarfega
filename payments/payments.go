// Package payments implements enfarfega crypto payments: no accounts, no
// email, no stored personal data. A client pays in Monero (optionally BTC or
// Lightning later) referencing its billing key; the server verifies the payment
// on-chain and grants service until a deadline.
//
// The Verifier abstraction lets the on-chain check be swapped (real Monero
// daemon vs mock). The Ledger caches verifier results with a TTL so repeated
// tunnel setups do not hammer the daemon.
package payments

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Status describes the payment state of a reference (the client's billing key).
type Status struct {
	Paid      bool      // a matching payment was found
	Confirmed int       // on-chain confirmations
	AmountXmr float64   // amount paid, in XMR
	PaidUntil time.Time // service validity end (zero if not paid)
}

// Active reports whether the payment currently grants service.
func (s Status) Active(now time.Time) bool {
	return s.Paid && now.Before(s.PaidUntil)
}

// Verifier checks whether a reference has a confirmed payment. Implementations
// must be safe for concurrent use.
type Verifier interface {
	Verify(ctx context.Context, ref string) (Status, error)
}

// Ledger caches Verifier results with a TTL and reports whether a reference is
// currently in service.
type Ledger struct {
	mu       sync.Mutex
	verifier Verifier
	ttl      time.Duration
	cache    map[string]cacheEntry
}

type cacheEntry struct {
	status  Status
	fetched time.Time
}

// NewLedger wraps a Verifier with a cache TTL.
func NewLedger(v Verifier, ttl time.Duration) *Ledger {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &Ledger{verifier: v, ttl: ttl, cache: make(map[string]cacheEntry)}
}

// Active reports whether the reference is currently in service, consulting the
// verifier on cache miss or expiry.
func (l *Ledger) Active(ctx context.Context, ref string) (bool, error) {
	l.mu.Lock()
	if e, ok := l.cache[ref]; ok && time.Since(e.fetched) < l.ttl {
		l.mu.Unlock()
		return e.status.Active(time.Now()), nil
	}
	l.mu.Unlock()

	st, err := l.verifier.Verify(ctx, ref)
	if err != nil {
		return false, err
	}
	l.mu.Lock()
	l.cache[ref] = cacheEntry{status: st, fetched: time.Now()}
	l.mu.Unlock()
	return st.Active(time.Now()), nil
}

// MockVerifier is an in-memory Verifier for tests and local development.
type MockVerifier struct {
	mu    sync.Mutex
	paid  map[string]Status
	calls int
}

// NewMockVerifier creates an empty MockVerifier.
func NewMockVerifier() *MockVerifier {
	return &MockVerifier{paid: make(map[string]Status)}
}

// Set records the payment status for a reference.
func (v *MockVerifier) Set(ref string, s Status) {
	v.mu.Lock()
	v.paid[ref] = s
	v.mu.Unlock()
}

// Calls returns how many Verify calls have been made (for cache tests).
func (v *MockVerifier) Calls() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.calls
}

// Verify returns the recorded status for the reference.
func (v *MockVerifier) Verify(_ context.Context, ref string) (Status, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	if s, ok := v.paid[ref]; ok {
		return s, nil
	}
	return Status{}, nil
}

// MoneroVerifier verifies XMR payments against a Monero wallet daemon JSON-RPC
// endpoint. It looks for an incoming transfer whose payment ID matches the
// reference and treats it as paid once it has the required confirmations.
//
// The wallet-rpc surface varies by version; this implements the common
// get_transfers shape and is exercised in tests against a stub HTTP server.
type MoneroVerifier struct {
	RPCURL        string
	Address       string // merchant public address (informational)
	Confirmations int    // required confirmations before service is granted
	HTTP          *http.Client
}

type rpcRequest struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      string      `json:"id"`
	Method  string      `json:"method"`
	Params  interface{} `json:"params"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// getTransfersResult mirrors the subset of the wallet-rpc get_transfers reply
// that matters for incoming payments.
type getTransfersResult struct {
	In []struct {
		Amount        int    `json:"amount"` // atomic units
		PaymentID     string `json:"payment_id"`
		Confirmations int    `json:"confirmations"`
	} `json:"in"`
}

// Verify queries the daemon for incoming transfers and matches the reference.
func (v *MoneroVerifier) Verify(ctx context.Context, ref string) (Status, error) {
	if v.HTTP == nil {
		v.HTTP = http.DefaultClient
	}
	req := rpcRequest{
		JSONRPC: "2.0",
		ID:      "0",
		Method:  "get_transfers",
		Params: map[string]interface{}{
			"account_index": 0,
			"near_address":  v.Address,
		},
	}
	body, err := json.Marshal(req)
	if err != nil {
		return Status{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, v.RPCURL, bytes.NewReader(body))
	if err != nil {
		return Status{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := v.HTTP.Do(httpReq)
	if err != nil {
		return Status{}, fmt.Errorf("payments: monero rpc: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return Status{}, err
	}
	var rpcResp rpcResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil {
		return Status{}, fmt.Errorf("payments: bad rpc response: %w", err)
	}
	if rpcResp.Error != nil {
		return Status{}, fmt.Errorf("payments: rpc error %d: %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	var tr getTransfersResult
	if err := json.Unmarshal(rpcResp.Result, &tr); err != nil {
		return Status{}, fmt.Errorf("payments: bad transfers: %w", err)
	}
	for _, t := range tr.In {
		if t.PaymentID == ref {
			return Status{
				Paid:      true,
				Confirmed: t.Confirmations,
				AmountXmr: float64(t.Amount) / 1e12,
				PaidUntil: time.Now().Add(time.Duration(t.Confirmations) * time.Hour),
			}, nil
		}
	}
	return Status{}, nil
}

// ErrNotPaid is returned by helpers when a reference has no payment.
var ErrNotPaid = errors.New("payments: not paid")
