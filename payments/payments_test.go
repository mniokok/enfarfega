package payments

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStatusActive(t *testing.T) {
	now := time.Now()
	if (Status{Paid: true, PaidUntil: now.Add(time.Hour)}).Active(now) != true {
		t.Fatal("active payment reported inactive")
	}
	if (Status{Paid: true, PaidUntil: now.Add(-time.Hour)}).Active(now) != false {
		t.Fatal("expired payment reported active")
	}
	if (Status{Paid: false, PaidUntil: now.Add(time.Hour)}).Active(now) != false {
		t.Fatal("unpaid reported active")
	}
}

func TestLedgerWithMockVerifier(t *testing.T) {
	v := NewMockVerifier()
	v.Set("key1", Status{Paid: true, PaidUntil: time.Now().Add(time.Hour)})
	l := NewLedger(v, time.Minute)

	active, err := l.Active(context.Background(), "key1")
	if err != nil {
		t.Fatal(err)
	}
	if !active {
		t.Fatal("key1 should be active")
	}
	active, err = l.Active(context.Background(), "unknown")
	if err != nil {
		t.Fatal(err)
	}
	if active {
		t.Fatal("unknown key should be inactive")
	}
}

func TestLedgerCaches(t *testing.T) {
	v := NewMockVerifier()
	v.Set("key1", Status{Paid: true, PaidUntil: time.Now().Add(time.Hour)})
	l := NewLedger(v, time.Hour)

	for i := 0; i < 5; i++ {
		if _, err := l.Active(context.Background(), "key1"); err != nil {
			t.Fatal(err)
		}
	}
	if v.Calls() != 1 {
		t.Fatalf("verifier called %d times, want 1 (cache)", v.Calls())
	}
}

func TestLedgerTTLExpiry(t *testing.T) {
	v := NewMockVerifier()
	v.Set("key1", Status{Paid: true, PaidUntil: time.Now().Add(time.Hour)})
	l := NewLedger(v, time.Millisecond)

	if _, err := l.Active(context.Background(), "key1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := l.Active(context.Background(), "key1"); err != nil {
		t.Fatal(err)
	}
	if v.Calls() != 2 {
		t.Fatalf("verifier called %d times, want 2 (cache expired)", v.Calls())
	}
}

const moneroRPCReply = `{
	"jsonrpc": "2.0",
	"id": "0",
	"result": {
		"in": [
			{"amount": 1500000000000, "payment_id": "key1", "confirmations": 10},
			{"amount": 500000000000, "payment_id": "other", "confirmations": 3}
		]
	}
}`

func TestMoneroVerifierMatchesPaymentID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(moneroRPCReply))
	}))
	defer srv.Close()

	v := &MoneroVerifier{RPCURL: srv.URL, Address: "ensaAddress", Confirmations: 10}
	st, err := v.Verify(context.Background(), "key1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Paid {
		t.Fatal("expected paid")
	}
	if st.Confirmed != 10 {
		t.Fatalf("confirmations = %d, want 10", st.Confirmed)
	}
	if st.AmountXmr < 1.4 || st.AmountXmr > 1.6 {
		t.Fatalf("amount = %f, want ~1.5", st.AmountXmr)
	}
	if !st.Active(time.Now()) {
		t.Fatal("expected active")
	}
}

func TestMoneroVerifierNoMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(moneroRPCReply))
	}))
	defer srv.Close()

	v := &MoneroVerifier{RPCURL: srv.URL}
	st, err := v.Verify(context.Background(), "missing")
	if err != nil {
		t.Fatal(err)
	}
	if st.Paid {
		t.Fatal("expected not paid for unknown ref")
	}
}

func TestMoneroVerifierRPCError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"jsonrpc":"2.0","id":"0","error":{"code":-1,"message":"daemon down"}}`))
	}))
	defer srv.Close()

	v := &MoneroVerifier{RPCURL: srv.URL}
	if _, err := v.Verify(context.Background(), "key1"); err == nil {
		t.Fatal("expected rpc error")
	}
}

func TestMoneroVerifierSendsRequest(t *testing.T) {
	var got rpcRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"jsonrpc":"2.0","id":"0","result":{"in":[]}}`))
	}))
	defer srv.Close()

	v := &MoneroVerifier{RPCURL: srv.URL, Address: "addrXYZ"}
	if _, err := v.Verify(context.Background(), "key1"); err != nil {
		t.Fatal(err)
	}
	if got.Method != "get_transfers" {
		t.Fatalf("method = %q, want get_transfers", got.Method)
	}
}
