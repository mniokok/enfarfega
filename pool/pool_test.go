package pool

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

func testNodes() []Node {
	return []Node{
		{Address: "a.example:9201", DHPub: hex.EncodeToString(rep(0x11, 32)), Country: "es", Weight: 3},
		{Address: "b.example:9201", DHPub: hex.EncodeToString(rep(0x22, 32)), Country: "nl", Weight: 2},
		{Address: "c.example:9201", DHPub: hex.EncodeToString(rep(0x33, 32)), Country: "is", Weight: 1},
		{Address: "d.example:9201", DHPub: hex.EncodeToString(rep(0x44, 32)), Country: "de", Weight: 5},
		{Address: "e.example:9201", DHPub: hex.EncodeToString(rep(0x55, 32)), Country: "fr", Weight: 1},
	}
}

func rep(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodes := testNodes()
	list, err := Sign(nodes, 1, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := list.Verify(pub); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if list.Epoch != 1 {
		t.Fatalf("epoch = %d, want 1", list.Epoch)
	}
	if len(list.Nodes) != len(nodes) {
		t.Fatalf("nodes = %d, want %d", len(list.Nodes), len(nodes))
	}
}

func TestVerifyWrongOperatorKey(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	list, err := Sign(testNodes(), 1, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := list.Verify(otherPub); err == nil {
		t.Fatal("Verify accepted a wrong operator key")
	}
}

func TestVerifyTamperedNodes(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	nodes := testNodes()
	list, err := Sign(nodes, 1, priv)
	if err != nil {
		t.Fatal(err)
	}
	// Tamper with a node address after signing.
	list.Nodes[0].Address = "evil.example:9201"
	if err := list.Verify(pub); err == nil {
		t.Fatal("Verify accepted tampered nodes")
	}
}

func TestVerifyTamperedEpoch(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	list, err := Sign(testNodes(), 1, priv)
	if err != nil {
		t.Fatal(err)
	}
	list.Epoch = 2
	if err := list.Verify(pub); err == nil {
		t.Fatal("Verify accepted tampered epoch")
	}
}

func TestVerifyTamperedMeasurement(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	nodes := testNodes()
	nodes[0].Measurement = hex.EncodeToString(rep(0xaa, 32))
	list, err := Sign(nodes, 1, priv)
	if err != nil {
		t.Fatal(err)
	}
	// Tamper with the measurement baseline after signing.
	list.Nodes[0].Measurement = hex.EncodeToString(rep(0xbb, 32))
	if err := list.Verify(pub); err == nil {
		t.Fatal("Verify accepted tampered measurement")
	}
}

func TestSelectPathDistinctAndLength(t *testing.T) {
	nodes := testNodes()
	for _, hops := range []int{MinHops, DefaultHops, MaxHops} {
		path, err := SelectPath(nodes, hops, rand.Reader)
		if err != nil {
			t.Fatalf("hops=%d: %v", hops, err)
		}
		if len(path) != hops {
			t.Fatalf("hops=%d: got %d nodes", hops, len(path))
		}
		// All distinct (routing rule: no node reused in the path).
		seen := make(map[string]bool)
		for _, n := range path {
			if seen[n.Address] {
				t.Fatalf("hops=%d: node %s repeated", hops, n.Address)
			}
			seen[n.Address] = true
		}
		// Routing rule: with >=3 hops, entry != exit (distinct guaranteed above).
		if hops >= 3 && path[0].Address == path[len(path)-1].Address {
			t.Fatalf("hops=%d: entry == exit", hops)
		}
	}
}

func TestSelectPathErrors(t *testing.T) {
	nodes := testNodes()
	if _, err := SelectPath(nodes, 1, rand.Reader); err == nil {
		t.Fatal("hops=1 accepted (below min)")
	}
	if _, err := SelectPath(nodes, MaxHops+1, rand.Reader); err == nil {
		t.Fatal("hops=6 accepted (above max)")
	}
	if _, err := SelectPath(nodes[:2], DefaultHops, rand.Reader); err == nil {
		t.Fatal("too few nodes accepted")
	}
}

func TestSelectPathCountryDiversity(t *testing.T) {
	// 4 nodes but only 3 distinct countries (es x2, nl, is); select 3 hops.
	// The selection should prefer one node per country, never both es nodes.
	nodes := []Node{
		{Address: "es1:9201", DHPub: hex.EncodeToString(rep(0x11, 32)), Country: "es", Weight: 1},
		{Address: "es2:9201", DHPub: hex.EncodeToString(rep(0x22, 32)), Country: "es", Weight: 1},
		{Address: "nl:9201", DHPub: hex.EncodeToString(rep(0x33, 32)), Country: "nl", Weight: 1},
		{Address: "is:9201", DHPub: hex.EncodeToString(rep(0x44, 32)), Country: "is", Weight: 1},
	}
	for iter := 0; iter < 100; iter++ {
		path, err := SelectPath(nodes, DefaultHops, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		countries := make(map[string]bool)
		for _, n := range path {
			if countries[n.Country] {
				t.Fatalf("iteration %d: repeated country %s in path %+v", iter, n.Country, path)
			}
			countries[n.Country] = true
		}
	}
}

func TestSelectPathWeightBias(t *testing.T) {
	// One heavy node among many light ones: the heavy node should be picked
	// often (statistical, not guaranteed every time).
	heavy := Node{Address: "heavy:9201", DHPub: hex.EncodeToString(rep(0xAA, 32)), Country: "es", Weight: 100}
	light := Node{Address: "light:9201", DHPub: hex.EncodeToString(rep(0xBB, 32)), Country: "nl", Weight: 1}
	nodes := []Node{heavy, light,
		{Address: "x:9201", DHPub: hex.EncodeToString(rep(0xCC, 32)), Country: "is", Weight: 1},
		{Address: "y:9201", DHPub: hex.EncodeToString(rep(0xDD, 32)), Country: "de", Weight: 1},
	}
	heavyPicks := 0
	const iters = 200
	for i := 0; i < iters; i++ {
		path, err := SelectPath(nodes, 2, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if path[0].Address == "heavy:9201" || path[1].Address == "heavy:9201" {
			heavyPicks++
		}
	}
	// Heavy has weight 100 of 103; expect it in the path the majority of the time.
	if heavyPicks < iters/2 {
		t.Fatalf("heavy node picked only %d/%d times", heavyPicks, iters)
	}
}

func TestAttested(t *testing.T) {
	nodes := testNodes()
	// Verify function that attests only the first two nodes.
	attested := map[string]bool{
		nodes[0].Address: true,
		nodes[1].Address: true,
	}
	got := Attested(nodes, func(addr string) bool { return attested[addr] })
	if len(got) != 2 {
		t.Fatalf("Attested returned %d nodes, want 2", len(got))
	}
	for _, n := range got {
		if !attested[n.Address] {
			t.Fatalf("unattested node %s included", n.Address)
		}
	}
	// nil verify -> empty result.
	if got := Attested(nodes, nil); len(got) != 0 {
		t.Fatalf("nil verify returned %d nodes, want 0", len(got))
	}
}

func TestEpochRotationChangesSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	nodes := testNodes()
	l1, _ := Sign(nodes, 1, priv)
	l2, _ := Sign(nodes, 2, priv)
	if l1.Signature == l2.Signature {
		t.Fatal("different epochs produced the same signature")
	}
	if err := l2.Verify(pub); err != nil {
		t.Fatalf("Verify epoch-2 list: %v", err)
	}
}
