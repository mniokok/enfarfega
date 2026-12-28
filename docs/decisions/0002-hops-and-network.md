# Decisions

## 0002 — Hop count: 3 minimum (2–5 configurable)

**Date:** 2026-12-28 · **Status:** accepted

### Decision

The default path length is **3 hops** (entry / middle / exit); **2–5 is
configurable**, with 3 as the minimum.

### Reasoning

- With **2 hops**, the entry node knows the client *and* the exit address —
  it bridges both ends. Since the routing rule puts an ours-node at an end,
  our own entry would bridge client ↔ exit at runtime (even if not logged).
- With **3 hops**, no single node sees both ends: entry sees client + middle,
  middle sees entry + exit, exit sees middle + destination. The pairing is
  split across nodes that do not talk to each other. This is the threshold
  that makes "more private than Mullvad" structurally true, not just a claim.
- 2 hops remains a valid **fast lane** (accepting the bridging tradeoff);
  up to 5 for paranoid users.

### Speed note

3 sequential hops add RTT each, so enfarfega will be **slower than
WireGuard/Mullvad** (1–2 hops, UDP) and **faster than Tor** (dedicated nodes,
no TLS-per-hop, lighter protocol) — provided connections are persisted and
nodes are well-placed. This matches the stated pitch.

## 0003 — Network: closed for the MVP

**Date:** 2026-12-28 · **Status:** accepted (provisional)

### Decision

For the MVP, **only enfarfega operates nodes** (closed network). Volunteer
nodes are deferred until the core is proven.

### Reasoning

- **No Sybil:** an adversary cannot inflate the network with many nodes
  (the Tor/NSA problem). With a closed network, 0% of nodes are adversarial.
- **Simpler:** the routing rule ("entry or exit is ours") is trivially
  satisfied — all nodes are ours.
- **Full control:** no volunteer onboarding or stranger attestation needed
  yet.
- Tradeoff accepted: smaller anonymity set and single-operator trust
  (mitigated by distribution across independent servers, SEV attestation,
  open source, reproducible builds). Anonymity set grows as nodes are added.

Volunteer nodes (attested) return later, once the tunnel + pool list are
solid. Attestation prevents *fake* nodes but not Sybil with genuine images,
so a closed start is the cleaner anti-Sybil posture.