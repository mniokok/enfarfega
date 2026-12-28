# enfarfega Architecture

Status: **working MVP.** A real bidirectional VPN tunnel (persistent
client-side circuit bridged to a local TUN, 3-hop chain verified end-to-end
under qemu/KVM and over TCP), GUI + CLI wired to the real tunnel, signed node
pool with client-side verification and path selection, SEV-SNP-compatible
attestation (mock signature until SEV hardware), Monero payment gating, and
constant-rate broadcast cover traffic. This document records the architecture
decisions, the reasoning behind them, and the honest limits.

Direction change (v2): enfarfega moved from "onion routing + mixnet inside a
single machine" to **"Tor with guaranteed-trust nodes"**: a distributed pool
of our own nodes plus SEV-SNP-attested volunteer nodes, with a routing rule
that puts at least one of our nodes on every connection. The mixnet is
deferred; SEV + no-logs + the routing rule carry the privacy core. See
[decisions/0001](decisions/0001-transport.md) for the transport choice.

---

## 1. Threat model

Goal: **no-logs by architecture** and strong anonymity against:

- External network observers (ISP sees only "user ↔ enfarfega node").
- DPI / protocol detection (traffic on 443 looks like ordinary HTTPS).
- Our own infrastructure: distributed trust — several independent servers;
  compromising one ≠ compromising all.
- The host itself (root on any machine sees *nothing readable*: SEV-SNP
  encrypts guest memory).
- Cold boot / physical access (SEV keeps guest memory encrypted).
- Legal requests: there is no stored data to hand over.

**Central guarantee — the routing rule:** every connection includes at least
one of **our own nodes** (entry or exit). This breaks Tor's end-to-end
correlation attack: an adversary that controls neither end of the path cannot
pair user ↔ destination by itself — one end is always ours, on independent
infrastructure. To keep the rule from forcing repetition, we operate **M ≥ 8
of our own nodes**, so path selection stays varied.

Explicit trade-off accepted by design: **slower connection** in exchange for
privacy. Speed matters less than not being correlatable.

## 2. Host and infrastructure

- **Production: multiple independent servers.** Ours (target: AMD EPYC bare
  metal with SEV-SNP under **Proxmox/KVM** — mature SEV + attestation, easy
  VM lifecycle via `qm`) plus **volunteer nodes** that publish an attested
  descriptor (same image, verified by every client).
- Prototype path: cheap VPS without SEV first (protocol testing only — the
  development machine here has no SEV), then bare-metal AMD EPYC.
- Alternatives considered: **OpenBSD `vmd`** (SEV since 7.6, no SNP — future
  experiment), **RISC-V CoVE** (deferred: no guest RAM encryption yet),
  **Qubes/Xen** (partial, recent SEV; no SNP). Proxmox/KVM remains the
  default for SEV-SNP maturity.
- **Guest: super-minimal VM** — Alpine kernel + initramfs + the node daemon,
  **no disk, no OS** ([vm/](../vm/)). Boots straight into the node; smallest
  possible attestation surface. The same image runs on any KVM host; under
  SEV-SNP its memory is encrypted and attestable. Verified end-to-end under
  qemu/KVM (3-hop chain, 2026-12-28).

## 3. Pool and topology

### 3.1 Model: distributed, uniform, interchangeable

Node VMs are **identical**: same minimal image, same daemon, same SEV. The
roles — **entry / middle / exit** — are **assigned per connection**, not
baked into node identities. The pool mixes:

| Node class | Count | Trust |
|---|---|---|
| Ours | **M ≥ 8** | our infrastructure, SEV-SNP attested, independent servers |
| Volunteers | open | attested like ours: published image hash + SEV-SNP report |

A uniform pool beats fixed role groups: with N interchangeable nodes the
number of distinct ordered paths is **N × (N−1) × (N−2)**.

### 3.2 The routing rule

**Entry or exit must be ours.** The client enforces it when selecting a path
from the pool list: every candidate path is filtered so that at least one of
its endpoints is an "ours" node. Effects:

- An external adversary cannot build a path they control at both ends.
- Every connection touches our attested infrastructure (no volunteer-only
  paths).
- With M ≥ 8 the rule never squeezes variety: entry-ours paths alone give
  M × (N−1) × (N−2) ordered options.

### 3.3 Minimum size and scaling

| Tier | Pool | Ordered paths | Use |
|---|---|---|---|
| Minimum | M ≥ 8 ours + volunteers | large | MVP: rule satisfiable with variety |
| Standard | M ≈ 12–16 ours | larger | first real deployment |
| Large | M ≈ 24+ ours, split across servers | very large | bigger fleet |

Scaling is horizontal first (more independent servers — distribution is the
point), vertical second (more nodes per server). Recycling replaces nodes
**one at a time** (§6.2), never dropping the pool below minimum.

### 3.4 Pool list (signed consensus) — implemented

The operator publishes a **pool list**: every node's address, X25519 public
key, country and weight, plus the **epoch**, signed with the operator's
Ed25519 key ([pool/](../pool/pool.go)). Clients fetch it, verify the
signature against a **pinned operator key**, and select paths with
`SelectPath` (weight-biased sampling without replacement, distinct nodes,
prefers one node per country). The epoch supports key rotation: when nodes
rotate their static keys the operator re-signs the list and bumps the epoch;
clients re-fetch and verify the new epoch. The host never assigns circuits:
it routes packets between nodes; the client chooses the path. The client
config carries either a static path or the pool + pinned key
(`client/config.example.json`, `client/config.pool.example.json`).

## 4. Onion routing

### 4.1 Client-chosen paths + rule filter

As in Tor, **the client chooses the path**: fetch the pool list → filter
paths by the routing rule (§3.2) → pick one → negotiate circuit keys hop by
hop (X25519 + HKDF per hop, ephemeral per-circuit keys → forward secrecy).
Each node learns only its own neighbours; the negotiation material is
encrypted so no observer reads the mapping.

### 4.2 Per-hop attestation — implemented (mock until SEV hardware)

Before a connection is used, the client verifies each node on the path:

1. The node presents its **attestation report** ([attest/](../attest/)):
   a boot measurement compared against the expected baseline from the
   reproducible build, and a signature.
2. The client compares the measurement against the **published baseline**
   (`vm/SHA256SUMS` from the reproducible build).
3. Mismatch → node rejected; `pool.Attested` filters the path selection to
   attested nodes only, so every hop is attested.

On real hardware the signature comes from the AMD SEV-SNP processor root key
(PSP) and the verifier walks the AMD certificate chain; for the MVP (no SEV
VPS yet) the report is a mock signed with Ed25519. The `Report` structure
mirrors what a real SEV-SNP report carries, so **the verifier does not change
when real hardware arrives — only the signature source does**.

This applies to volunteer nodes exactly as to ours: attestation is how a
stranger becomes trustworthy. A substituted or tampered node produces a
different measurement and is caught (§10).

### 4.3 Cells, circuits and the real tunnel — implemented

- **Fixed 512-byte cells** (Tor-like): size reveals nothing.
- **Prototype circuit** (one-shot payload): per-hop AEAD onion layers; the
  client wraps the payload, each node peels one layer and forwards.
- **Real tunnel** ([server/onion/tunnel.go](../server/onion/tunnel.go)): a
  persistent bidirectional circuit. The client generates a random per-tunnel
  circuit key **K** (32 bytes) and seals it for the exit with
  `DeriveKey(exitPub, "enfarfega-tunnel-v1")`; the SETUP cell carries the api
  key and the sealed K. Middle nodes relay bytes blindly (by connection
  direction); only the client and the exit hold K. A fresh tunnel per session
  means a fresh K — forward secrecy across sessions.
- **TUN bridge** ([server/onion/tun.go](../server/onion/tun.go)): the client
  circuit is bridged to a local TUN device, so ordinary IP traffic flows
  through the 3-hop chain. Verified end-to-end: a client in a netns pings
  8.8.8.8 through the circuit to the exit and back, 0% loss.
- `api_key` in the SETUP cell: billing identifier, **accepted-not-logged**.
  Known limitation: it is cleartext in SETUP, visible to all nodes (not
  logged); future improvement: the entry strips it.
- Constant-rate **cover traffic** between nodes (§5).
- GUI and CLI drive the real tunnel (`client/app.go` Connect/Disconnect).
- Status: implemented in [server/onion](../server/onion), tests green,
  verified end-to-end including a 3-VM qemu chain.

### 4.4 Correlation analysis by observer

| Observer | Sees | Can it correlate origin ↔ destination? |
|---|---|---|
| User's ISP | user ↔ our entry node | Never sees the destination |
| Destination-side observer | our exit node ↔ destination | Never sees the user |
| External adversary | both ends, but not ours at both ends (routing rule) | Needs to correlate through volunteer middle + ours — probabilistic, diluted by cover traffic |
| Our server (root) | per-node activity, NIC timing/volume | **Does not know the circuit mapping**; residual signal uninformative under constant-rate cover |
| Volunteer node | its own neighbours only | Sees neither end fully |

Honest limit: "impossible" applies to the *readable* correlation. Metadata
(timing/volume) remains everywhere; constant-rate cover traffic makes it
uninformative, and distribution means no single observer holds the whole
path.

## 5. Traffic shaping: fixed-size cells + constant rate + broadcast (DAITA-equivalent)

Observers see cells flowing between nodes. To make that meaningless:

- **Fixed cell size** (512 bytes): every packet is the same size regardless
  of real traffic.
- **Constant rate (cover traffic)**: nodes emit cells at a steady rate even
  with no real traffic. No bursts → no timing inference.
- **Broadcast** ([server/onion/broadcast.go](../server/onion/broadcast.go)):
  each node sends constant-rate cover traffic to **every peer in the pool**,
  not just its next hop. Every inter-node link carries uniform traffic no
  matter which role the nodes play, so an observer cannot tell which node is
  the exit from volume or timing — cover and real cells are
  indistinguishable.
- **Pattern distortion** (DAITA-style shaping of payload patterns) is a
  planned addition, not yet implemented.

This is the same mechanism set as **Mullvad's DAITA** (constant packet sizes,
random background traffic, pattern distortion — [mullvad.net/en/vpn/daita](https://mullvad.net/en/vpn/daita)),
implemented natively here because the cell protocol *is* the DAITA layer. On
WireGuard it would require Mullvad's fork (`mullvad/wireguard-go`, `gotatun`)
plus padding over variable-size packets — one reason onion routing was chosen
([decisions/0001](decisions/0001-transport.md); framework:
[maybenot](https://github.com/maybenot-io/maybenot), open source, peer-reviewed).

**Mixnet deferred:** shuffle/delay mixing at each hop is cut from the core.
SEV + no-logs + the routing rule + cover traffic carry the privacy story;
the mixnet is a future experiment, not a dependency.

Cost: bandwidth is wasted when real traffic is low. Accepted trade-off.

## 6. VM identity and keys

### 6.1 Two-layer keys (Tor model)

- **Identity key — permanent for the node's lifetime.** Signs its public
  descriptor (fingerprint, capabilities, class). Identifies the *node*, not
  the *user*; lets users pin and verify continuity. A verifiability feature,
  not a privacy leak.
- **Circuit keys — rotating.** Per-circuit X25519 keys negotiated at setup,
  rotated periodically; discarded old keys make prior state unreadable even
  to the node itself (forward secrecy).

The **operator** signs the pool list with its own permanent key, pinned in
the client (§3.4) — like Tor's root key.

### 6.2 Recycling: cattle, not pets

- Periodic key rotation keeps live state short-lived.
- Periodic **node recycling**: a recycled node is replaced from the **same
  golden image** (reproducible build, identical config), with a **fresh
  identity keypair**. Behaviourally indistinguishable; clients treat churn
  as normal.
- Recycling happens **one node at a time**, never dropping the pool below
  minimum (§3.3).

With SEV, the SEV key lives in the CPU (PSP): cold-boot extraction of guest
keys is impractical.

## 7. Anonymous mesh / relay mode (planned feature)

enfarfega will also connect devices **without the server knowing which two
devices are talking** (Tailscale-like, pair-anonymous):

- **Relay by default**: both devices connect to enfarfega; the server
  retransmits end-to-end encrypted bytes. Each device's ISP sees only
  "device ↔ enfarfega" — the pair is not revealed.
- **Hole punching: opt-in, not default** (a direct P2P link reveals the pair
  to both ISPs; relay is the privacy-correct default).
- **End-to-end encryption** between devices: the server cannot read content.
- Many connected devices dilute the pair; decoy/cover connections make the
  server side look busier than reality.

Limits (honest): the server knows *who is connected* (not *who talks to
whom*); timing/volume metadata remains, partially broken by cover traffic.

## 8. Payments — implemented (Monero)

Crypto only: **Monero** (BTC / Lightning later). No account, no email, no
name ([payments/](../payments/payments.go)). The client pays referencing its
billing key (`api_key`); the server verifies the payment on-chain via the
Monero wallet daemon JSON-RPC (`MoneroVerifier`, matching the payment id to
the billing key) and grants service until a deadline. A `Ledger` caches
verifier results with a TTL so repeated tunnel setups do not hammer the
daemon. Tunnel nodes gate circuits with `PaymentChecker`: a circuit whose api
key is not in service is rejected.

Jurisdiction choice matters for legally gray activity: prefer jurisdictions
outside the 5/9/14 Eyes alliances.

## 9. Verification for the paranoid (SSH transparency)

Root SSH access on our servers is offered so users can verify the claims:

- Guest memory dump (Proxmox `qm` save / QEMU dump) → **ciphertext** (SEV).
- No log files exist to inspect (no logs by architecture).
- Root **does** see host metadata: process list, network config, VM configs,
  NIC timing/volume. The honest claim:

  > "With root you cannot read traffic contents (guest memory is
  > SEV-encrypted) and there are no logs. You see network metadata, whose
  > correlation is broken by the routing rule and cover traffic."

## 10. Compromised node or server: detectable substitution, not prevention

A compromised machine (root) will try to swap genuine nodes for
fake/tampered ones. The guarantee is not that substitution is *impossible* —
it is that it is **detectable and largely useless**:

1. **Distribution.** Several independent servers; compromising one ≠
   compromising all. The routing rule means an adversary must compromise our
   infrastructure at one end *and* keep the other end plausible.
2. **SEV / SEV-SNP attestation.** The CPU (PSP) measures the guest's initial
   memory at launch and signs an attestation report with the AMD key chain.
   Clients verify the measurement against the **published golden-image
   hash**. A substituted node running a different image produces a different
   measurement → rejected (§4.2).
3. **SEV-SNP runtime integrity.** The host cannot read or write guest memory
   at runtime (encrypted private pages, encrypted page tables, reverse-map
   table). Secrets stay inside the CPU.
4. **Reproducible builds.** Anyone can rebuild the golden image and check
   its hash against the attested measurement.
5. **Pinned operator signing key.** A compromised host could forge the pool
   list; the client pins the operator key out-of-band → it cannot be forged.

What a compromised host **still** does (honest residual):

- Sees **timing/volume at the NIC** — diluted by constant-rate cover
  traffic; the routing rule and distribution prevent end-to-end pairing.
- Can **drop, delay, reorder** packets — not read them.
- Residual trust in the **AMD PSP firmware**: if the CPU lies about SEV, the
  guarantees fall. Minimum trust in the vendor.
- Without a pinned operator key, a fake pool list could fool the client.

A "volunteer node that reports everything": a genuine node (correct
measurement) leaks only what its public code dictates; a fake one is caught
by the measurement. The host cannot force the guest to leak — with SEV-SNP
it cannot read or write guest memory.

## 11. Honest limits

1. **Trust in our own nodes** — by design (the routing rule puts ours on
   every connection). Mitigated by open source, reproducible builds,
   published IaC, SEV attestation, and the SSH verification scheme. Not
   eliminated — that is the point: trust is *distributed and verifiable*,
   not centralized and blind.
2. **Our servers are still ours** — one operator runs them; distribution is
   across independent machines, not across independent operators. Volunteer
   nodes add operator diversity but are attestations of *image*, not of
   behaviour beyond the public code.
3. **The host sees metadata** (timing/volume) — fixed cells + constant rate
   make it uninformative, but "sees metadata" ≠ "sees nothing".
4. **Not audited** — transparency replaces audits. Mullvad is audited and
   mature; enfarfega is verifiable and newer. Different trust model, stated
   plainly.
5. **Mixnet deferred** — correlation defence rests on the routing rule,
   cover traffic and distribution. If future analysis shows a gap, the
   mixnet returns as an experiment (§5).

## 12. Open decisions

- ~~Final host~~ — **decided:** Proxmox/KVM for our production nodes
  (mature SEV-SNP); OpenBSD vmd and RISC-V CoVE deferred; Qubes/Xen not a
  primary candidate (partial SEV, no SNP).
- ~~Transport~~ — **decided:** onion routing, not WireGuard multihop
  ([decisions/0001](decisions/0001-transport.md)).
- Exact cell size and cover-traffic rate parameters (to be benchmarked).
- Pool-list format: exact fields (fingerprint, class, capabilities,
  capacity, attestation measurement), signing scheme, fetch/verify flow.
- Volunteer onboarding: how a volunteer publishes a descriptor and exposes
  its attestation report; how clients refresh attestations (per connection
  vs cached).
- Whether a recycled node may reuse its predecessor's identity key for a
  grace period or must always be brand-new (§6.2).
- DAITA-style pattern distortion: design and benchmark (§5).
- ~~GUI: non-negotiable max-privacy posture (implemented); persistent tunnel
  UX comes with M3~~ — **done:** the GUI drives the real persistent tunnel
  (Connect/Disconnect in [client/app.go](../client/app.go)); the client
  consumes the signed pool with verification and path selection.
- Remaining M3 work: real SEV-SNP attestation on hardware (verifier is
  ready; only the signature source changes), BTC/Lightning payments, and
  volunteer onboarding.