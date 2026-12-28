# Decisions

## 0001 — Transport: onion routing, not WireGuard multihop

**Date:** 2026-12-28 · **Status:** accepted

### Decision

The core transport is **onion routing** (cell-based, per-hop AEAD layers),
not Mullvad-style WireGuard-inside-WireGuard multihop.

### Reasons

1. **DAITA is native.** DAITA (Mullvad, "Defense Against AI-guided Traffic
   Analysis") = constant packet sizes + random background traffic + pattern
   distortion. In a cell-based onion design these are the protocol itself:
   fixed-size cells + constant-rate cover traffic are already implemented in
   `server/onion`. On WireGuard they would require Mullvad's fork
   (`mullvad/wireguard-go` DAITA module, or `gotatun` in Rust) plus a padding
   layer over variable-size WG packets.
2. **Per-hop attestation.** SEV-SNP measures the guest image; attestation
   maps cleanly onto hop identity. WireGuard carries no attestation; the VM
   would need separate attestation bound to the WG public key.
3. **Routing rule.** "Entry or exit must be ours" applies structurally per
   hop in onion routing; WireGuard tunnels are persistent and less flexible
   per connection.
4. **Distributed pool.** Onion hops are interchangeable nodes; the WG tunnel
   model ties to persistent connections.

### Trade-off (honest)

WireGuard multihop is faster and simpler. It remains a candidate for an
optional "fast lane" later; the core stays onion routing.

### DAITA sources

- Framework: [Maybenot](https://github.com/maybenot-io/maybenot) — open
  source, academically peer-reviewed.
- Mullvad integrations: [mullvad/wireguard-go](https://github.com/mullvad/wireguard-go)
  (DAITA module) and [gotatun](https://github.com/mullvad/gotatun)
  (`src/device/daita/mod.rs`).
- Overview: <https://mullvad.net/en/vpn/daita>