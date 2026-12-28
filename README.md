# enfarfega

*The first Catalan VPN. We overload the path so nothing stands out.*

**enfarfegar** (Catalan): to fill or load too much — with food, ornaments,
subordinate elements. This VPN does the same to your traffic: every path is
overloaded with attested nodes until your connection is just one of many.
Nothing stands out, so nothing can be correlated.

- **No logs by architecture** — ephemeral state, rotated keys; there is
  nothing to hand over.
- **SEV-SNP attested nodes** — the host cannot read or tamper with guest
  memory; clients verify attestation reports.
- **Distributed pool** — our own nodes (M ≥ 8) plus volunteer nodes; routing
  rule: at least one of our own nodes per connection (entry or exit),
  breaking end-to-end correlation.
- **Reproducible, verifiable images** — transparency replaces audits.
- **Crypto payments** — Monero / BTC / Lightning; no accounts, no email.

## Layout (monorepo)

| Folder | What |
|---|---|
| `docs/` | architecture and design documents |
| `server/` | onion routing protocol (`server/onion`, Go), real VPN tunnel, and node binaries (`enfarfega-node`, `enfarfega-send`, `enfarfega-tunnel-node`, `enfarfega-tunnel-client`) |
| `client/` | GUI client (Wails: `client/main.go`) + CLI (`client/cmd/enfarfega-cli`); both drive the real tunnel |
| `pool/` | signed node pool (Ed25519) + path selection (routing rule) |
| `cmd/` | operator tools: `enfarfega-pool-sign` signs the node pool list |
| `attest/` | SEV-SNP-compatible node attestation (mock signature until SEV hardware) |
| `payments/` | Monero payment verification + ledger (no accounts, no email) |
| `vm/` | super-minimal node VM image (kernel + initramfs + daemon, no disk); SEV-ready, verified under qemu/KVM |
| `web/` | self-hosted site (clearnet + Tor onion mirror) |

Single Go module: `github.com/mniokok/enfarfega`.

## Build

```sh
go build ./...          # everything (needs webkit2gtk-4.1-dev for the GUI)
go test ./...           # protocol tests
```

CLI usage:

```sh
enfarfega-cli -config config.json -payload "hello"
```

`config.json` (gitignored; see `client/config.example.json` for a static path
and `client/config.pool.example.json` for a signed pool) holds the api key
and either a static path (hop addresses + DH public keys) or the signed pool
plus the pinned operator key. The client verifies the pool signature and
selects the path itself.

## Status

Architecture realigned (v2): "distributed pool of attested nodes + routing
rule" instead of "single machine + mixnet" (see `docs/ARCHITECTURE.md` and
`docs/decisions/0001-transport.md`).

Working MVP:

- **Real bidirectional VPN tunnel**: persistent client-side circuit bridged
  to a local TUN; 3-hop chain verified end-to-end (client in a netns pings
  through the circuit), including a chain of super-minimal VMs under
  qemu/KVM (`vm/`).
- **GUI + CLI** (Mullvad-style, non-negotiable max-privacy posture) drive the
  real tunnel (Connect/Disconnect).
- **Signed node pool** with client-side verification and path selection
  (`pool/`, epoch-based key rotation).
- **Attestation** (`attest/`): SEV-SNP-compatible reports, mock signature
  until SEV hardware; path selection runs on attested nodes only.
- **Payments** (`payments/`): Monero verification via wallet daemon, ledger
  with TTL cache, circuit payment gating.
- **Broadcast shaping**: constant-rate cover traffic to every pool peer
  hides which node is the exit.

Next: real SEV-SNP attestation on hardware, BTC/Lightning, volunteer
onboarding.

## License

AGPL-3.0 — see [LICENSE](LICENSE).

## AI assistance

Developed with AI assistance (model: Qwen4-35B-A3B); design, review and
maintenance directed by the repository owner.