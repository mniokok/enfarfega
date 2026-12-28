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
| `server/` | onion routing protocol (`server/onion`, Go) and node binaries (`enfarfega-node`, `enfarfega-send`) |
| `client/` | GUI client (Wails: `client/main.go`) + CLI (`client/cmd/enfarfega-cli`) |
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

`config.json` (gitignored; see `client/config.example.json`) holds the path
(hop addresses + DH public keys) and the api key.

## Status

Design phase + prototypes. The architecture is being realigned from
"single machine + mixnet" to "distributed pool of attested nodes + routing
rule" (see `docs/ARCHITECTURE.md`).

## License

AGPL-3.0 — see [LICENSE](LICENSE).

## AI assistance

Developed with AI assistance (model: Qwen4-35B-A3B); design, review and
maintenance directed by the repository owner.