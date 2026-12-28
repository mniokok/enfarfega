# enfarfega VM

Super-minimal node VM: Alpine kernel + initramfs (busybox + the node
daemon) + e1000 NIC module. **No disk, no OS** — the VM boots straight
into the node. Smallest possible attestation surface.

## Build

```sh
./build.sh                 # defaults: exit node on 0.0.0.0:9001
```

Env knobs (baked into the init at build time):

| Var | Default | Meaning |
|---|---|---|
| `LISTEN` | `0.0.0.0:9001` | node listen address |
| `NEXT` | *(empty)* | next hop address; empty = exit |
| `DHPRIV` | `11`×32 | 32-byte X25519 private key seed, hex |
| `COVER` | `200ms` | cover-traffic interval; `0` disables |
| `EXIT` | `0` | `1` = mark as exit node |
| `VMIP`/`VMGW`/`VMDNS` | `10.0.2.15/24` / `10.0.2.2` / `10.0.2.3` | static addressing (qemu user-net defaults) |
| `OUT` | `out` | output directory |

Outputs in `$OUT/`: `vmlinuz`, `initramfs.cpio.gz`, `SHA256SUMS`
(the measurement baseline for SEV attestation).

## Run

```sh
KERNEL=out/vmlinuz INITRD=out1/initramfs.cpio.gz \
  HOSTPORT=9101 VMPORT=9001 ./run.sh
```

`run.sh` boots under qemu/KVM with serial on stdio and a hostfwd
(`HOSTPORT` → guest `VMPORT`).

## Verified

3-hop chain end-to-end under qemu/KVM (2026-12-28): entry → middle →
exit, per-hop X25519 circuit keys, api key accepted, cover traffic
running. `delivered:` on the exit serial.

## SEV readiness

The image is plain kernel + initramfs — the same artifact works on any
KVM host:

- **This host (Intel i7-10700KF, no SEV):** boots normally; protocol
  testing only.
- **Production host (AMD EPYC, SEV/SEV-SNP, e.g. Proxmox):** the same
  image launches with SEV enabled — guest memory is encrypted and an
  attestation report can be obtained. Verifiers compare the attestation
  measurement against `SHA256SUMS` (kernel + initramfs hashes): a
  substituted or tampered image produces a different measurement.

Note: the exact Proxmox `qm` flags for SEV/SEV-SNP were not verifiable
at build time (host wiki unreachable); the image format is standard
(`-kernel`/`-initrd`), so attaching it under SEV is a launch-flag
matter, not an image matter. Re-verify against the installed PVE
version before production.