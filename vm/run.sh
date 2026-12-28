#!/bin/bash
# Boot the enfarfega VM under qemu (serial on stdio).
# Env: HOSTPORT (default 9101) VMPORT (default 9001) EXTRA_APPEND
set -euo pipefail
cd "$(dirname "$0")"
HOSTPORT=${HOSTPORT:-9101}
VMPORT=${VMPORT:-9001}
exec qemu-system-x86_64 \
  -kernel ${KERNEL:-out/vmlinuz} -initrd ${INITRD:-out/initramfs.cpio.gz} \
  -append "console=ttyS0 ${EXTRA_APPEND:-}" \
  -m 256 -smp 1 -nographic -no-reboot \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:${HOSTPORT}-:${VMPORT} \
  -device e1000,netdev=n0