#!/bin/bash
# Build the enfarfega super-minimal VM image: kernel + initramfs, no disk.
#
# Outputs (out/): vmlinuz, initramfs.cpio.gz, SHA256SUMS (SEV measurement baseline).
# Node config is baked into init from env:
#   LISTEN (default 0.0.0.0:9001) NEXT (empty=exit) DHPRIV (hex 32B) COVER (200ms) EXIT=1
set -euo pipefail
cd "$(dirname "$0")"
REL=https://dl-cdn.alpinelinux.org/alpine/latest-stable
LISTEN=${LISTEN:-0.0.0.0:9001}
NEXT=${NEXT:-}
DHPRIV=${DHPRIV:-$(printf '11%.0s' $(seq 32) | tr -d '\n')}
COVER=${COVER:-200ms}
EXIT=${EXIT:-0}
VMIP=${VMIP:-10.0.2.15/24}
VMGW=${VMGW:-10.0.2.2}
VMDNS=${VMDNS:-10.0.2.3}
OUT=${OUT:-out}
mkdir -p "$OUT" work
for repo in community main; do
  curl -sSLo "work/APKINDEX-$repo.tar.gz" --retry 5 --retry-delay 2 --retry-all-errors "$REL/$repo/x86_64/APKINDEX.tar.gz"
  tar -xf "work/APKINDEX-$repo.tar.gz" -C work APKINDEX
  mv work/APKINDEX "work/APKINDEX-$repo"
done

apk() { # apk <pkg> -> finds pkg in community|main, extracts into work/x
  local pkg="$1" repo ver=""
  for repo in community main; do
    ver=$(awk -v p="$pkg" '$0=="P:"p{getline; if($0~/^V:/){sub(/^V:/,"");print;exit}}' "work/APKINDEX-$repo")
    [ -n "$ver" ] && break
  done
  [ -n "$ver" ] || { echo "build: missing $pkg" >&2; exit 1; }
  curl -sSLo work/app.apk --retry 5 --retry-delay 2 --retry-all-errors "$REL/$repo/x86_64/$pkg-$ver.apk"
  rm -rf work/x; mkdir -p work/x
  tar -xf work/app.apk -C work/x 2>/dev/null
}

echo "[1/4] kernel..."
# Alpine >=3.23 ships kernels as linux-lts<major.minor> (boot/vmlinuz-lts<major.minor>);
# older releases use the vmlinuz-lts package. Prefer whichever exists.
KPKG=vmlinuz-lts
grep -q "^P:vmlinuz-lts$" work/APKINDEX-community 2>/dev/null || KPKG=$(grep "^P:linux-lts" work/APKINDEX-community | head -1 | sed 's/^P://')
[ -n "$KPKG" ] || { echo "build: no kernel package found" >&2; exit 1; }
echo "      kernel package: $KPKG"
apk "$KPKG"
if [ ! -f "$OUT/vmlinuz" ]; then
  cp "$(find work/x/boot -name 'vmlinuz*' | head -1)" "$OUT/vmlinuz"
fi
# Alpine kernels ship every NIC driver as a module; e1000 has no deps.
MOD=$(find work/x/lib/modules -name 'e1000.ko.gz' 2>/dev/null | head -1)
[ -n "$MOD" ] || { echo "build: e1000.ko.gz not found in kernel apk" >&2; exit 1; }
gunzip -c "$MOD" > work/e1000.ko

echo "[2/4] busybox (static)..."
apk busybox-static
BX=$(find work/x -type f -name 'busybox*' | head -1)
[ -n "$BX" ] || { echo "build: busybox binary not found" >&2; exit 1; }

echo "[3/4] node binary (static)..."
(cd .. && CGO_ENABLED=0 go build -o vm/work/node ./server/cmd/enfarfega-node)

echo "[4/4] initramfs..."
rm -rf work/root; mkdir -p work/root/bin work/root/proc work/root/sys work/root/dev work/root/etc
cp "$BX" work/root/bin/busybox
chmod +x work/root/bin/busybox
for a in sh udhcpc ip hostname insmod sleep ifconfig grep awk; do ln -sf busybox "work/root/bin/$a"; done
cp work/node work/root/node; chmod +x work/root/node
cp work/e1000.ko work/root/e1000.ko

EXFLAG=""
[ "$EXIT" = "1" ] && EXFLAG=" -exit"
cat > work/root/init <<EOF
#!/bin/sh
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sys /sys 2>/dev/null
mount -t devtmpfs dev /dev 2>/dev/null
insmod /e1000.ko 2>/dev/null
i=0
while [ ! -e /sys/class/net/eth0 ] && [ \$i -lt 30 ]; do
  sleep 0.2
  i=\$((i+1))
done
ip link set eth0 up 2>/dev/null || ifconfig eth0 up 2>/dev/null
# Static addressing (qemu user-net defaults: 10.0.2.15/24, gw 10.0.2.2, dns 10.0.2.3).
ip addr add "$VMIP" dev eth0 2>/dev/null
ip route add default via "$VMGW" 2>/dev/null
echo "nameserver $VMDNS" > /etc/resolv.conf 2>/dev/null
VMADDR=\$(ip addr show eth0 2>/dev/null | grep -m1 "inet " | awk '{print \$2}')
echo "ENFARFEGA-VM-BOOT listen=$LISTEN next=${NEXT:-exit} ip=\${VMADDR:-none}"
exec /node -listen "$LISTEN" -next "$NEXT" -dhpriv "$DHPRIV" -cover "$COVER"$EXFLAG
EOF
chmod +x work/root/init
(cd work/root && find . | cpio -o -H newc 2>/dev/null | gzip -9) > "$OUT/initramfs.cpio.gz"

sha256sum "$OUT/vmlinuz" "$OUT/initramfs.cpio.gz" > "$OUT/SHA256SUMS"
echo "done: $(ls -la out | tail -n +2 | awk '{print $9, $5}')"