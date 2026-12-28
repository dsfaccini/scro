#!/bin/bash
# Assembles the scro VM's raw disk image inside the builder (image/Dockerfile). image/build-image.sh mounts:
#   /in/rootfs.tar      the gate image's file system, exported
#   /in/scro-proxy      the proxy binary, from the proxy image
#   /in/scro-config     strict user_data parser and Caddyfile generator
#   /in/claim-relay     in-guest mTLS claim.sock relay daemon
#   /in/caddy           pinned Caddy 2.11 binary
#   /in/proxy-gate.env  the gates' lookup lists (gate/deploy/proxy-gate.env.example)
#   /in/release         the version, and /in/commit the public commit it builds from
# and writes /out/scro-vm.raw, /out/manifest.json and the verification files beside them.
#
# Layout: GPT, an EFI system partition that boots under UEFI (GRUB) and BIOS (syslinux), and a read-only squashfs
# root with its dm-verity hash tree appended. The kernel command line carries the root hash. The guest adds its
# data partition on first boot (image/initrd/init).
set -euo pipefail
export SOURCE_DATE_EPOCH=0 TZ=UTC LC_ALL=C

OUT=/out
WORK=/tmp/scro-vm
rm -rf "$WORK"
mkdir -p "$WORK" "$OUT"
RELEASE=$(cat /in/release)
COMMIT=$(cat /in/commit)
KVER=$(ls /lib/modules | head -n1)

# --- 1. the root file system ---------------------------------------------------------------------------------
ROOT="$WORK/root"
mkdir -p "$ROOT"
tar -x -f /in/rootfs.tar -C "$ROOT" --exclude='./dev/*' --exclude='./proc/*' --exclude='./sys/*' --exclude='./.dockerenv'
install -D -m 0755 /in/scro-proxy "$ROOT/usr/local/bin/scro-proxy"
install -D -m 0755 /in/scro-config "$ROOT/usr/local/bin/scro-config"
install -D -m 0755 /in/claim-relay "$ROOT/usr/local/bin/claim-relay"
install -D -m 0755 /in/caddy "$ROOT/usr/local/bin/caddy"
install -D -m 0755 /bin/busybox "$ROOT/usr/local/sbin/busybox"
install -D -m 0755 /build/rootfs-overlay/sbin/scro-init "$ROOT/sbin/scro-init"
install -D -m 0644 /build/rootfs-overlay/etc/scro/amd-milan-asvk.der "$ROOT/etc/scro/amd-milan-asvk.der"
install -D -m 0644 /build/rootfs-overlay/etc/scro/amd-milan-ark.der "$ROOT/etc/scro/amd-milan-ark.der"
install -D -m 0644 /in/proxy-gate.env "$ROOT/etc/scro/proxy-gate.env"
printf '%s\n' "$RELEASE" > "$ROOT/etc/scro-release"
grep -q '^scro-proxy:' "$ROOT/etc/passwd" || echo 'scro-proxy:x:65532:65532::/nonexistent:/usr/sbin/nologin' >> "$ROOT/etc/passwd"
grep -q '^scro-proxy:' "$ROOT/etc/group" || echo 'scro-proxy:x:65532:' >> "$ROOT/etc/group"
# Use 65533 for scro-caddy and 65531 for scro-relay (avoiding Debian nobody/nogroup at 65534).
grep -q '^scro-caddy:' "$ROOT/etc/passwd" || echo 'scro-caddy:x:65533:65533::/nonexistent:/usr/sbin/nologin' >> "$ROOT/etc/passwd"
grep -q '^scro-caddy:' "$ROOT/etc/group" || echo 'scro-caddy:x:65533:' >> "$ROOT/etc/group"
grep -q '^scro-relay:' "$ROOT/etc/passwd" || echo 'scro-relay:x:65531:65531::/nonexistent:/usr/sbin/nologin' >> "$ROOT/etc/passwd"
grep -q '^scro-relay:' "$ROOT/etc/group" || echo 'scro-relay:x:65531:' >> "$ROOT/etc/group"
for pair in scro-proxy:65532 scro-caddy:65533 scro-relay:65531; do
  acct=${pair%%:*}
  id=${pair##*:}
  if awk -F: -v a="$acct" -v u="$id" '$3==u && $1!=a { found=1 } END { exit !found }' "$ROOT/etc/passwd"; then
    echo "build.sh: UID $id collides with another account in /etc/passwd" >&2
    exit 1
  fi
  if awk -F: -v a="$acct" -v g="$id" '$3==g && $1!=a { found=1 } END { exit !found }' "$ROOT/etc/group"; then
    echo "build.sh: GID $id collides with another group in /etc/group" >&2
    exit 1
  fi
done
if [ ! -x "$ROOT/usr/bin/setpriv" ]; then
  echo "build.sh: /usr/bin/setpriv missing from rootfs" >&2
  exit 1
fi
# No package manager and no way to log in.
rm -rf "$ROOT"/usr/bin/apt* "$ROOT"/usr/bin/dpkg* "$ROOT/usr/lib/apt" "$ROOT/var/lib/apt" "$ROOT/var/lib/dpkg" \
  "$ROOT/var/cache/apt" "$ROOT/etc/apt" "$ROOT/usr/share/doc" "$ROOT/usr/share/man" \
  "$ROOT/bin/login" "$ROOT/usr/bin/login" "$ROOT/usr/bin/su" "$ROOT/bin/su" "$ROOT/sbin/getty" "$ROOT/sbin/agetty" \
  "$ROOT/usr/sbin/agetty" "$ROOT/usr/bin/passwd"
mkdir -p "$ROOT/data" "$ROOT/run" "$ROOT/tmp" "$ROOT/dev" "$ROOT/proc" "$ROOT/sys"
ln -sfn /run/resolv.conf "$ROOT/etc/resolv.conf"
find "$ROOT" -exec touch -h -d @0 {} +
mksquashfs "$ROOT" "$WORK/root.squashfs" -noappend -comp xz -all-root -no-xattrs -quiet
SQ=$(stat -c %s "$WORK/root.squashfs")
SQ_PAD=$(( (SQ + 4095) / 4096 * 4096 ))
truncate -s "$SQ_PAD" "$WORK/root.squashfs"
veritysetup format --salt="$(printf '%s' "$COMMIT" | sha256sum | cut -c1-64)" \
  --uuid=5343524f-524f-4f54-5631-000000000001 \
  "$WORK/root.squashfs" "$WORK/root.verity" > "$WORK/verity.info"
ROOT_HASH=$(awk '/Root hash:/{print $3}' "$WORK/verity.info")
cat "$WORK/root.squashfs" "$WORK/root.verity" > "$WORK/part2.bin"
P2=$(stat -c %s "$WORK/part2.bin")
P2_MIB=$(( (P2 + 1048575) / 1048576 ))
truncate -s $(( P2_MIB * 1048576 )) "$WORK/part2.bin"

# --- 2. the initrd: busybox, the modules and the three tools the init runs --------------------------------
INITRD="$WORK/initrd"
mkdir -p "$INITRD"/{bin,sbin,etc,proc,sys,dev,run,tmp,newroot,lib/modules/"$KVER"}
cp /bin/busybox "$INITRD/bin/busybox"
for cmd in sh ip udhcpc awk grep cut cat echo sleep mkdir mount umount modprobe basename readlink head \
  switch_root blockdev cp dd rm sync chmod wc; do
  ln -s busybox "$INITRD/bin/$cmd"
done
copy_bin() {
  local bin=$1 lib
  install -D -m 0755 "$bin" "$INITRD/sbin/$(basename "$bin")"
  for lib in $(ldd "$bin" | awk '/=> \//{print $3} /^\s*\/lib/{print $1}'); do
    install -D -m 0644 "$lib" "$INITRD$lib"
  done
}
copy_bin /usr/sbin/veritysetup
copy_bin /usr/sbin/sgdisk
copy_bin /usr/sbin/mke2fs
copy_bin /usr/sbin/cryptsetup
copy_bin /usr/bin/tpm2
# libtss2-tctildr dlopens the device TCTI at runtime, so ldd does not list it.
install -D -m 0644 /usr/lib/x86_64-linux-gnu/libtss2-tcti-device.so.0.0.0 \
  "$INITRD/lib/x86_64-linux-gnu/libtss2-tcti-device.so.0.0.0"
ln -s libtss2-tcti-device.so.0.0.0 "$INITRD/lib/x86_64-linux-gnu/libtss2-tcti-device.so.0"
for tcmd in tpm2_createprimary tpm2_createpolicy tpm2_create tpm2_load \
  tpm2_startauthsession tpm2_policypcr tpm2_unseal tpm2_flushcontext tpm2_pcrread tpm2_pcrextend; do
  ln -s tpm2 "$INITRD/sbin/$tcmd"
done
install -D -m 0755 /lib64/ld-linux-x86-64.so.2 "$INITRD/lib64/ld-linux-x86-64.so.2"
copy_mod() {
  local m=$1 path rel d
  path=$(modinfo -k "$KVER" -n "$m" 2>/dev/null || true)
  { [ -z "$path" ] || [ "$path" = "(builtin)" ] || [ ! -f "$path" ]; } && return 0
  rel="${path#/lib/modules/"$KVER"/}"
  [ -f "$INITRD/lib/modules/$KVER/$rel" ] && return 0
  install -D -m 0644 "$path" "$INITRD/lib/modules/$KVER/$rel"
  for d in $(modinfo -k "$KVER" -F depends "$m" 2>/dev/null | tr ',' ' '); do copy_mod "$d"; done
}
# sev-guest calls crypto_alloc_aead("gcm(aes)") at probe time without declaring module depends,
# so package gcm and its ghash backends explicitly alongside aesni_intel.
for m in virtio_pci virtio_net virtio_blk virtio_scsi nvme e1000 e1000e ena net_failover failover af_packet squashfs \
  dm-mod dm-verity dm-crypt xts aesni_intel ghash_generic ghash_clmulni_intel gcm sev-guest sha256_generic ext4 crc32c_generic; do
  copy_mod "$m"
done
cp "/lib/modules/$KVER"/modules.{order,builtin,builtin.modinfo} "$INITRD/lib/modules/$KVER/" 2>/dev/null || true
depmod -b "$INITRD" "$KVER"
cat > "$INITRD/etc/udhcpc.script" <<'EOF'
#!/bin/sh
case "$1" in
  deconfig) ip addr flush dev "$interface" 2>/dev/null || true ;;
  bound|renew)
    ip addr flush dev "$interface" 2>/dev/null || true
    ip addr add "$ip/$subnet" dev "$interface"
    for r in ${router:-}; do ip route replace default via "$r" dev "$interface"; break; done
    if [ -n "${dns:-}" ]; then
      : > /run/resolv.conf
      for d in $dns; do echo "nameserver $d" >> /run/resolv.conf; done
    fi
    ;;
esac
EOF
chmod 0755 "$INITRD/etc/udhcpc.script"
install -m 0755 /build/init "$INITRD/init"
find "$INITRD" -exec touch -h -d @0 {} +
(cd "$INITRD" && find . -print0 | sort -z | cpio --null -o -H newc --reproducible --quiet) | gzip -n -9 > "$WORK/initrd.img"

# --- 3. the boot partition --------------------------------------------------------------------------------------
SECUREBOOT=false
SEAL=none
PCR_POLICY=""
if [ -e /sb/sb.key ] || [ -e /sb/sb.crt ]; then
  if [ ! -s /sb/sb.key ] || [ ! -s /sb/sb.crt ]; then
    echo "build.sh: both /sb/sb.key and /sb/sb.crt must be present and non-empty" >&2
    exit 1
  fi
  SECUREBOOT=true
  SEAL=tpm
  PCR_POLICY="sha256:0,4,7,15"
fi

cp "/boot/vmlinuz-$KVER" "$WORK/vmlinuz"
if [ "$SECUREBOOT" = "true" ]; then
  # Secure Boot UKI: kernel, initrd, and cmdline (including scro.verity and scro.seal=tpm)
  # live inside one signed PE/COFF EFI binary booted directly by UEFI (no unsigned GRUB config).
  CMDLINE="console=tty0 console=ttyS0,115200n8 scro.verity=$ROOT_HASH scro.hashoffset=$SQ_PAD scro.seal=tpm"
  printf 'ID=scro\nNAME=scro\nVERSION_ID=%s\n' "$RELEASE" > "$WORK/os-release"
  printf '%s' "$CMDLINE" > "$WORK/cmdline.txt"
  STUB=/usr/lib/systemd/boot/efi/linuxx64.efi.stub
  next_vma=0
  while read -r sz vma; do
    end=$(( (0x$vma + 0x$sz + 4095) / 4096 * 4096 ))
    [ "$end" -gt "$next_vma" ] && next_vma=$end
  done < <(objdump -h "$STUB" | awk '/^[[:space:]]*[0-9]+[[:space:]]+\./ { print $3, $4 }')
  align_up() { echo $(( ($1 + 4095) / 4096 * 4096 )); }
  osrel_vma=$next_vma
  cmdline_vma=$(align_up $(( osrel_vma + $(stat -c %s "$WORK/os-release") )))
  linux_vma=$(align_up $(( cmdline_vma + $(stat -c %s "$WORK/cmdline.txt") )))
  initrd_vma=$(align_up $(( linux_vma + $(stat -c %s "$WORK/vmlinuz") )))
  SB_DATE=$(date -u -d "@${SOURCE_DATE_EPOCH}" '+%Y-%m-%d %H:%M:%S')
  NO_FAKE_STAT=1 faketime -f "$SB_DATE" objcopy \
    --add-section .osrel="$WORK/os-release" --change-section-vma .osrel="$(printf '0x%x' "$osrel_vma")" \
    --add-section .cmdline="$WORK/cmdline.txt" --change-section-vma .cmdline="$(printf '0x%x' "$cmdline_vma")" \
    --add-section .linux="$WORK/vmlinuz" --change-section-vma .linux="$(printf '0x%x' "$linux_vma")" \
    --add-section .initrd="$WORK/initrd.img" --change-section-vma .initrd="$(printf '0x%x' "$initrd_vma")" \
    "$STUB" "$WORK/uki.efi"
  NO_FAKE_STAT=1 faketime -f "$SB_DATE" \
    sbsign --key /sb/sb.key --cert /sb/sb.crt --output "$WORK/BOOTX64.EFI" "$WORK/uki.efi" >/dev/null
  sbverify --cert /sb/sb.crt "$WORK/BOOTX64.EFI" >/dev/null
  touch -d @0 "$WORK/BOOTX64.EFI"
  ESP_MIB=$(( ($(stat -c %s "$WORK/BOOTX64.EFI") + 8 * 1048576) / 1048576 + 1 ))
  [ "$ESP_MIB" -lt 34 ] && ESP_MIB=34
  dd if=/dev/zero of="$WORK/esp.img" bs=1M count="$ESP_MIB" status=none
  mkfs.vfat --invariant -F 32 -i 5343524f -n SCROBOOT "$WORK/esp.img" >/dev/null
  mmd -i "$WORK/esp.img" ::/EFI ::/EFI/BOOT
  mcopy -m -i "$WORK/esp.img" "$WORK/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
else
  CMDLINE="console=tty0 console=ttyS0,115200n8 scro.verity=$ROOT_HASH scro.hashoffset=$SQ_PAD"
  cat > "$WORK/grub.cfg" <<EOF
set timeout=0
set default=0
search --no-floppy --label --set=root SCROBOOT
menuentry "scro" {
  linux /boot/vmlinuz $CMDLINE
  initrd /boot/initrd.img
}
EOF
  cat > "$WORK/syslinux.cfg" <<EOF
DEFAULT scro
TIMEOUT 0
PROMPT 0
LABEL scro
  LINUX /boot/vmlinuz
  INITRD /boot/initrd.img
  APPEND $CMDLINE
EOF
  grub-mkimage -O x86_64-efi -p /boot/grub -o "$WORK/BOOTX64.EFI" part_gpt fat normal linux search search_label configfile
  touch -d @0 "$WORK/BOOTX64.EFI" "$WORK/vmlinuz" "$WORK/initrd.img" "$WORK/grub.cfg" "$WORK/syslinux.cfg"
  ESP_MIB=$(( ($(stat -c %s "$WORK/vmlinuz") + $(stat -c %s "$WORK/initrd.img") + 8 * 1048576) / 1048576 + 1 ))
  [ "$ESP_MIB" -lt 34 ] && ESP_MIB=34
  dd if=/dev/zero of="$WORK/esp.img" bs=1M count="$ESP_MIB" status=none
  mkfs.vfat --invariant -F 32 -i 5343524f -n SCROBOOT "$WORK/esp.img" >/dev/null
  syslinux --install "$WORK/esp.img"
  mmd -i "$WORK/esp.img" ::/EFI ::/EFI/BOOT ::/boot ::/boot/grub
  mcopy -m -i "$WORK/esp.img" "$WORK/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
  mcopy -m -i "$WORK/esp.img" "$WORK/grub.cfg" ::/boot/grub/grub.cfg
  mcopy -m -i "$WORK/esp.img" "$WORK/vmlinuz" ::/boot/vmlinuz
  mcopy -m -i "$WORK/esp.img" "$WORK/initrd.img" ::/boot/initrd.img
  mcopy -m -i "$WORK/esp.img" "$WORK/syslinux.cfg" ::/syslinux.cfg
fi

# --- 4. the disk ------------------------------------------------------------------------------------------------
RAW="$OUT/scro-vm.raw"
TOTAL_MIB=$(( 1 + ESP_MIB + P2_MIB + 1 ))
rm -f "$RAW"
truncate -s $(( TOTAL_MIB * 1048576 )) "$RAW"
P2_START=$(( (1 + ESP_MIB) * 2048 ))
sgdisk --clear --disk-guid=5343524f-4449-534b-5631-000000000002 \
  --new=1:2048:+"${ESP_MIB}M" --typecode=1:EF00 --change-name=1:SCROBOOT \
  --partition-guid=1:5343524f-5041-5254-5631-000000000011 --attributes=1:set:2 \
  --new=2:"$P2_START":+"${P2_MIB}M" --typecode=2:8300 --change-name=2:SCROROOT \
  --partition-guid=2:5343524f-5041-5254-5631-000000000012 \
  "$RAW" >/dev/null
dd if=/usr/lib/syslinux/mbr/gptmbr.bin of="$RAW" bs=440 count=1 conv=notrunc status=none
dd if="$WORK/esp.img" of="$RAW" bs=512 seek=2048 conv=notrunc status=none
dd if="$WORK/part2.bin" of="$RAW" bs=512 seek="$P2_START" conv=notrunc status=none

SHA=$(sha256sum "$RAW" | cut -d' ' -f1)
BYTES=$(stat -c %s "$RAW")
cat > "$OUT/manifest.json" <<EOF
{
  "bootReport": { "port": 8090 },
  "bytes": $BYTES,
  "commit": "$COMMIT",
  "file": "scro-vm.raw",
  "pcrPolicy": "$PCR_POLICY",
  "seal": "$SEAL",
  "secureBoot": $SECUREBOOT,
  "sha256": "$SHA",
  "verityRoot": "$ROOT_HASH",
  "version": "$RELEASE"
}
EOF
echo "$SHA  scro-vm.raw" > "$OUT/scro-vm.raw.sha256"
cp "$WORK/verity.info" "$OUT/verity.info"
sgdisk -p "$RAW" > "$OUT/partition-table.txt"
echo "built scro-vm.raw: $BYTES bytes, sha256 $SHA, verity $ROOT_HASH"
