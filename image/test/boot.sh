#!/usr/bin/env bash
# Boots the built scro VM image under QEMU with UEFI firmware, as a cloud server boots it, and checks it from
# outside: the guest's boot report must name UEFI, a DHCP lease, the dm-verity root the manifest names, the
# release version, a data partition made on first boot and kept on the next, and the proxy and gate processes
# serving. QEMU runs in a container (test/Dockerfile.qemu), with KVM when the machine has it.
#
#   image/test/boot.sh <out dir>   # the directory image/build.sh wrote: scro-vm.raw and manifest.json
set -euo pipefail

OUT=$(cd "${1:?usage: boot.sh <out dir>}" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
RUNNER=scro-image-qemu:test
WORK=$(mktemp -d "${TMPDIR:-/tmp}/scro-image-boot.XXXXXX")
NAME=scro-image-boot-$$
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

docker build -q --platform linux/amd64 -t "$RUNNER" -f "$HERE/Dockerfile.qemu" "$HERE" >/dev/null

# A provider's disk is larger than the image: the guest must grow into it on first boot.
cp "$OUT/scro-vm.raw" "$WORK/disk.raw"
truncate -s 2G "$WORK/disk.raw"

field() { python3 -I -c 'import json, sys; v = json.load(open(sys.argv[1])); [v := v[k] for k in sys.argv[2:]]; print(v)' "$OUT/manifest.json" "$@"; }
VERITY=$(field verityRoot)
VERSION=$(field version)
PORT=$(field bootReport port)

kvm=()
[ -c /dev/kvm ] && [ -r /dev/kvm ] && kvm=(--device /dev/kvm)

# Boots the disk once and prints the boot report once both processes serve, or the last report after 240 s. With
# no report at all, it fails with the console's tail.
boot() {
  local label=$1 host_port
  rm -f "$WORK/console.log"
  docker run -d --name "$NAME" "${kvm[@]}" -e PORT="$PORT" -v "$WORK:/work" -p "127.0.0.1::$PORT" "$RUNNER" >/dev/null
  host_port=$(docker port "$NAME" "$PORT/tcp" | head -n1 | sed 's/.*://')
  local report="" line
  for _ in $(seq 1 120); do
    line=$( (exec 3<>"/dev/tcp/127.0.0.1/$host_port" && timeout 5 head -n1 <&3) 2>/dev/null || true)
    case "$line" in SCRO-VM-BOOT*) report=$line ;; esac
    case "$report" in *" proxy=ok gate=ok"*) break ;; esac
    sleep 2
  done
  docker logs "$NAME" > "$WORK/qemu.log" 2>&1 || true
  docker rm -f "$NAME" >/dev/null
  cp "$WORK/console.log" "$OUT/console-${label// /-}.log" 2>/dev/null || true
  case "$report" in
    *" proxy=ok gate=ok"*) echo "$label: $report" >&2 ;;
    SCRO-VM-BOOT*) echo "$label: $report; console tail:" >&2; tail -n 40 "$WORK/console.log" >&2 || true ;;
    *)
      echo "$label: no boot report; QEMU said:" >&2
      tail -n 20 "$WORK/qemu.log" >&2 || true
      echo "console tail:" >&2
      tail -n 40 "$WORK/console.log" >&2 || true
      return 1
      ;;
  esac
  printf '%s\n' "$report"
}

expect_field() {
  local report=$1 key=$2 want=$3 got
  got=$(printf '%s\n' "$report" | tr ' ' '\n' | sed -n "s/^$key=//p")
  if [ "$got" != "$want" ]; then
    echo "FAIL: $key=$got, want $want" >&2
    exit 1
  fi
}

# The serial console is readable from outside the guest, on a cloud server by anyone with the provider account, so
# the proxy's first-boot setup code must never reach it.
expect_console_clean() {
  local log="$OUT/console-${1// /-}.log"
  if grep -q 'setup_code' "$log"; then
    echo "FAIL: $1: the serial console carries the proxy's setup_code line" >&2
    exit 1
  fi
}

# Reads a file from the data partition of the stopped disk, as root of that partition sees it. The guest is killed,
# not shut down, so its last writes may sit in the ext4 journal: e2fsck replays it on a copy before debugfs reads.
data_file() {
  docker run --rm -v "$WORK:/work" --entrypoint sh "$RUNNER" -c '
    set -e
    set -- $(partx -g -o START,SECTORS -n 3 /work/disk.raw)
    dd if=/work/disk.raw of=/work/data.img bs=512 skip="$1" count="$2" status=none
    e2fsck -fy /work/data.img > /dev/null 2>&1 || true
    debugfs -R "cat $0" /work/data.img 2>/dev/null
    rm -f /work/data.img' "$1"
}

first=$(boot "first boot")
expect_console_clean "first boot"
expect_field "$first" mode uefi
expect_field "$first" net dhcp
expect_field "$first" verity "$VERITY"
expect_field "$first" version "$VERSION"
expect_field "$first" data new
expect_field "$first" proxy ok
expect_field "$first" gate ok

second=$(boot "second boot")
expect_console_clean "second boot"
expect_field "$second" data kept
expect_field "$second" verity "$VERITY"
expect_field "$second" proxy ok
expect_field "$second" gate ok

# The console check is not vacuous: the proxy did log its setup code, to its log on the data partition.
if ! data_file /log/proxy.log | grep -q 'setup_code'; then
  echo "FAIL: the proxy's log on the data partition holds no setup_code line; its lines:" >&2
  data_file /log/proxy.log | sed -E 's/"setup_code":"[^"]*"/"setup_code":"[redacted]"/' | head -n 5 >&2
  exit 1
fi

echo "boot check: pass"
