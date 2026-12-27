#!/bin/bash
# Entrypoint for the Azure encfs sidecar container.
# remotefs mounts the sealed disk (formatting a blank blob inside the TEE first).
# On first boot, this script creates scro's data directories and writes the shared
# seam secret once. Other containers wait for <share>/.scro-init.
set -euo pipefail

share="${ENCFS_SHARE:-/mnt/remote/share}"
mount_dir="${ENCFS_MOUNT:-/mnt/remote/.filesystem-0}"
remotefs_bin="${REMOTEFS_BIN:-/bin/remotefs}"

cleanup() {
  sync 2>/dev/null || true
  umount "$mount_dir" 2>/dev/null || true
  cryptsetup close remote-crypt-0 2>/dev/null || true
  exit 0
}
trap cleanup SIGTERM SIGINT

if [ -z "${EncfsSideCarArgs:-}" ]; then
  echo "encfs-init: EncfsSideCarArgs is required" >&2
  exit 1
fi

if ! "$remotefs_bin" -base64 "$EncfsSideCarArgs" -loglevel "${LogLevel:-info}"; then
  echo "encfs-init: remotefs failed" >&2
  exit 1
fi

if [ ! -f "$share/.scro-init" ]; then
  mkdir -p "$share/proxy" "$share/gate" "$share/caddy/data" "$share/caddy/config" "$share/seam"
  chown 65532:65532 "$share/proxy"
  chmod 700 "$share/proxy"
  chown 1000:1000 "$share/gate"
  chmod 700 "$share/gate"
  chmod 700 "$share/caddy" "$share/caddy/data" "$share/caddy/config"
  chmod 755 "$share/seam"

  if [ ! -f "$share/seam/proxy" ] || [ ! -f "$share/seam/gate" ]; then
    seam=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
    if [ "${#seam}" -ne 64 ]; then
      echo "encfs-init: failed to generate 32-byte seam secret" >&2
      exit 1
    fi
    for svc in proxy gate; do
      tmp="$share/seam/.${svc}.tmp.$$"
      (umask 177; printf '%s' "$seam" > "$tmp")
      chmod 0600 "$tmp"
      if [ "$svc" = "proxy" ]; then
        chown 65532:65532 "$tmp"
      else
        chown 1000:1000 "$tmp"
      fi
      mv -f "$tmp" "$share/seam/$svc"
    done
    unset seam
    echo "seam secret written to the sealed disk"
  fi

  sync
  init_tmp="$share/.scro-init.tmp.$$"
  : > "$init_tmp"
  mv -f "$init_tmp" "$share/.scro-init"
  sync
fi

echo "sealed disk ready: $(df -Ph "$share/" | tail -1)"
while true; do
  sleep 1 &
  wait $! || true
done
