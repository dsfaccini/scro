#!/bin/bash
# Entrypoint for the Azure encfs sidecar container.
# remotefs mounts the sealed disk (formatting a blank blob inside the TEE first).
# On first boot, this script creates scro's data directories and writes the shared
# seam secret once. Other containers wait for <share>/.scro-init.
set -euo pipefail

share="${ENCFS_SHARE:-/mnt/remote/share}"
mount_dir="${ENCFS_MOUNT:-/mnt/remote/.filesystem-0}"
remotefs_bin="${REMOTEFS_BIN:-/bin/remotefs}"
azmount_bin="${AZMOUNT_BIN:-/bin/azmount}"
# On usr-merged systems (including Azure Linux 3.0), /bin is a symlink to
# usr/bin, so /proc/<pid>/exe resolves to /usr/bin/azmount.
azmount_bin_real=$(readlink -f "$azmount_bin" 2>/dev/null || printf '%s' "$azmount_bin")
umount_interval="${ENCFS_UMOUNT_INTERVAL:-0.5}"
umount_attempts=40

azmount_alive() {
  local proc_dir comm_name target
  for proc_dir in /proc/[0-9]*; do
    [ -r "$proc_dir/comm" ] || continue
    read -r comm_name < "$proc_dir/comm" 2>/dev/null || continue
    [ "$comm_name" = "azmount" ] || continue
    target=$(readlink "$proc_dir/exe" 2>/dev/null) || continue
    if [ "$target" = "$azmount_bin_real" ]; then
      return 0
    fi
  done
  return 1
}

cleanup() {
  trap '' SIGTERM SIGINT
  sync 2>/dev/null || true

  local unmounted=0 attempt
  if ! mountpoint -q "$mount_dir" 2>/dev/null; then
    unmounted=1
  else
    for ((attempt = 1; attempt <= umount_attempts; attempt++)); do
      if umount "$mount_dir" 2>/dev/null; then
        unmounted=1
        break
      fi
      if (( attempt < umount_attempts )); then
        sync 2>/dev/null || true
        sleep "$umount_interval"
      fi
    done
  fi

  if [ "$unmounted" -eq 1 ]; then
    sync 2>/dev/null || true
    if ! cryptsetup close remote-crypt-0 2>/dev/null; then
      echo "encfs-init: warning: cryptsetup close remote-crypt-0 failed" >&2
    fi
  else
    echo "encfs-init: warning: $mount_dir remained busy after ${umount_attempts} unmount attempts; skipping cryptsetup close" >&2
  fi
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

# Verify that the encrypted filesystem is actually mounted at $mount_dir and
# that $share resolves to it before creating directories or writing secrets.
if ! mountpoint -q "$mount_dir"; then
  echo "encfs-init: $mount_dir is not an active mountpoint" >&2
  exit 1
fi
if [ ! -d "$share" ]; then
  echo "encfs-init: $share directory is missing" >&2
  exit 1
fi
share_real=$(readlink -f "$share")
mount_real=$(readlink -f "$mount_dir")
if [ -z "$share_real" ] || [ "$share_real" != "$mount_real" ]; then
  echo "encfs-init: $share ($share_real) does not resolve to $mount_dir ($mount_real)" >&2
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

  if [ ! -s "$share/seam/proxy" ] || [ ! -s "$share/seam/gate" ]; then
    seam=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
    if [ "${#seam}" -ne 64 ]; then
      echo "encfs-init: failed to generate 32-byte seam secret" >&2
      exit 1
    fi
    for svc in proxy gate; do
      tmp="$share/seam/.${svc}.tmp.$$"
      rm -f "$tmp"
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
  rm -f "$init_tmp"
  : > "$init_tmp"
  mv -f "$init_tmp" "$share/.scro-init"
  sync
fi

echo "sealed disk ready: $(df -Ph "$share/" | tail -1)"
while true; do
  if ! mountpoint -q "$mount_dir"; then
    echo "encfs-init: $mount_dir is no longer mounted" >&2
    exit 1
  fi
  if ! azmount_alive; then
    echo "encfs-init: azmount is no longer running" >&2
    exit 1
  fi
  sleep 1 &
  wait $! || true
done
