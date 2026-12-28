#!/bin/bash
# Entrypoint for the Azure encfs sidecar container.
# remotefs mounts the sealed disk (formatting a blank blob inside the TEE first).
# On first boot, this script creates scro's data directories and writes the shared
# seam secret once. Other containers wait for <share>/.scro-init.
# It also publishes what scro-proxy (UID/GID 65532) attests to: Caddy's public leaf
# certificates in <share>/tls-public, and the CCE policy in attest-public beside the
# mount point, on the volume the containers share.
# <share>/caddy holds the TLS private keys. It belongs to Caddy's own UID and GID
# (65533), so scro-proxy cannot read it, and Caddy cannot read what the others own.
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
proxy_gid=65532
caddy_uid=65533
policy_dir="$(dirname "$mount_dir")/attest-public"
vault_host="${ENCFS_VAULT_HOST:-}"
ui_host="${ENCFS_UI_HOST:-}"
scro_config_bin="${ENCFS_SCRO_CONFIG_BIN:-/usr/local/bin/scro-config}"
cert_sync_interval="${ENCFS_CERT_SYNC_INTERVAL:-30}"
cert_retry_interval="${ENCFS_CERT_RETRY_INTERVAL:-5}"
next_cert_export=0
cce_policy_max_bytes=174768
bg_pid=""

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

# The UVM writes the group's CCE policy to a directory with a random name in each
# container's root file system and names it only in UVM_SECURITY_CONTEXT_DIR. A
# template cannot know that path, so publish the policy at a fixed one. scro-proxy
# checks its digest against HOST_DATA in the signed report.
publish_cce_policy() {
  local ctx_dir="${UVM_SECURITY_CONTEXT_DIR:-}"
  while [ "${#ctx_dir}" -gt 1 ] && [ "${ctx_dir%/}" != "$ctx_dir" ]; do
    ctx_dir="${ctx_dir%/}"
  done
  local src="$ctx_dir/security-policy-base64"
  local dst="$policy_dir/security-policy-base64" tmp="$policy_dir/.security-policy-base64.tmp"
  if [ -L "$policy_dir" ]; then
    echo "encfs-init: warning: refusing symlink policy directory $policy_dir" >&2
    return 0
  fi
  if [ -z "$ctx_dir" ]; then
    echo "encfs-init: warning: the UVM security context holds no CCE policy" >&2
    rm -f "$dst"
    return 0
  fi
  case "$ctx_dir" in
    /*) ;;
    *)
      echo "encfs-init: warning: refusing non-absolute UVM_SECURITY_CONTEXT_DIR" >&2
      rm -f "$dst"
      return 0
      ;;
  esac
  if [ -L "$ctx_dir" ] || [ -L "$src" ]; then
    echo "encfs-init: warning: refusing symlink CCE policy source" >&2
    rm -f "$dst"
    return 0
  fi
  if [ ! -f "$src" ] || [ ! -s "$src" ]; then
    echo "encfs-init: warning: the UVM security context holds no CCE policy" >&2
    rm -f "$dst"
    return 0
  fi
  mkdir -p "$policy_dir"
  chmod 0750 "$policy_dir"
  chown "0:$proxy_gid" "$policy_dir"
  rm -f "$tmp"
  (umask 077; head -c "$((cce_policy_max_bytes + 1))" "$src" > "$tmp")
  local nbytes
  nbytes=$(wc -c < "$tmp" | tr -d '[:space:]')
  if [ "$nbytes" -eq 0 ] || [ "$nbytes" -gt "$cce_policy_max_bytes" ]; then
    echo "encfs-init: warning: refusing CCE policy outside 1..${cce_policy_max_bytes} byte limit" >&2
    rm -f "$tmp" "$dst"
    return 0
  fi
  chmod 0640 "$tmp"
  chown "0:$proxy_gid" "$tmp"
  mv -f "$tmp" "$dst"
}

# Exports Caddy's public leaf certificates and schedules the next export. It runs the
# exporter in the background so that SIGTERM interrupts the wait.
export_public_certs() {
  local rc=0
  timeout 20 "$scro_config_bin" export-public-certs \
    "$share/caddy/data/caddy/certificates" "$vault_host" "$ui_host" "$share/tls-public" "$proxy_gid" &
  bg_pid=$!
  wait "$bg_pid" || rc=$?
  bg_pid=""
  if [ "$rc" -eq 3 ]; then
    # Caddy holds no valid certificate for both hosts yet.
    next_cert_export=$((SECONDS + cert_retry_interval))
    return 0
  fi
  if [ "$rc" -ne 0 ]; then
    echo "encfs-init: export-public-certs exited with $rc" >&2
  fi
  next_cert_export=$((SECONDS + cert_sync_interval))
}

cleanup() {
  trap '' SIGTERM SIGINT
  if [ -n "${bg_pid:-}" ]; then
    kill "$bg_pid" 2>/dev/null || true
    wait "$bg_pid" 2>/dev/null || true
    bg_pid=""
  fi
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

if { [ -n "$vault_host" ] && [ -z "$ui_host" ]; } || { [ -z "$vault_host" ] && [ -n "$ui_host" ]; }; then
  echo "encfs-init: ENCFS_VAULT_HOST and ENCFS_UI_HOST must be set together" >&2
  exit 1
fi
if [ -n "$vault_host" ]; then
  if [ ! -x "$scro_config_bin" ]; then
    echo "encfs-init: $scro_config_bin is not executable" >&2
    exit 1
  fi
  for interval in "$cert_sync_interval" "$cert_retry_interval"; do
    if [[ ! "$interval" =~ ^[1-9][0-9]{0,4}$ ]]; then
      echo "encfs-init: certificate export intervals must be whole seconds from 1 to 99999" >&2
      exit 1
    fi
  done
fi

# scro-proxy reads the policy once, as soon as the sealed disk is mounted. The disk can
# already hold everything else it waits for, so publish the policy before mounting.
publish_cce_policy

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

if [ -L "$share/tls-public" ]; then
  # The exporter refuses a symlink too, so nothing is published through it.
  echo "encfs-init: warning: refusing symlink certificate directory $share/tls-public" >&2
elif [ ! -d "$share/tls-public" ]; then
  mkdir "$share/tls-public"
  chmod 0750 "$share/tls-public"
  chown "0:$proxy_gid" "$share/tls-public"
fi

if [ ! -f "$share/.scro-init" ]; then
  mkdir -p "$share/proxy" "$share/gate" "$share/caddy/data" "$share/caddy/config" "$share/seam"
  chown 65532:65532 "$share/proxy"
  chmod 700 "$share/proxy"
  chown 1000:1000 "$share/gate"
  chmod 700 "$share/gate"
  chmod 700 "$share/caddy" "$share/caddy/data" "$share/caddy/config"
  chown -hPR "$caddy_uid:$caddy_uid" "$share/caddy"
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

# A disk whose first boot left this tree to root: Caddy cannot open it as its own
# user. chown -hPR changes the top directory last without following symlinks, so
# an interrupted run repeats safely.
if [ -L "$share/caddy" ] || [ ! -d "$share/caddy" ]; then
  echo "encfs-init: $share/caddy is missing or a symlink" >&2
  exit 1
fi
caddy_owner=$(stat -c %u "$share/caddy")
if [ "$caddy_owner" = 0 ]; then
  chown -hPR "$caddy_uid:$caddy_uid" "$share/caddy"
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
  if [ -n "$vault_host" ] && (( SECONDS >= next_cert_export )); then
    export_public_certs
  fi
  sleep 1 &
  bg_pid=$!
  wait "$bg_pid" || true
  bg_pid=""
done
