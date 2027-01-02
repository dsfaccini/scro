#!/usr/bin/env bash
# The host kit's restarts, staged plan, SIGHUP fetch-lists reload, status and rollback, with real
# Docker. The tree is the kit and the deployment files of this checkout, with small stand-in images
# built on a local base image. The test moves that base between runs, so any rebuild gets new image
# ids, as a build by a newer compose does.
#
#   sudo gate/deploy/host/scro-host.test.sh
#
# Root, Docker, bash, python3, curl, iproute2, nftables and UFW. The scro project uses test ports 18080 and 18443 for Caddy
# and the agent listener on 8080.
# The fixture state stays below TMPDIR, which the Docker daemon must also be able to see.
set -euo pipefail

deploy=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)
fail() { echo "FAIL: $*" >&2; exit 1; }

# Use Docker's inspect formatter and give each backend a controlled route.
r21_bridge_controls() (
  local kit=$1 named="br-r21-$$" network default_id route_dev
  local gate_dev='' gate_source=''
  # shellcheck source=/dev/null
  source "$kit"

  docker network inspect -f '{{json .Options}}' scro_default |
    python3 -c 'import json, sys; assert "com.docker.network.bridge.name" not in (json.load(sys.stdin) or {})' ||
    fail "the default Compose bridge fixture must omit the bridge-name option"
  default_id=$(docker network inspect -f '{{.Id}}' scro_default)
  network=$(docker network create --opt "com.docker.network.bridge.name=$named" "scro-test-r21-$$")
  trap 'docker network rm "$network" >/dev/null' EXIT

  # Called by r21_check_bridge in the sourced kit.
  # shellcheck disable=SC2317,SC2329
  ip() {
    local dev=$route_dev src=172.30.0.1
    case $* in
      '-j -4 route get 172.30.0.11') ;;
      '-j -4 route get 172.30.0.12') dev=${gate_dev:-$dev}; src=${gate_source:-$src} ;;
      *) return 1 ;;
    esac
    printf '[{"dev":"%s","prefsrc":"%s"}]\n' "$dev" "$src"
  }

  route_dev=br-${default_id:0:12}
  r21_check_bridge scro_default 172.30.0.11 172.30.0.12 172.30.0.1 ||
    fail "R21 refused the generated name of the default Compose bridge"
  route_dev=$named
  r21_check_bridge "$network" 172.30.0.11 172.30.0.12 172.30.0.1 ||
    fail "R21 refused an explicit br-* name"
  route_dev=docker0
  r21_check_bridge bridge 172.30.0.11 172.30.0.12 172.30.0.1 ||
    fail "R21 refused docker0"
  if gate_dev=br-wrong r21_check_bridge bridge 172.30.0.11 172.30.0.12 172.30.0.1; then
    fail "R21 accepted a mismatched Gate route device"
  fi
  if gate_source=172.30.0.2 r21_check_bridge bridge 172.30.0.11 172.30.0.12 172.30.0.1; then
    fail "R21 accepted a mismatched Gate route source"
  fi
  echo "ok: R21 accepts the default bridge, explicit br-* and docker0 and refuses a wrong device or source"
)

# Exercise Caddy P-384 key_type config, P-384 SSH host-key generation, and
# PQ-first KexAlgorithms probing (including graceful fallback without PQ KEX).
# shellcheck disable=SC2034,SC2317,SC2329
ssh_caddy_hardening_controls() (
  local kit=$1 fixture=$2 deploy_dir=$3 out fp_before fp_after mode
  # shellcheck source=/dev/null
  source "$kit"
  mkdir -p "$fixture/prefix"
  DEPLOY=$deploy_dir

  for mode in public tailnet; do
    network() { printf '%s\n' "$mode"; }
    env_get() {
      case $1 in
        SCRO_TAILNET_IP) printf '100.100.10.3\n' ;;
        *) return 1 ;;
      esac
    }
    out=$(r21_caddy_config)
    grep -Eq '^[[:space:]]*key_type[[:space:]]+p384$' <<<"$out" ||
      fail "r21_caddy_config ($mode) omitted key_type p384"
  done
  grep -Eq '^[[:space:]]*key_type[[:space:]]+p384$' "$deploy_dir/caddy-dns/Caddyfile" ||
    fail "caddy-dns/Caddyfile omitted key_type p384"
  grep -Eq '^[[:space:]]*key_type[[:space:]]+p384$' "$deploy_dir/Caddyfile" ||
    fail "deploy/Caddyfile omitted key_type p384"
  grep -Eq '^[[:space:]]*key_type[[:space:]]+p384$' "$deploy_dir/admission-fence/Caddyfile.host" ||
    fail "admission-fence/Caddyfile.host omitted key_type p384"
  echo "ok: Caddy configs request ECDSA P-384 keys"

  ensure_ssh_host_keys "$fixture/prefix"
  [[ -f $fixture/prefix/etc/ssh/ssh_host_ecdsa_key ]] || fail "ECDSA host key missing"
  [[ -f $fixture/prefix/etc/ssh/ssh_host_ed25519_key ]] || fail "Ed25519 host key missing"
  out=$(ssh-keygen -l -f "$fixture/prefix/etc/ssh/ssh_host_ecdsa_key")
  [[ $out == 384\ *"(ECDSA)" ]] || fail "expected 384-bit ECDSA host key, got: $out"
  fp_before=$(awk '{print $2}' <<<"$out")
  ensure_ssh_host_keys "$fixture/prefix"
  fp_after=$(ssh-keygen -l -f "$fixture/prefix/etc/ssh/ssh_host_ecdsa_key" | awk '{print $2}')
  [[ $fp_before == "$fp_after" ]] || fail "ensure_ssh_host_keys rotated an existing host key"
  echo "ok: ensure_ssh_host_keys generates P-384 ECDSA and preserves existing host keys"

  # Probe with stub sshd/ssh covering full PQ, single PQ, and classical-only hosts.
  local mock_kex='' mock_sshd_rc=0 mock_ssh_kex=''
  sshd() {
    [[ $mock_sshd_rc -eq 0 ]] || return "$mock_sshd_rc"
    printf 'kexalgorithms %s\n' "$mock_kex"
  }
  ssh() {
    printf '%s\n' "$mock_ssh_kex"
  }

  mock_kex='ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,curve25519-sha256,curve25519-sha256@libssh.org,sntrup761x25519-sha512,mlkem768x25519-sha256'
  out=$(ssh_kex_line "$fixture/prefix/etc/ssh/ssh_host_ed25519_key") || fail "full PQ probe failed"
  [[ $out == 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,ecdh-sha2-nistp384,ecdh-sha2-nistp521,curve25519-sha256,curve25519-sha256@libssh.org' ]] ||
    fail "unexpected full PQ KexAlgorithms line: $out"

  mock_kex='curve25519-sha256,ecdh-sha2-nistp384,sntrup761x25519-sha512'
  out=$(ssh_kex_line "$fixture/prefix/etc/ssh/ssh_host_ed25519_key") || fail "sntrup-only PQ probe failed"
  [[ $out == 'KexAlgorithms sntrup761x25519-sha512,ecdh-sha2-nistp384,curve25519-sha256' ]] ||
    fail "unexpected sntrup-only KexAlgorithms line: $out"

  mock_kex='curve25519-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384'
  mock_ssh_kex=$'mlkem768x25519-sha256\ncurve25519-sha256'
  if out=$(ssh_kex_line "$fixture/prefix/etc/ssh/ssh_host_ed25519_key"); then
    fail "classical-only sshd should not emit KexAlgorithms even if ssh client supports PQ: $out"
  fi

  mock_sshd_rc=1
  mock_ssh_kex=$'curve25519-sha256\necdh-sha2-nistp256'
  if out=$(ssh_kex_line "$fixture/prefix/etc/ssh/ssh_host_ed25519_key"); then
    fail "classical-only ssh fallback should not emit KexAlgorithms: $out"
  fi
  echo "ok: ssh_kex_line orders PQ KEX first and degrades gracefully without PQ support"
)

# Exercise Gate health checks, R21 admission probing, wait_for_unlock ordering,
# and boundary reporting without mutating host state.
# shellcheck disable=SC2034,SC2317,SC2329
r21_admission_controls() (
  local kit=$1 fixture=$2 calls=$2/calls probe_count=0 gate_open=1 vault_open=1
  local gate_body='' out=''
  # shellcheck source=/dev/null
  source "$kit"
  mkdir -p "$fixture"
  FENCE_STATE=$fixture/fence
  mkdir -p "$FENCE_STATE"

  curl() {
    local arg sock='' url=''
    while [[ $# -gt 0 ]]; do
      case $1 in
        --unix-socket) sock=$2; shift 2 ;;
        -H|--max-time) shift 2 ;;
        -fsS) shift ;;
        *) url=$1; shift ;;
      esac
    done
    if [[ -n $sock ]]; then
      echo "$sock $url" >>"$calls"
      probe_count=$((probe_count + 1))
      case $sock in
        */gate.sock) [[ $gate_open -eq 1 && ( $probe_count -ge 3 || ${fail_first:-0} -eq 0 ) ]] ;;
        */vault.sock) [[ $vault_open -eq 1 ]] ;;
        *) return 1 ;;
      esac
      return $?
    fi
    [[ -n $gate_body ]] && printf '%s\n' "$gate_body"
  }
  sleep() { :; }
  log() { printf '==> %s\n' "$*"; }

  gate_body='not-json'
  ! wait_gate_ready http://127.0.0.1:3000/api/health 1 || fail "wait_gate_ready accepted non-JSON"
  gate_body='{"ok":false,"version":"v0.13.0-rc.2"}'
  ! wait_gate_ready http://127.0.0.1:3000/api/health 1 || fail "wait_gate_ready accepted ok=false"
  gate_body='{"ok":true,"version":""}'
  ! wait_gate_ready http://127.0.0.1:3000/api/health 1 || fail "wait_gate_ready accepted empty version"
  gate_body='{"ok":true,"version":"v0.13.0-rc.2"}'
  wait_gate_ready http://127.0.0.1:3000/api/health 1 || fail "wait_gate_ready refused healthy Gate"

  # staged and enforced probe gate.sock /api/health and vault.sock /v1/presets.
  for mode in staged enforced; do
    printf '{"enforcement_mode":"%s"}\n' "$mode" >"$FENCE_STATE/fence.json"
    : >"$calls"
    gate_open=1 vault_open=1 probe_count=0 fail_first=0
    r21_admission_open || fail "$mode admission should be open"
    [[ $(cat "$calls") == $'/run/scro-ingress-fence/gate.sock http://localhost/api/health\n/run/scro-ingress-fence/vault.sock http://localhost/v1/presets' ]] ||
      fail "unexpected $mode admission probes: $(cat "$calls")"
    gate_open=0
    ! r21_admission_open || fail "$mode admission accepted closed gate.sock"
    gate_open=1 vault_open=0
    ! r21_admission_open || fail "$mode admission accepted closed vault.sock"
  done

  # Transient staged block opens cleanly inside r21_admission_ready.
  printf '{"enforcement_mode":"staged"}\n' >"$FENCE_STATE/fence.json"
  gate_open=1 vault_open=1 probe_count=0 fail_first=1
  r21_admission_ready 5 || fail "r21_admission_ready did not wait for transient staged block"

  # Persistent block fails loudly without returning success.
  gate_open=0 fail_first=0
  if out=$( (r21_admission_ready 2) 2>&1 ); then
    fail "r21_admission_ready succeeded while blocked"
  fi
  [[ $out == *"R21 fence admission did not open for proxy and gate within 2s"* ]] ||
    fail "unexpected r21_admission_ready error: $out"

  # uninitialized (and missing fence.json) probes gate.sock /api/health and vault.sock /v1/status.
  rm -f "$FENCE_STATE/fence.json"
  : >"$calls"
  gate_open=1 vault_open=1
  r21_admission_open || fail "uninitialized admission should be open"
  [[ $(cat "$calls") == $'/run/scro-ingress-fence/gate.sock http://localhost/api/health\n/run/scro-ingress-fence/vault.sock http://localhost/v1/status' ]] ||
    fail "unexpected uninitialized probes: $(cat "$calls")"

  # fenced and reset_pending check only vault.sock /v1/status (gate origin stays closed).
  for mode in fenced reset_pending; do
    printf '{"enforcement_mode":"%s"}\n' "$mode" >"$FENCE_STATE/fence.json"
    : >"$calls"
    gate_open=0 vault_open=1
    r21_admission_ready 2 >/dev/null || fail "$mode defensive route should be admitted"
    [[ $(cat "$calls") == '/run/scro-ingress-fence/vault.sock http://localhost/v1/status' ]] ||
      fail "unexpected $mode probes: $(cat "$calls")"
  done

  # Corrupt fence.json fails closed.
  printf '{broken\n' >"$FENCE_STATE/fence.json"
  ! r21_admission_open || fail "corrupt fence.json passed admission check"

  # wait_for_unlock refuses to print the unlock URL when R21 admission is blocked.
  printf '{"enforcement_mode":"staged"}\n' >"$FENCE_STATE/fence.json"
  unset SCRO_HOST_SKIP_UNLOCK_WAIT
  proxy_status_json() { echo '{"vault":"locked"}'; }
  r21_tree() { return 0; }
  env_get() { [[ $1 != SCRO_VAULT_HOST ]] || echo vault.example.test; }
  gate_open=0
  r21_admission_ready() { die "blocked"; }
  if out=$( (wait_for_unlock) 2>&1 ); then
    fail "wait_for_unlock printed unlock URL while admission was blocked: $out"
  fi
  [[ $out != *"unlock the vault:"* ]] || fail "wait_for_unlock leaked unlock URL while blocked: $out"

  # r21_report_boundary reflects live admission state (used by check and status).
  ufw_status() { echo "Status: active"; }
  r21_web_firewall_ok() { return 0; }
  r21_verify_running() { return 0; }
  network() { echo public; }
  gate_open=1 vault_open=1
  out=$(r21_report_boundary 2>&1) || fail "r21_report_boundary failed while open: $out"
  [[ $out == *"R21 admission: open (proxy and gate admitted)"* ]] || fail "unexpected boundary output: $out"
  gate_open=0
  if out=$(r21_report_boundary 2>&1); then
    fail "r21_report_boundary passed while admission was blocked: $out"
  fi
  [[ $out == *"R21 admission: blocked (proxy or gate did not pass admission)"* ]] || fail "unexpected blocked output: $out"
  printf '{"enforcement_mode":"fenced"}\n' >"$FENCE_STATE/fence.json"
  out=$(r21_report_boundary 2>&1) || fail "r21_report_boundary failed while fenced with defensive route open: $out"
  [[ $out == *"R21 admission: restricted (fenced; defensive routes open)"* ]] || fail "unexpected fenced output: $out"
  echo "ok: R21 admission readiness gates unlock URL, waits cleanly, and reports check/status state"
)

# Run the real upgrade --finish over stand-ins for Docker, the restart and the probes.
upgrade_finish_controls() (
  local kit=$1 fixture=$2 out
  mkdir -p "$fixture"
  cat >"$fixture/upgrade-notice.py" <<'PY'
import sys
open(sys.path[0] + "/calls", "a").write(f"notice {sys.argv[1]}\n")
PY
  cat >"$fixture/stubs" <<'SH'
KIT=$FIXTURE
SCRO=$FIXTURE/scro
lock_host_transition() { :; }
setup_audit() { :; }
finish_images() { :; }
service_needs_recreate() { [[ $1 == proxy ]]; }
r21_prepare_ingress() { :; }
r21_reconcile_web_firewall() { :; }
r21_legacy_caddy_stop() { :; }
r21_stop_ingress() { :; }
r21_model() { echo vault gate trust bridge; }
r21_check_bridge() { :; }
r21_sockets_ok() { :; }
sync_gates_file() { :; }
write_planned_restart() { :; }
record_proxy_version() { :; }
tree_version() { echo v1; }
start_caddy() { :; }
wait_for_unlock() { echo unlock >>"$KIT/calls"; }
systemctl() { :; }
id() { echo 1; }
r21_tree() { :; }
r21_fence_mode() { echo staged; }
sleep() { :; }
container_ip() { echo 192.0.2.1; }
wait_ready() { :; }
backend_ready() { :; }
wait_gate_ready() { [[ $CASE != unhealthy ]]; }
compose() {
  case $* in
    'ps -q '*) echo "$3" ;;
    'config --format json') echo '{"services":{"proxy":{"image":"proxy"},"gate":{"image":"gate"}}}' ;;
  esac
}
docker() {
  if [[ $1 == inspect && $CASE == image && ${*: -1} == gate ]]; then echo old; else echo "${*: -1}"; fi
}
r21_admission_open() {
  echo probe >>"$KIT/calls"
  [[ $CASE != blocked && $(grep -c probe "$KIT/calls") -gt 3 ]]
}
cmd_status() { echo status >>"$KIT/calls"; [[ $CASE != status ]] && r21_admission_open; }
SH
  finish() {
    : >"$fixture/calls"
    CASE=$1 FIXTURE=$fixture bash -ec 'source "$1"; source "$FIXTURE/stubs"; cmd_upgrade --finish' scro-host "$kit" 2>&1
  }

  out=$(finish transient) || fail "a transient admission refusal failed upgrade --finish: $out"
  [[ $(uniq "$fixture/calls") == $'notice start\nnotice finish\nprobe\nunlock\nprobe\nstatus\nprobe' ]] ||
    fail "upgrade --finish ran out of order: $(cat "$fixture/calls")"
  if out=$(finish blocked); then fail "upgrade --finish hid blocked admission: $out"; fi
  [[ $(uniq "$fixture/calls") == $'notice start\nnotice finish\nprobe' && $out == *"upgrade interrupted"* ]] ||
    fail "blocked admission kept the agent update notice: $(cat "$fixture/calls")"
  if out=$(finish status); then fail "upgrade --finish hid a failed status check: $out"; fi
  [[ $(tail -n1 "$fixture/calls") == status ]] || fail "a failed status check was not the last step: $(cat "$fixture/calls")"
  [[ $out == *"agents reach the proxy again, but a status check above failed"* && $out != *"upgrade interrupted"* ]] ||
    fail "unexpected failed status message: $out"
  for state in unhealthy image; do
    if out=$(finish "$state"); then fail "upgrade --finish accepted $state services: $out"; fi
    [[ $(cat "$fixture/calls") == 'notice start' && $out == *"upgrade interrupted"* ]] ||
      fail "upgrade --finish restored the agent route to $state services: $out"
  done
  echo "ok: upgrade --finish restores the agent route once the selected services answer, before the unlock"
)

# set-telemetry writes one closed value and restarts the gate process only; telemetry prints the log escaped.
# shellcheck disable=SC2034,SC2317,SC2329
telemetry_controls() (
  local kit=$1 fixture=$2 out bad proxy_changed=1 log_text=''
  # shellcheck source=/dev/null
  source "$kit"
  mkdir -p "$fixture"
  DEPLOY=$fixture
  printf 'SCRO_GATE_HOST=scro.example.com\nSCRO_GATE_SEAM_SECRET=kept\n' >"$DEPLOY/.env"
  service_needs_recreate() { [[ $1 != proxy || $proxy_changed == 1 ]] && echo "its image changed"; }
  apply_restart() { echo restarted; }
  compose() { [[ $1 == exec ]] || return 1; printf '%s' "$log_text"; }

  for bad in '' yes 'on
CF_API_TOKEN=x'; do
    if out=$(cmd_set_telemetry "$bad" 2>&1); then fail "set-telemetry accepted a value off its list: $bad"; fi
  done
  if out=$(cmd_set_telemetry local 2>&1); then fail "set-telemetry would have restarted the proxy process: $out"; fi
  [[ $(cat "$DEPLOY/.env") == $'SCRO_GATE_HOST=scro.example.com\nSCRO_GATE_SEAM_SECRET=kept' ]] ||
    fail "a refused set-telemetry changed deploy/.env"
  [[ $(cmd_telemetry) == $'setting: off\nno report yet' ]] || fail "telemetry before any report: $(cmd_telemetry)"

  proxy_changed=0
  out=$(cmd_set_telemetry local) || fail "set-telemetry local failed: $out"
  [[ $out == *restarted* && $(env_get SCRO_GATE_TELEMETRY) == local && $(env_get SCRO_GATE_SEAM_SECRET) == kept ]] ||
    fail "set-telemetry did not save and restart: $out"
  [[ " ${HOST_KEYS[*]} " == *" SCRO_GATE_TELEMETRY "* ]] || fail "reset would drop the telemetry setting"

  log_text='{"week":"2026-W47","outcome":"failed","status":503,"body":"{\"agents\":1}"}
{"week":"2026-W48","outcome":"local\u001b[2J","status":null,"body":"{\"agents\":2}"}
'
  out=$(cmd_telemetry) || fail "telemetry failed: $out"
  [[ $out == $'setting: local\n2026-W47: failed (HTTP 503)\n2026-W48: local\\u001b[2J\nlatest report:\n{\n  "agents": 2\n}' ]] ||
    fail "telemetry printed: $out"
  log_text='not json'
  if out=$(cmd_telemetry 2>&1); then fail "telemetry hid a log that does not read: $out"; fi
  echo "ok: set-telemetry takes four values and restarts only the gate process, and telemetry prints the log"
)

# Exercise each inspect label lookup with real Docker metadata and inert callers.
# The sourced kit calls the stubs below.
# shellcheck disable=SC2034,SC2317,SC2329
inspect_label_controls() (
  local kit=$1 fixture=$2 known_id known_hash fixture_id target missing decision plan
  local unlabeled_id='' labeled_volume='' unlabeled_volume='' old out
  # shellcheck source=/dev/null
  source "$kit"
  mkdir -p "$fixture"
  trap '
    if [[ -n $unlabeled_id ]]; then command docker rm -v "$unlabeled_id" >/dev/null; fi
    if [[ -n $labeled_volume ]]; then command docker volume rm "$labeled_volume" >/dev/null; fi
    if [[ -n $unlabeled_volume ]]; then command docker volume rm "$unlabeled_volume" >/dev/null; fi
  ' EXIT

  known_id=$(compose ps -q proxy)
  known_hash=$(SCRO_IMAGE_TAG=local compose config --hash proxy | awk '{ print $2 }')
  [[ -n $known_id && -n $known_hash ]] || fail "the installed proxy must have a target config hash"
  unlabeled_id=$(docker create scro-proxy:local)
  GATES_FILE=$fixture/no-gates-file
  compose() {
    case $* in
      'ps -q proxy') printf '%s\n' "$fixture_id" ;;
      'ps -q gate'|'ps -q caddy') ;;
      'config --hash proxy') [[ -z $target ]] || printf 'proxy %s\n' "$target" ;;
      'config --format json') echo '{"services":{"proxy":{"image":"scro-proxy:local"}}}' ;;
      *) return 1 ;;
    esac
  }
  compose_at() { shift; compose "$@"; }
  build_inputs() { :; }
  service_config() { :; }
  gate_status_json() { return 1; }
  for missing in none running target both; do
    fixture_id=$known_id target=$known_hash
    if [[ $missing == running || $missing == both ]]; then fixture_id=$unlabeled_id; fi
    if [[ $missing == target || $missing == both ]]; then target=; fi
    plan=$(print_restart_plan "$SCRO")
    if [[ $missing == none ]]; then
      if decision=$(service_needs_recreate proxy); then fail "matching config hashes required recreation: $decision"; fi
      [[ $plan == *"plan: proxy unchanged"* ]] || fail "matching config hashes changed the plan: $plan"
    else
      decision=$(service_needs_recreate proxy) || fail "$missing missing config hash skipped recreation"
      [[ $decision == "its compose settings changed" && $plan == *"plan: proxy restarts (its compose settings changed)"* ]] ||
        fail "$missing missing config hash gave a misleading decision or plan: $decision; $plan"
    fi
    echo "ok: config-hash plan and recreate decision agree with $missing missing"
  done

  labeled_volume=$(docker volume create --label com.docker.compose.project=cram --label com.docker.compose.volume=gate-data)
  unlabeled_volume=$(docker volume create --label com.docker.compose.project=cram)
  old=$fixture/cram
  DEPLOY=$fixture/scro/gate/deploy
  mkdir -p "$old/gate/deploy/host" "$DEPLOY"
  touch "$old/gate/deploy/.env"
  export R21_TEST_MIGRATE_CALLS=$fixture/migrate-calls
  cat >"$old/gate/deploy/host/cram-host" <<'SH'
#!/bin/sh
echo stop >>"$R21_TEST_MIGRATE_CALLS"
exit 1
SH
  chmod +x "$old/gate/deploy/host/cram-host"
  project_volumes() {
    [[ $1 != cram ]] || printf '%s\n' "$labeled_volume" "$unlabeled_volume"
  }
  docker() {
    if [[ $1 == volume && $2 == create ]]; then
      echo create >>"$R21_TEST_MIGRATE_CALLS"
      return 1
    fi
    command docker "$@"
  }
  cp() { echo copy >>"$R21_TEST_MIGRATE_CALLS"; return 1; }
  if out=$(migrate "$old" 2>&1); then fail "migration accepted a volume without a Compose label"; fi
  [[ $out == *"cram volume $unlabeled_volume has no Compose volume label"* &&
     ! -e $R21_TEST_MIGRATE_CALLS && ! -e $DEPLOY/.env ]] ||
    fail "missing volume label did not refuse before stopping or copying: $out"
  echo "ok: migration checks every volume label before stopping, creating or copying"
)

# Generate malformed variants from known-good Compose and Docker output.
r21_metadata_cases() {
  python3 -c '
import copy, json, sys

kind, bridge = sys.argv[1:]
baseline = json.load(sys.stdin)
missing = object()

def emit(label, expected, data):
    print(label, expected, json.dumps(data), sep="\t")

def change(label, expected, path, value=missing):
    data = copy.deepcopy(baseline)
    node = data
    for part in path[:-1]:
        node = node[part]
    if value is missing:
        node.pop(path[-1], None)
    else:
        node[path[-1]] = value
    emit(label, expected, data)

def required(path, reason, wrong_type):
    label = ".".join(map(str, path))
    for shape, value in (("missing", missing), ("null", None), ("malformed", wrong_type)):
        change(f"{label} {shape}", reason, path, value)

if kind == "live":
    print("invalid inspect JSON", "invalid Docker backend inspection", "{", sep="\t")
    emit("wrong inspect result count", "invalid Docker backend inspection", [])
    emit("wrong inspect result type", "invalid Docker backend inspection", {})
    for path, reason, wrong_type in (
        ((0, "Config"), "missing Docker backend Config", []),
        ((0, "HostConfig"), "missing Docker backend HostConfig", []),
        ((0, "NetworkSettings"), "missing Docker backend NetworkSettings", []),
        ((0, "NetworkSettings", "Networks"), "missing Docker backend networks", []),
        ((0, "NetworkSettings", "Networks", bridge, "IPAddress"), "unexpected Docker backend address", 1),
        ((0, "HostConfig", "PortBindings"), "invalid Docker backend port bindings", []),
        ((0, "HostConfig", "PortBindings", "8080/tcp", 0, "HostIp"), "unexpected Docker agent listener binding", 1),
        ((0, "HostConfig", "PortBindings", "8080/tcp", 0, "HostPort"), "unexpected Docker agent listener binding", 8080),
        ((1, "Config", "Env"), "invalid Docker backend environment", {}),
    ):
        required(path, reason, wrong_type)
    change("wrong network", "unexpected Docker backend networks", (0, "NetworkSettings", "Networks"), {})
    change("null endpoint", "invalid Docker backend endpoint", (0, "NetworkSettings", "Networks", bridge), None)
    change("null agent bind list", "invalid Docker agent listener binding", (0, "HostConfig", "PortBindings", "8080/tcp"), None)
    change("Gate publishes a port", "unexpected Docker backend published ports", (1, "HostConfig", "PortBindings"),
           baseline[0]["HostConfig"]["PortBindings"])
    for idx, role in ((0, "Proxy"), (1, "Gate")):
        flags = (idx, "HostConfig", "PublishAllPorts")
        required(flags, "unexpected Docker backend published ports", "false")
        change(f"{role} publishes all ports", "unexpected Docker backend published ports", flags, True)
    change("Gate PortBindings omitted", "pass", (1, "HostConfig", "PortBindings"))
    change("Gate PortBindings null", "pass", (1, "HostConfig", "PortBindings"), None)

    for idx, role, other in ((0, "PROXY", "GATE"), (1, "GATE", "PROXY")):
        key = f"SCRO_{role}_ADMISSION_KEY_FILE"
        forbidden = f"SCRO_{other}_ADMISSION_KEY_FILE"
        env = baseline[idx]["Config"]["Env"]
        without_key = [entry for entry in env if not entry.startswith(key + "=")]
        for optional_value in (forbidden, forbidden + "="):
            form = "empty" if optional_value.endswith("=") else "bare"
            change(f"{role} forbidden {form} key", "Docker backend has a forbidden admission-key variable",
                   (idx, "Config", "Env"), env + [optional_value])
        for form, value in (("bare", key), ("empty", key + "="), ("wrong", key + "=VALUE_MUST_NOT_PRINT")):
            change(f"{role} required {form} key", "Docker backend Fence or admission-key input does not match the host",
                   (idx, "Config", "Env"), without_key + [value])
        change(f"{role} duplicate checked key", "duplicate Docker backend custody variable",
               (idx, "Config", "Env"), env + [key + "=VALUE_MUST_NOT_PRINT"])
    for entry, reason in (
        (None, "invalid Docker backend environment entry"),
        ("BAD\x00NAME=VALUE_MUST_NOT_PRINT", "invalid Docker backend environment entry"),
        ("=VALUE_MUST_NOT_PRINT", "invalid Docker backend environment name"),
        ("BAD NAME", "invalid Docker backend environment name"),
    ):
        change("malformed Docker environment entry", reason, (1, "Config", "Env"), baseline[1]["Config"]["Env"] + [entry])
else:
    print("invalid Compose JSON", "invalid rendered Compose model", "{", sep="\t")
    for path, reason, wrong_type in (
        (("services",), "missing rendered Compose services", []),
        (("services", "gate"), "missing rendered backend service", []),
        (("services", "proxy", "ports"), "missing rendered agent listener binding", {}),
        (("services", "proxy", "networks"), "missing rendered backend networks", []),
        (("services", "gate", "environment"), "missing rendered backend environment", []),
        (("networks",), "missing rendered Compose networks", []),
        (("networks", "default"), "missing rendered Compose bridge", []),
        (("networks", "default", "name"), "missing rendered Compose bridge name", []),
        (("networks", "default", "ipam"), "missing rendered Compose bridge IPAM", []),
        (("networks", "default", "ipam", "config"), "missing rendered Compose bridge subnets", {}),
        (("services", "gate", "volumes"), "missing rendered backend mounts", {}),
    ):
        required(path, reason, wrong_type)
    change("null rendered Gate ports", "pass", ("services", "gate", "ports"), None)
    change("null rendered bridge options", "pass", ("networks", "default", "driver_opts"), None)
    change("malformed rendered bridge options", "invalid rendered Compose bridge options", ("networks", "default", "driver_opts"), [])
    change("foreign rendered admission-key name present", "rendered backend has a forbidden admission-key variable",
           ("services", "gate", "environment", "SCRO_PROXY_ADMISSION_KEY_FILE"), None)
    gate_mounts = baseline["services"]["gate"]["volumes"]
    change("null rendered mount entry", "invalid rendered backend mount", ("services", "gate", "volumes"), gate_mounts + [None])
    change("malformed rendered mount target", "invalid rendered backend mount", ("services", "gate", "volumes", 0, "target"), [])
    key_idx = next(i for i, m in enumerate(gate_mounts) if m["target"] == "/etc/scro-fence/admission.key")
    change("null rendered key bind source", "invalid rendered backend bind source",
           ("services", "gate", "volumes", key_idx, "source"), None)
    change("missing rendered key mount", "restore the read-only per-role admission-key mount",
           ("services", "gate", "volumes"), [m for m in gate_mounts if m["target"] != "/etc/scro-fence/admission.key"])
    change("host socket mount", "the host ingress sockets must stay outside the app containers",
           ("services", "gate", "volumes"), gate_mounts + [{"type": "bind", "source": "/run", "target": "/host-run"}])
' "$@"
}

check_r21_metadata_cases() {
  local label expected data result rc
  while IFS=$'\t' read -r label expected data; do
    rc=0
    result=$("$@" <<<"$data" 2>&1) || rc=$?
    if [[ $expected == pass ]]; then
      [[ $rc == 0 ]] || fail "$label did not pass"
    else
      [[ $rc == 1 && $result == "R21: $expected" ]] || fail "$label did not refuse with the expected diagnostic"
    fi
    echo "ok: R21 metadata $label"
  done
}

# Use the shipped Compose inputs for real Docker metadata in the disposable test daemon.
r21_runtime_inspect_controls() (
  local deploy_source=$1 fixture=$2 project="scro-test-inspect-$$"
  local rendered live proxy_id gate_id
  local -a compose_args
  # shellcheck source=/dev/null
  source "$deploy_source/host/scro-host"
  mkdir -p "$fixture"
  DEPLOY=$fixture
  unset SCRO_GATE_NTFY_TOKEN SCRO_GATE_NTFY_URL SCRO_GATE_PUSH_RELAY_URL
  cat >"$DEPLOY/.env" <<'EOF'
SCRO_HOST_NETWORK=public
SCRO_GATE_HOST=gate.example.test
SCRO_VAULT_HOST=vault.example.test
SCRO_PROXY_SELF_ADDRS=192.0.2.1
SCRO_GATE_SEAM_SECRET=synthetic
EOF
  compose_args=(docker compose -p "$project" --env-file "$DEPLOY/.env" -f "$deploy_source/compose.yml"
    -f "$deploy_source/admission-fence/compose.r21.yml")
  rendered=$("${compose_args[@]}" config --format json)
  (
    # Called by r21_model, with the fixture JSON coming from stdin.
    # shellcheck disable=SC2317,SC2329
    compose_at() { cat; }
    r21_model <<<"$rendered" >/dev/null
    r21_metadata_cases model "$project" <<<"$rendered" | check_r21_metadata_cases r21_model
  )

  cat >"$fixture/stand-in.yml" <<'EOF'
services:
  proxy:
    image: scro-test-py
    entrypoint: ["sleep", "3600"]
    healthcheck:
      disable: true
    volumes: !reset []
  gate:
    image: scro-test-py
    entrypoint: ["sleep", "3600"]
    volumes: !reset []
    environment:
      SCRO_TEST_EMPTY: ""
      SCRO_TEST_EQUALS: left=right
EOF
  compose_args+=(-f "$fixture/stand-in.yml")
  trap '"${compose_args[@]}" down --volumes --remove-orphans >/dev/null' EXIT
  "${compose_args[@]}" up -d --no-build proxy gate
  proxy_id=$("${compose_args[@]}" ps -q proxy)
  gate_id=$("${compose_args[@]}" ps -q gate)
  live=$(docker inspect "$proxy_id" "$gate_id")
  docker version --format 'Docker engine {{.Server.Version}}'
  docker compose version
  python3 -c '
import json, sys
proxy, gate = json.load(sys.stdin)
for role, container in (("proxy", proxy), ("gate", gate)):
    assert container["HostConfig"]["PublishAllPorts"] is False
    print(f"{role} HostConfig.PublishAllPorts: boolean")
env = gate["Config"]["Env"]
assert {"SCRO_GATE_NTFY_TOKEN", "SCRO_GATE_NTFY_URL", "SCRO_GATE_PUSH_RELAY_URL",
        "SCRO_TEST_EMPTY=", "SCRO_TEST_EQUALS=left=right"} <= set(env)
' <<<"$live" || fail "Docker did not expose the expected bare, empty and separator-containing environment entries"
  r21_verify_backend_inspect 172.30.0.11 172.30.0.12 "${project}_default" 172.30.0.1 0.0.0.0 <<<"$live"
  echo "ok: real Docker R21 metadata accepts all three bare notification names, NAME= and a value containing ="
  r21_metadata_cases live "${project}_default" <<<"$live" |
    check_r21_metadata_cases r21_verify_backend_inspect 172.30.0.11 172.30.0.12 "${project}_default" 172.30.0.1 0.0.0.0
)

# Run in a private mount and network namespace. Client processes keep the
# two stand-in network namespaces alive for nsenter.
# The sourced kit reads the fixture paths and calls the lifecycle stubs.
# shellcheck disable=SC2034,SC2317,SC2329
ufw_standin() (
  local dir=$1 model=$2 deploy_source=$3 baseline status private public backend caddy real_ufw udp_before
  local private_addr=100.100.10.3 public_addr=192.0.2.1 origin port address pid
  private='' public='' backend='' caddy=''
  trap 'for pid in "$caddy" "$backend" "$private" "$public"; do
    [[ -z $pid ]] || kill "$pid" 2>/dev/null || true
  done; wait || true' EXIT
  mount --make-rprivate /
  mount --bind "$dir/ufw" /etc/ufw
  mount --bind "$dir/default" /etc/default

  # shellcheck source=/dev/null
  source "$deploy_source/host/scro-host"
  # shellcheck disable=SC2030
  DEPLOY=$dir/deploy
  HOST_FIREWALL_STAMP=$dir/firewall-installed
  GATES_FILE=$dir/proxy-gate.env
  mkdir -p "$DEPLOY/admission-fence"
  touch "$DEPLOY/.env"
  env_set SCRO_HOST_NETWORK "$model"
  env_set SCRO_TAILNET_IP "$private_addr"
  env_set SCRO_GATE_HOST gate.example.test
  env_set SCRO_VAULT_HOST vault.example.test

  unshare --net sleep infinity &
  private=$!
  unshare --net sleep infinity &
  public=$!
  local parent_ns
  parent_ns=$(readlink /proc/self/ns/net)
  for pid in "$private" "$public"; do
    for _ in {1..50}; do
      [[ $(readlink "/proc/$pid/ns/net") != "$parent_ns" ]] && break
      sleep .02
    done
    [[ $(readlink "/proc/$pid/ns/net") != "$parent_ns" ]] || fail "client did not enter its isolated namespace"
  done
  ip link set lo up
  ip link add tailscale0 type veth peer name peer0 netns "$private"
  ip addr add "$private_addr/24" dev tailscale0
  ip link set tailscale0 up
  nsenter -t "$private" -n ip addr add 100.100.10.4/24 dev peer0
  nsenter -t "$private" -n ip link set peer0 up
  ip link add public0 type veth peer name peer0 netns "$public"
  ip addr add "$public_addr/24" dev public0
  ip link set public0 up
  nsenter -t "$public" -n ip addr add 192.0.2.2/24 dev peer0
  nsenter -t "$public" -n ip link set peer0 up
  nsenter -t "$public" -n ip route add "$private_addr/32" via "$public_addr"

  cp "$deploy_source/admission-fence/"{compose.r21.yml,Caddyfile.host} "$DEPLOY/admission-fence/"
  harden_firewall
  r21_web_firewall_ok "$model" "$(ufw_status)" || fail "fresh install did not set the web policy"
  real_ufw=$(command -v ufw)
  ufw() {
    local arg
    for arg in "$@"; do
      case $arg in reset|disable|enable|reload) fail "live UFW transition issued $arg" ;; esac
    done
    "$real_ufw" "$@"
  }

  r21_reconcile_web_firewall legacy
  ufw allow in on public0 to any port 2222 proto tcp >/dev/null
  if [[ $model == public ]]; then
    ufw allow 443/udp comment 'operator fixture' >/dev/null
  fi
  (
    iface=public0
    [[ $model != tailnet ]] || iface=tailscale0
    r21_prepare_ingress() { :; }
    r21_legacy_caddy_stop() { fail "cutover reached the Caddy handoff despite an operator rule"; }
    compose() { :; }
    container_ip() { return 1; }
    gate_status_json() { return 1; }
    for action in deny reject; do
      verdict=DROP
      [[ $action == deny ]] || verdict=REJECT
      for service in 80/tcp 443/tcp 443/udp; do
        port=${service%/*}
        proto=${service#*/}
        rule=("$action" in on "$iface" to any port "$port" proto "$proto")
        ufw insert 1 "${rule[@]}" >/dev/null
        before=$(ufw_status)
        for check in apply_restart cmd_status cmd_check; do
          if out=$("$check" 2>&1); then
            fail "$check accepted the $model $action on $service"
          fi
          [[ $out == *"R21: UFW rule shadows host Caddy:"* &&
             $out == *"-i $iface -p $proto "* &&
             $out == *"--dport $port -j $verdict"* ]] ||
            fail "$check did not name the $model $action on $service: $out"
        done
        r21_reconcile_web_firewall legacy >/dev/null
        [[ $(ufw_status) == "$before" ]] || fail "$model $action on $service changed during cutover"
        ufw --force delete "${rule[@]}" >/dev/null
        echo "ok: $model $action on $service is named by cutover, status and check"
      done
    done
  )
  ufw insert 1 deny in to any port 8443 proto tcp >/dev/null
  if [[ $model == tailnet ]]; then
    ufw insert 1 reject in on public0 to any port 80 proto tcp >/dev/null
  fi
  baseline=$(ufw_status)
  r21_web_firewall_ok legacy "$baseline" || fail "legacy firewall was not established"
  ! r21_web_firewall_ok "$model" "$baseline" 2>/dev/null || fail "status accepted missing web allowances"
  ! r21_web_firewall_ok "$model" 'Status: inactive' || fail "status accepted inactive UFW"
  (
    r21_prepare_ingress() { :; }
    r21_legacy_caddy_stop() {
      r21_web_firewall_ok "$model" "$(ufw_status)" || fail "Caddy retired before the UFW policy was active"
      exit 0
    }
    apply_restart
    fail "cutover did not reach the Caddy handoff"
  )
  echo "ok: unrelated earlier UFW rules allow the $model Caddy handoff"
  status=$(ufw_status)
  printf '%s UFW after cutover:\n%s\n' "$model" "$status"
  harden_firewall
  [[ $(ufw_status) == "$status" ]] || fail "repeat install changed the effective UFW rules"
  if [[ $model == tailnet ]]; then
    ufw allow in on public0 to any port 443 proto tcp >/dev/null
    ! r21_web_firewall_ok tailnet "$(ufw_status)" 2>/dev/null || fail "status accepted public TCP 443 in tailnet mode"
    ufw --force delete allow in on public0 to any port 443 proto tcp >/dev/null
  fi

  # Keep the real listener addresses, ports and Unix routes. Use a local CA
  # and fixture upstreams to avoid DNS API calls or external certificates.
  r21_caddy_config | sed -e '/^[[:space:]]*admin off$/a\	local_certs\n\tskip_install_trust' \
    -e '/^[[:space:]]*acme_dns /d' -e "s|/run/scro-ingress-fence/|$dir/|" >"$dir/Caddyfile"
  python3 - "$dir" "$private_addr" <<'PY' &
import http.server, os, socketserver, sys, threading

class Reply(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"scro fixture")
    def log_message(self, *args):
        pass

for origin in ("vault", "gate"):
    server = socketserver.ThreadingUnixStreamServer(os.path.join(sys.argv[1], f"{origin}.sock"), Reply)
    threading.Thread(target=server.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer((sys.argv[2], 8080), Reply).serve_forever()
PY
  backend=$!
  SCRO_GATE_HOST=gate.example.test SCRO_VAULT_HOST=vault.example.test \
    XDG_DATA_HOME="$dir/data" XDG_CONFIG_HOME="$dir/config" \
    "$dir/caddy" run --config "$dir/Caddyfile" --adapter caddyfile >"$dir/caddy.log" 2>&1 &
  caddy=$!
  peer_curl() {
    local peer=$1 host=$2 address=$3 port=$4 scheme=http
    [[ $port != 443 ]] || scheme=https
    nsenter -t "$peer" -n curl --noproxy '*' -ksf --max-time 2 \
      --resolve "$host:$port:$address" "$scheme://$host/"
  }
  for _ in {1..40}; do
    if peer_curl "$private" vault.example.test "$private_addr" 443 >/dev/null; then break; fi
    sleep .1
  done
  for origin in gate.example.test vault.example.test; do
    [[ $(peer_curl "$private" "$origin" "$private_addr" 443) == "scro fixture" ]] ||
      fail "Caddy did not serve $origin on the private path"
    if [[ $model == tailnet ]]; then
      nsenter -t "$private" -n curl --noproxy '*' -fsSI --max-time 2 \
        --resolve "$origin:80:$private_addr" "http://$origin/" |
        awk -v target="https://$origin/" 'tolower($1) == "location:" && $2 == target "\r" { found=1 } END { exit !found }' ||
        fail "HTTP did not redirect $origin on the private path"
    else
      [[ $(peer_curl "$public" "$origin" "$public_addr" 443) == "scro fixture" ]] ||
        fail "Caddy did not serve $origin on the public path"
    fi
  done

  if [[ $model == tailnet ]]; then
    ss -Hltn 'sport = :8080' | awk -v addr="$private_addr:8080" '{ if ($4 != addr) exit 1; count++ } END { if (count != 1) exit 1 }' ||
      fail "stand-in agent listener was not tailnet-bound"
    ss -Hlun 'sport = :443' | awk -v addr="$private_addr:443" '{ if ($4 != addr) exit 1; count++ } END { if (count != 1) exit 1 }' ||
      fail "Caddy UDP 443 was not tailnet-bound"
    ss -Hltn '( sport = :80 or sport = :443 or sport = :8080 )'
    ss -Hlun 'sport = :443'
    for address in "$public_addr" "$private_addr"; do
      for port in 80 443; do
        if peer_curl "$public" gate.example.test "$address" "$port" >/dev/null; then
          fail "public peer reached TCP $address:$port"
        fi
      done
    done
    udp_packets() {
      iptables-save -c -t filter | awk '
        $2 == "-A" && $3 == "ufw-user-input" && / -i tailscale0 / && / -p udp / && / --dport 443 / && / -j ACCEPT/ {
          sub(/^\[/, "", $1); split($1, counts, ":"); print counts[1]
        }
      '
    }
    send_udp() {
      nsenter -t "$1" -n python3 -c 'import socket, sys; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"fixture", (sys.argv[1], 443))' "$2"
    }
    udp_before=$(udp_packets)
    [[ $udp_before =~ ^[0-9]+$ ]] || fail "could not read the UDP 443 allowance counter"
    send_udp "$private" "$private_addr"
    for _ in {1..20}; do
      [[ $(udp_packets) -gt $udp_before ]] && break
      sleep .05
    done
    if [[ $(udp_packets) -ne $((udp_before + 1)) ]]; then
      iptables-save -c -t filter
      fail "private UDP 443 did not hit its UFW allow rule"
    fi
    udp_before=$(udp_packets)
    send_udp "$public" "$public_addr"
    send_udp "$public" "$private_addr"
    sleep .1
    [[ $(udp_packets) -eq $udp_before ]] || fail "public UDP reached the tailnet allow rule"
    echo "ok: both Caddy origins and UDP 443 use tailscale0; public-side TCP and UDP stay closed"
  fi

  r21_stop_ingress() { :; }
  compose() { [[ $* == 'stop proxy gate' || $* == 'ps -q proxy gate' ]]; }
  r21_remove_policy() { :; }
  CADDY_UNIT=$dir/nonexistent
  r21_stop_for_rollback
  [[ $(ufw_status) == "$baseline" ]] || fail "cold rollback did not restore the active predecessor firewall"
  r21_stop_for_rollback
  [[ $(ufw_status) == "$baseline" ]] || fail "repeat rollback changed the predecessor firewall"
  ! r21_web_firewall_ok legacy "$status" 2>/dev/null ||
    fail "rollback verification accepted persisted web rules missing from the live chains"
  printf '%s UFW after rollback:\n%s\n' "$model" "$(ufw_status)"
  if peer_curl "$private" vault.example.test "$private_addr" 443 >/dev/null; then
    fail "removed web allowance still admits HTTPS"
  fi
  echo "ok: $model cutover, repeat install and rollback keep UFW active and preserve predecessor rules"
  if [[ $model == tailnet ]]; then
    kill "$caddy" "$backend"
    wait "$caddy" "$backend" 2>/dev/null || true
    caddy='' backend=''
    cold_restore_standin "$dir" "$baseline"
  fi
)

# Systemd is represented by the unit files the kit installs. The nft table,
# UFW chains and retained Docker volumes are real.
# shellcheck disable=SC2034,SC2317,SC2329
cold_restore_standin() (
  local dir=$1 legacy=$2 receipt installed container=''
  FENCE_ETC=$dir/fence
  INGRESS_POLICY=$dir/systemd/scro-ingress-net.service
  INGRESS_DOCKER_ORDER=$dir/systemd/docker.service.d/20-scro-ingress-net.conf
  COLD_RESTORE_RECEIPTS=$dir/receipts

  compose() {
    [[ $* == 'config --format json' ]] || fail "unexpected compose call: $*"
    echo '{"name":"scro-cold-restore-fixture"}'
  }
  systemctl() {
    case "$*" in
      daemon-reload) ;;
      'reload-or-restart scro-ingress-net.service') nft -f "$FENCE_ETC/ingress.nft" ;;
      'show -p ActiveState --value '*) echo inactive ;;
      'show -p FragmentPath --value scro-ingress-net.service') echo "$INGRESS_POLICY" ;;
      'is-enabled scro-ingress-net.service') echo static ;;
      'show -p DropInPaths --value scro-ingress-net.service') ;;
      'cat docker.service')
        printf '# %s\n' "$INGRESS_DOCKER_ORDER"
        cat "$INGRESS_DOCKER_ORDER"
        ;;
      'show -p UnitPath --value') echo "${INGRESS_POLICY%/*}" ;;
      'show -p Requires -p After --value docker.service')
        if [[ -f $INGRESS_DOCKER_ORDER ]]; then printf 'scro-ingress-net.service\n%.0s' 1 2; fi
        ;;
      *) fail "unexpected systemctl call: $*" ;;
    esac
  }
  r21_install_policy
  nft add table inet predecessor_fixture
  r21_reconcile_web_firewall tailnet
  installed=$(ufw_status)
  trap '[[ -z $container ]] || docker rm -f -v "$container" >/dev/null' EXIT
  container=$(docker run -d --rm --label com.docker.compose.project=scro-cold-restore-fixture scro-test-py sleep 60)
  if receipt=$(cmd_cold_restore_cleanup); then
    fail "cold restore accepted a running container under the effective Compose project"
  fi
  grep -q 'stop the scro containers before cold restore' "$receipt" || fail "receipt missed the running container"
  docker rm -f -v "$container" >/dev/null
  container=''
  echo "ok: cold restore refuses a running backend in the effective Compose project"

  printf '\n# operator edit\n' >>"$INGRESS_DOCKER_ORDER"
  if receipt=$(cmd_cold_restore_cleanup); then
    fail "mismatched R21 policy authorized cold restore"
  fi
  [[ $(stat -c '%u:%g:%a' "$receipt") == 0:0:600 ]] || fail "refusal receipt custody differs"
  grep -q 'result=refused' "$receipt" || fail "missing refusal receipt"
  grep -q '20-scro-ingress-net.conf' "$receipt" || fail "receipt did not name the mismatch"
  if ! { [[ $(ufw_status) == "$installed" && -f $UFW_CADDY_PROFILE ]] &&
    r21_policy_live && [[ -f $INGRESS_POLICY && -f $FENCE_ETC/ingress.nft ]]; }; then
    fail "refusal changed the installed host policy"
  fi
  [[ -z $(ids) ]] || fail "a predecessor service started on refusal"
  for svc in proxy gate; do
    [[ $(docker run --rm -v "scro_$svc-data:/data" scro-test-py cat /data/cold-control) == "r21-$svc" ]] ||
      fail "refusal changed $svc retained state"
  done
  echo "ok: cold-restore mismatch left host policy, both retained stores and stopped services intact"

  r21_docker_order >"$INGRESS_DOCKER_ORDER"
  receipt=$(cmd_cold_restore_cleanup) || fail "matched cold restore failed: $(cat "$receipt")"
  [[ $(stat -c '%u:%g:%a' "$receipt") == 0:0:600 ]] || fail "success receipt custody differs"
  grep -q 'result=success' "$receipt" || fail "missing success receipt"
  [[ $(ufw_status) == "$legacy" && ! -e $UFW_CADDY_PROFILE && ! -e $INGRESS_DOCKER_ORDER &&
     ! -e $INGRESS_POLICY && ! -e $FENCE_ETC/ingress.nft ]] ||
    fail "cold restore did not preserve the predecessor firewall or remove the R21 host files"
  ! nft list table inet scro_r21_ingress >/dev/null 2>&1 || fail "R21 nft table survived cleanup"
  nft list table inet predecessor_fixture >/dev/null || fail "cleanup removed another nft table"
  [[ -z $(ids) ]] || fail "the predecessor started during host-policy cleanup"
  cat "$receipt"
)

# Deterministic offline tests for `scro-host self-upgrade` (zero external network).
# Can run standalone without root/Docker via `bash gate/deploy/host/scro-host.test.sh --self-upgrade-only`,
# and also runs in full under `sudo gate/deploy/host/scro-host.test.sh` (which includes EUID=0 receipt
# write/reuse and stage -> --apply happy-path coverage).
# shellcheck disable=SC2030,SC2034,SC2317,SC2329
self_upgrade_controls() (
  local kit=$1 fixture=$2 out='' rc=0
  mkdir -p "$fixture/scro/gate/deploy/host" "$fixture/run" "$fixture/fixtures"
  # shellcheck source=/dev/null
  source "$kit"

  SCRO=$fixture/scro
  DEPLOY=$SCRO/gate/deploy
  HOST=$DEPLOY/host
  SELF_UPGRADE_RECEIPT=$fixture/run/staged-self-upgrade.json
  SELF_UPGRADE_NOTICE=$fixture/run/upgrade-notice
  SELF_UPGRADE_LATEST_URL=https://scro.dev/releases/latest.json
  SELF_UPGRADE_GITHUB_LATEST_URL=https://api.github.com/repos/dsfaccini/scro/releases/latest
  SELF_UPGRADE_RELEASE_BASE=https://github.com/dsfaccini/scro/releases/download

  local proxy_digest=1111111111111111111111111111111111111111111111111111111111111111
  local gate_digest=2222222222222222222222222222222222222222222222222222222222222222
  local caddy_digest=3333333333333333333333333333333333333333333333333333333333333333

  write_bundle_tree() {
    local dst=$1 ver=$2 migs_json=$3 sv=$4
    local bare=${ver#v}
    mkdir -p "$dst/gate/deploy/host"
    cat >"$dst/gate/deploy/compose.yml" <<EOF
name: scro
services:
  proxy:
    # image: commented-out-should-be-ignored
    image: ghcr.io/dsfaccini/scro-proxy:${bare}@sha256:${proxy_digest}
  gate:
    image: "ghcr.io/dsfaccini/scro-gate:${bare}@sha256:${gate_digest}"
  caddy:
    image: caddy:2.11@sha256:${caddy_digest}
EOF
    cat >"$dst/gate/deploy/release.json" <<EOF
{
  "version": "${ver}",
  "images": {
    "proxy": "ghcr.io/dsfaccini/scro-proxy:${bare}@sha256:${proxy_digest}",
    "gate": "ghcr.io/dsfaccini/scro-gate:${bare}@sha256:${gate_digest}"
  },
  "gateMigrations": ${migs_json},
  "proxyStateVersion": ${sv}
}
EOF
    cp "$kit" "$dst/gate/deploy/host/scro-host"
    chmod 755 "$dst/gate/deploy/host/scro-host"
    printf '#!/usr/bin/env python3\n' >"$dst/gate/deploy/host/upgrade-notice.py"
    chmod 644 "$dst/gate/deploy/host/upgrade-notice.py"
    printf 'SCRO_EXAMPLE=1\n' >"$dst/gate/deploy/proxy-gate.env.example"
    chmod 644 "$dst/gate/deploy/proxy-gate.env.example"
  }

  # Set up current installed bundle at v0.14.0.
  write_bundle_tree "$SCRO" v0.14.0 '["0001_init.sql", "0042_known_devices.ts"]' 5
  printf 'SCRO_HOST_NETWORK=public\nSCRO_GATE_SEAM_SECRET=keep-me\n' >"$DEPLOY/.env"
  chmod 600 "$DEPLOY/.env"
  printf 'services:\n  gate:\n    environment:\n      LOCAL_TEST: "1"\n' >"$DEPLOY/compose.local.yml"
  chmod 600 "$DEPLOY/compose.local.yml"
  printf '{"abc":"v0.14.0"}\n' >"$DEPLOY/versions.json"
  chmod 644 "$DEPLOY/versions.json"

  # Build a valid bundle tarball and .sha256 for v0.15.0 (with forward migration and stateVersion 6).
  python3 - "$fixture/fixtures" "$proxy_digest" "$gate_digest" "$caddy_digest" <<'PY'
import gzip, hashlib, io, json, os, sys, tarfile

out_dir, pd, gd, cd = sys.argv[1:]

def make_tar(entries, out_gz, trailing=b""):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data, mode, ttype, linkname in entries:
            ti = tarfile.TarInfo(name)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.type = ttype
            if linkname:
                ti.linkname = linkname
            if ttype == tarfile.REGTYPE:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            else:
                tf.addfile(ti)
    with open(out_gz, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
        gz.write(buf.getvalue())
        if trailing:
            gz.write(trailing)
    h = hashlib.sha256(open(out_gz, "rb").read()).hexdigest()
    return h

def standard_entries(tag="v0.15.0", owner="dsfaccini", migs=None, sv=6, compose_override=None, extra=None, mode_override=None, extra_tar=None):
    bare = tag[1:]
    migs = migs if migs is not None else ["0001_init.sql", "0042_known_devices.ts", "0043_next.ts"]
    p_img = f"ghcr.io/{owner}/scro-proxy:{bare}@sha256:{pd}"
    g_img = f"ghcr.io/{owner}/scro-gate:{bare}@sha256:{gd}"
    compose = compose_override if compose_override is not None else (
        "name: scro\n"
        "services:\n"
        "  proxy:\n"
        "    # image: ignored-comment:latest\n"
        f"    image: {p_img}\n"
        "  gate:\n"
        f"    image: \"{g_img}\"\n"
        "  caddy:\n"
        f"    image: caddy:2.11@sha256:{cd}\n"
    )
    rel = json.dumps({
        "version": tag,
        "images": {"proxy": p_img, "gate": g_img},
        "gateMigrations": migs,
        "proxyStateVersion": sv,
    }, indent=2) + "\n"
    scro_host_src = b"#!/usr/bin/env bash\n# upgraded kit\nexit 0\n"
    entries = [
        ("scro/", b"", 0o755, tarfile.DIRTYPE, ""),
        ("scro/gate/", b"", 0o755, tarfile.DIRTYPE, ""),
        ("scro/gate/deploy/", b"", 0o755, tarfile.DIRTYPE, ""),
        ("scro/gate/deploy/host/", b"", 0o755, tarfile.DIRTYPE, ""),
        ("scro/gate/deploy/compose.yml", compose.encode(), 0o644, tarfile.REGTYPE, ""),
        ("scro/gate/deploy/release.json", rel.encode(), 0o644, tarfile.REGTYPE, ""),
        ("scro/gate/deploy/proxy-gate.env.example", b"SCRO_EXAMPLE=2\n", 0o644, tarfile.REGTYPE, ""),
        ("scro/gate/deploy/host/scro-host", scro_host_src, mode_override if mode_override is not None else 0o755, tarfile.REGTYPE, ""),
        ("scro/gate/deploy/host/upgrade-notice.py", b"#!/usr/bin/env python3\n", 0o644, tarfile.REGTYPE, ""),
    ]
    if extra:
        entries.extend(extra)
    if extra_tar:
        entries.extend(extra_tar)
    return entries

# Happy v0.15.0 bundle (with forward migration + stateVersion bump).
h15 = make_tar(standard_entries(), os.path.join(out_dir, "scro-deploy-v0.15.0.tar.gz"))
with open(os.path.join(out_dir, "scro-deploy-v0.15.0.tar.gz.sha256"), "w") as f:
    f.write(f"{h15}  scro-deploy-v0.15.0.tar.gz\n")

# Compatible older v0.13.0 bundle (same migrations + stateVersion 5 as current v0.14.0).
h13 = make_tar(standard_entries(tag="v0.13.0", migs=["0001_init.sql", "0042_known_devices.ts"], sv=5),
               os.path.join(out_dir, "scro-deploy-v0.13.0.tar.gz"))
with open(os.path.join(out_dir, "scro-deploy-v0.13.0.tar.gz.sha256"), "w") as f:
    f.write(f"{h13}  scro-deploy-v0.13.0.tar.gz\n")

# Incompatible older v0.12.0 bundle (missing migration 0042 and lower stateVersion 4).
h12_mig = make_tar(standard_entries(tag="v0.12.0", migs=["0001_init.sql"], sv=5),
                   os.path.join(out_dir, "scro-deploy-v0.12.0-mig.tar.gz"))
with open(os.path.join(out_dir, "scro-deploy-v0.12.0-mig.tar.gz.sha256"), "w") as f:
    f.write(f"{h12_mig}  scro-deploy-v0.12.0.tar.gz\n")

h12_sv = make_tar(standard_entries(tag="v0.12.0", migs=["0001_init.sql", "0042_known_devices.ts"], sv=4),
                  os.path.join(out_dir, "scro-deploy-v0.12.0-sv.tar.gz"))
with open(os.path.join(out_dir, "scro-deploy-v0.12.0-sv.tar.gz.sha256"), "w") as f:
    f.write(f"{h12_sv}  scro-deploy-v0.12.0.tar.gz\n")

# Ephemeral Sigstore PKI (Fulcio root + intermediate + leaf + Rekor ECDSA P-256 key) and signed bundles.
import base64, datetime, subprocess, tempfile, time

def run_ssl(args, cwd):
    return subprocess.run(["openssl"] + args, cwd=cwd, check=True, capture_output=True).stdout

def asn1_time(ts):
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y%m%d%H%M%SZ")

def der_utf8(val):
    b = val.encode("utf-8")
    return f"DER:0c{len(b):02x}{b.hex()}" if len(b) < 0x80 else f"DER:0c81{len(b):02x}{b.hex()}"

def pem_to_der_b64(pem_bytes):
    txt = pem_bytes.decode("ascii")
    body = "".join(ln.strip() for ln in txt.splitlines() if ln and not ln.startswith("-----"))
    return body

now_sec = int(time.time()) + 60
with tempfile.TemporaryDirectory(prefix="scro-host-pki-") as pki_dir:
    root_cnf = os.path.join(pki_dir, "root.cnf")
    with open(root_cnf, "w") as f:
        f.write("[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nO=sigstore-test.dev\nCN=sigstore-test\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
    run_ssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "root.key"], pki_dir)
    run_ssl(["req", "-new", "-x509", "-sha384", "-key", "root.key", "-config", root_cnf, "-days", "3650", "-out", "root.pem"], pki_dir)
    int_cnf = os.path.join(pki_dir, "int.cnf")
    with open(int_cnf, "w") as f:
        f.write("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nO=sigstore-test.dev\nCN=sigstore-test-int\n[v3_int]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nextendedKeyUsage=codeSigning\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
    run_ssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "int.key"], pki_dir)
    run_ssl(["req", "-new", "-sha384", "-key", "int.key", "-config", int_cnf, "-out", "int.csr"], pki_dir)
    run_ssl(["x509", "-req", "-in", "int.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-sha384", "-days", "3650", "-extfile", int_cnf, "-extensions", "v3_int", "-out", "int.pem"], pki_dir)
    run_ssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "bad-root.key"], pki_dir)
    run_ssl(["req", "-new", "-x509", "-sha384", "-key", "bad-root.key", "-config", root_cnf, "-days", "3650", "-out", "bad-root.pem"], pki_dir)
    run_ssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "rekor.key"], pki_dir)
    rekor_pub_pem = run_ssl(["pkey", "-in", "rekor.key", "-pubout"], pki_dir)
    rekor_spki_der = base64.b64decode(pem_to_der_b64(rekor_pub_pem))
    rekor_log_id_b64 = base64.b64encode(hashlib.sha256(rekor_spki_der).digest()).decode("ascii")
    rekor_log_id_hex = hashlib.sha256(rekor_spki_der).hexdigest()
    root_b64 = pem_to_der_b64(open(os.path.join(pki_dir, "root.pem"), "rb").read())
    int_b64 = pem_to_der_b64(open(os.path.join(pki_dir, "int.pem"), "rb").read())
    trust_root = {
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "certificateAuthorities": [{
            "uri": "https://fulcio.sigstore-test.dev",
            "validFor": {"start": "2020-01-01T00:00:00Z"},
            "certChain": {"certificates": [{"rawBytes": int_b64}, {"rawBytes": root_b64}]},
        }],
        "tlogs": [{
            "baseUrl": "https://rekor.sigstore-test.dev",
            "logId": {"keyId": rekor_log_id_b64},
            "publicKey": {
                "rawBytes": base64.b64encode(rekor_spki_der).decode("ascii"),
                "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                "validFor": {"start": "2020-01-01T00:00:00Z"},
            },
        }],
    }
    with open(os.path.join(out_dir, "test-trust-root.json"), "w") as f:
        json.dump(trust_root, f)

    seq = [0]
    def rfc6962_leaf(data):
        return hashlib.sha256(b"\x00" + data).digest()
    def rfc6962_children(left, right):
        return hashlib.sha256(b"\x01" + left + right).digest()
    def sign_sha_bundle(sha_filename, out_bundle, san_uri, issuer_v1="https://token.actions.githubusercontent.com", issuer_v2="https://token.actions.githubusercontent.com", untrusted=False, as_ca=False, not_before_off=-60, not_after_off=600, tamper_set=False, include_eku=True, ku_override=None, include_proof=False, global_log_index=None, shard_log_index=None):
        seq[0] += 1
        n = seq[0]
        ca_d = os.path.join(pki_dir, f"ca-{n}")
        os.makedirs(ca_d)
        open(os.path.join(ca_d, "index.txt"), "w").close()
        open(os.path.join(ca_d, "serial"), "w").write(f"{1000 + n:08x}\n")
        ca_cert = "bad-root.pem" if untrusted else "int.pem"
        ca_key = "bad-root.key" if untrusted else "int.key"
        ku_val = ku_override if ku_override is not None else ("keyCertSign,cRLSign" if as_ca else "digitalSignature")
        exts = [
            f"basicConstraints=critical,{'CA:TRUE' if as_ca else 'CA:FALSE'}",
            f"keyUsage=critical,{ku_val}",
            "subjectKeyIdentifier=hash",
            "authorityKeyIdentifier=keyid",
            f"subjectAltName=URI:{san_uri}",
        ]
        if include_eku:
            exts.append("extendedKeyUsage=codeSigning")
        if issuer_v1 is not None:
            exts.append(f"1.3.6.1.4.1.57264.1.1=DER:{issuer_v1.encode('utf-8').hex()}")
        if issuer_v2 is not None:
            exts.append(f"1.3.6.1.4.1.57264.1.8={der_utf8(issuer_v2)}")
        cnf = os.path.join(pki_dir, f"leaf-{n}.cnf")
        with open(cnf, "w") as f:
            f.write(f"[ca]\ndefault_ca=ca_def\n[ca_def]\ndir={ca_d}\ndatabase={ca_d}/index.txt\nserial={ca_d}/serial\nnew_certs_dir={ca_d}\ncertificate={ca_cert}\nprivate_key={ca_key}\ndefault_md=sha384\npolicy=p\nx509_extensions=v3\ncopy_extensions=none\nunique_subject=no\n[p]\ncommonName=optional\n[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=fulcio-test\n[v3]\n" + "\n".join(exts) + "\n")
        run_ssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"leaf-{n}.key"], pki_dir)
        run_ssl(["req", "-new", "-sha256", "-key", f"leaf-{n}.key", "-config", cnf, "-out", f"leaf-{n}.csr"], pki_dir)
        run_ssl(["ca", "-batch", "-notext", "-config", cnf, "-startdate", asn1_time(now_sec + not_before_off), "-enddate", asn1_time(now_sec + not_after_off), "-in", f"leaf-{n}.csr", "-out", f"leaf-{n}.pem"], pki_dir)
        leaf_pem = open(os.path.join(pki_dir, f"leaf-{n}.pem"), "rb").read()
        leaf_b64 = pem_to_der_b64(leaf_pem)
        sha_path = os.path.join(out_dir, sha_filename)
        artifact = open(sha_path, "rb").read()
        art_digest = hashlib.sha256(artifact).digest()
        sig = run_ssl(["dgst", "-sha256", "-sign", f"leaf-{n}.key", sha_path], pki_dir)
        body_obj = {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": "sha256", "value": art_digest.hex()}},
                "signature": {
                    "content": base64.b64encode(sig).decode("ascii"),
                    "publicKey": {"content": base64.b64encode(leaf_pem).decode("ascii")},
                },
            },
        }
        body_bytes = json.dumps(body_obj).encode("utf-8")
        body_b64 = base64.b64encode(body_bytes).decode("ascii")
        log_idx = n if global_log_index is None else global_log_index
        set_payload = json.dumps({"body": body_b64, "integratedTime": now_sec, "logID": rekor_log_id_hex, "logIndex": log_idx}, separators=(",", ":"), sort_keys=True).encode("utf-8")
        set_path = os.path.join(pki_dir, f"set-{n}.json")
        open(set_path, "wb").write(set_payload)
        set_sig = bytearray(run_ssl(["dgst", "-sha256", "-sign", "rekor.key", set_path], pki_dir))
        if tamper_set:
            set_sig[-1] ^= 0xff
        tlog_entry = {
            "logIndex": str(log_idx),
            "logId": {"keyId": rekor_log_id_b64},
            "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
            "integratedTime": str(now_sec),
            "canonicalizedBody": body_b64,
            "inclusionPromise": {"signedEntryTimestamp": base64.b64encode(bytes(set_sig)).decode("ascii")},
        }
        if include_proof:
            s_idx = log_idx if shard_log_index is None else shard_log_index
            peer = hashlib.sha256(b"peer-leaf").digest()
            leaf_h = rfc6962_leaf(body_bytes)
            root_h = rfc6962_children(leaf_h, peer) if s_idx == 0 else rfc6962_children(peer, leaf_h)
            cp_body = f"rekor.sigstore-test.dev - 1\n2\n{base64.b64encode(root_h).decode('ascii')}\n".encode("utf-8")
            cp_path = os.path.join(pki_dir, f"cp-{n}.txt")
            open(cp_path, "wb").write(cp_body)
            cp_sig = run_ssl(["dgst", "-sha256", "-sign", "rekor.key", cp_path], pki_dir)
            cp_sig_b64 = base64.b64encode(rekor_spki_der[:4] + cp_sig).decode("ascii")
            tlog_entry["inclusionProof"] = {
                "logIndex": str(s_idx),
                "rootHash": base64.b64encode(root_h).decode("ascii"),
                "treeSize": "2",
                "hashes": [base64.b64encode(peer).decode("ascii")],
                "checkpoint": {"envelope": cp_body.decode("utf-8") + f"\n\u2014 rekor.sigstore-test.dev {cp_sig_b64}\n"},
            }
        bundle = {
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": {"rawBytes": leaf_b64},
                "tlogEntries": [tlog_entry],
            },
            "messageSignature": {
                "messageDigest": {"algorithm": "SHA2_256", "digest": base64.b64encode(art_digest).decode("ascii")},
                "signature": base64.b64encode(sig).decode("ascii"),
            },
        }
        with open(os.path.join(out_dir, out_bundle), "w") as f:
            json.dump(bundle, f)

    wf_prefix = "https://github.com/dsfaccini/scro/.github/workflows/images-release.yml@refs/tags/"
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "scro-deploy-v0.15.0.tar.gz.sha256.sigstore.json", wf_prefix + "v0.15.0")
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "good-sigstore-sharded.sigstore.json", wf_prefix + "v0.15.0", include_proof=True, global_log_index=500000001, shard_log_index=1)
    sign_sha_bundle("scro-deploy-v0.13.0.tar.gz.sha256", "scro-deploy-v0.13.0.tar.gz.sha256.sigstore.json", wf_prefix + "v0.13.0")
    sign_sha_bundle("scro-deploy-v0.12.0-mig.tar.gz.sha256", "scro-deploy-v0.12.0-mig.tar.gz.sha256.sigstore.json", wf_prefix + "v0.12.0")
    sign_sha_bundle("scro-deploy-v0.12.0-sv.tar.gz.sha256", "scro-deploy-v0.12.0-sv.tar.gz.sha256.sigstore.json", wf_prefix + "v0.12.0")
    # Negative Sigstore bundles.
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "bad-sigstore-wrong-workflow.sigstore.json", "https://github.com/dsfaccini/scro/.github/workflows/cli-release.yml@refs/tags/v0.15.0")
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "bad-sigstore-wrong-tag.sigstore.json", wf_prefix + "v0.14.9")
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "bad-sigstore-wrong-issuer.sigstore.json", wf_prefix + "v0.15.0", issuer_v1="https://evil.example.com", issuer_v2="https://evil.example.com")
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "bad-sigstore-mixed-issuer.sigstore.json", wf_prefix + "v0.15.0", issuer_v1="https://token.actions.githubusercontent.com", issuer_v2="https://evil.example.com")
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "bad-sigstore-untrusted.sigstore.json", wf_prefix + "v0.15.0", untrusted=True)
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "bad-sigstore-ca-leaf.sigstore.json", wf_prefix + "v0.15.0", as_ca=True)
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "bad-sigstore-expired.sigstore.json", wf_prefix + "v0.15.0", not_before_off=-600, not_after_off=-60)
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "bad-sigstore-tampered-set.sigstore.json", wf_prefix + "v0.15.0", tamper_set=True)
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "bad-sigstore-missing-eku.sigstore.json", wf_prefix + "v0.15.0", include_eku=False)
    sign_sha_bundle("scro-deploy-v0.15.0.tar.gz.sha256", "bad-sigstore-wrong-ku.sigstore.json", wf_prefix + "v0.15.0", ku_override="keyAgreement")

# Bad archives.
make_tar(standard_entries(extra=[("scro/gate/deploy/link", b"", 0o777, tarfile.SYMTYPE, "/etc/passwd")]),
         os.path.join(out_dir, "bad-symlink.tar.gz"))
make_tar(standard_entries(extra=[("scro/gate/deploy/hard", b"", 0o644, tarfile.LNKTYPE, "scro/gate/deploy/compose.yml")]),
         os.path.join(out_dir, "bad-hardlink.tar.gz"))
make_tar(standard_entries(extra=[("scro/gate/deploy/fifo", b"", 0o644, tarfile.FIFOTYPE, "")]),
         os.path.join(out_dir, "bad-fifo.tar.gz"))
make_tar(standard_entries(extra=[("scro/../escape", b"x", 0o644, tarfile.REGTYPE, "")]),
         os.path.join(out_dir, "bad-traversal.tar.gz"))
make_tar(standard_entries(extra=[("other/file", b"x", 0o644, tarfile.REGTYPE, "")]),
         os.path.join(out_dir, "bad-prefix.tar.gz"))
make_tar(standard_entries(extra=[("/abs/file", b"x", 0o644, tarfile.REGTYPE, "")]),
         os.path.join(out_dir, "bad-abs.tar.gz"))
make_tar(standard_entries(mode_override=0o4755), os.path.join(out_dir, "bad-setuid.tar.gz"))
make_tar(standard_entries(mode_override=0o2755), os.path.join(out_dir, "bad-setgid.tar.gz"))
make_tar(standard_entries(mode_override=0o1755), os.path.join(out_dir, "bad-sticky.tar.gz"))
make_tar(standard_entries(mode_override=0o664), os.path.join(out_dir, "bad-groupwrite.tar.gz"))
for bad_name in (".env", "compose.local.yml", "versions.json", "compose.build.yml"):
    make_tar(standard_entries(extra=[(f"scro/gate/deploy/{bad_name}", b"x", 0o644, tarfile.REGTYPE, "")]),
             os.path.join(out_dir, f"bad-{bad_name}.tar.gz"))
make_tar(standard_entries(owner="evil"), os.path.join(out_dir, "bad-owner.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
)), os.path.join(out_dir, "bad-unpinned.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    "  sidecar:\n    image: redis:7\n"
)), os.path.join(out_dir, "bad-extra-service.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"    extra: {{image: evil:latest}}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
)), os.path.join(out_dir, "bad-flow-image.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
)), os.path.join(out_dir, "bad-dup-image.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{'a'*64}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-digest-mismatch.tar.gz"))
# Closed block-YAML subset negative regression tests.
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    "    extra: {\"image\": \"evil:latest\"}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-flow-quoted.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    "    extra: { a: don't, image: evil:latest, b: 'ok' }\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-plain-quote-bypass.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    "  proxy:\n    \"im\\x61ge\": evil:latest\n"
    f"    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-escaped-key.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    "  proxy:\n    ? image\n    : evil:latest\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-explicit-key.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    "    build: .\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-build-proxy.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
    "  helper:\n    build: .\n"
)), os.path.join(out_dir, "bad-build-extra.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\ninclude:\n  - evil.yml\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-include.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    "    extends:\n      service: evil\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-extends.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    "    privileged: true\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-privileged.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
    "services:\n"
    "  proxy:\n    image: evil:latest\n"
)), os.path.join(out_dir, "bad-dup-services.tar.gz"))
make_tar(standard_entries(compose_override=(
    "name: scro\nservices:\n"
    f"  proxy:\n    image: &p ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: *p\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-anchor-alias.tar.gz"))
make_tar(standard_entries(compose_override=(
    "---\nname: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)), os.path.join(out_dir, "bad-multidoc.tar.gz"))
make_tar(standard_entries(extra=[("scro/gate/deploy/.env/x", b"x", 0o644, tarfile.REGTYPE, "")]),
         os.path.join(out_dir, "bad-env-dir-prefix.tar.gz"))
make_tar(standard_entries(mode_override=0o644), os.path.join(out_dir, "bad-scro-host-nonexec.tar.gz"))
e_nonotice = [e for e in standard_entries() if e[0] != "scro/gate/deploy/host/upgrade-notice.py"]
make_tar(e_nonotice, os.path.join(out_dir, "bad-no-notice.tar.gz"))
make_tar(standard_entries(extra=[("scro/gate/deploy/bomb.bin", b"\x00" * (17 * 1024 * 1024), 0o644, tarfile.REGTYPE, "")]),
         os.path.join(out_dir, "bad-gzip-bomb-member.tar.gz"))
make_tar(standard_entries(), os.path.join(out_dir, "bad-gzip-bomb-trailing.tar.gz"), trailing=b"\x00" * (17 * 1024 * 1024))
make_tar(standard_entries(extra_tar=[(f"scro/gate/deploy/f{i}.txt", b"x", 0o644, tarfile.REGTYPE, "") for i in range(260)]),
         os.path.join(out_dir, "bad-too-many-entries.tar.gz"))
# Missing release.json / compose.yml.
e_norel = [e for e in standard_entries() if e[0] != "scro/gate/deploy/release.json"]
make_tar(e_norel, os.path.join(out_dir, "bad-no-release.tar.gz"))
# Valid checksum helper for a bad version inside release.json.
make_tar(standard_entries(tag="v0.16.0"), os.path.join(out_dir, "bad-version-mismatch.tar.gz"))

# Overlay compose validation and closed YAML manifest allowlist regressions.
good_base = (
    "name: scro\nservices:\n"
    f"  proxy:\n    image: ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}\n"
    f"  gate:\n    image: ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}\n"
    f"  caddy:\n    image: caddy:2.11@sha256:{cd}\n"
)
for fname, arc_path, body in [
    ("bad-r21-privileged", "scro/gate/deploy/admission-fence/compose.r21.yml",
     "services:\n  proxy:\n    privileged: true\n"),
    ("bad-r21-build", "scro/gate/deploy/admission-fence/compose.r21.yml",
     "services:\n  proxy:\n    build: .\n"),
    ("bad-r21-image", "scro/gate/deploy/admission-fence/compose.r21.yml",
     "services:\n  proxy:\n    image: evil:latest\n"),
    ("bad-tailnet-privileged", "scro/gate/deploy/tailnet.yml",
     "services:\n  proxy:\n    privileged: true\n"),
    ("bad-tailnet-build-dot", "scro/gate/deploy/tailnet.yml",
     "services:\n  caddy:\n    build: .\n"),
    ("bad-tailnet-proxy-build", "scro/gate/deploy/tailnet.yml",
     "services:\n  proxy:\n    build:\n      context: caddy-dns\n"),
    ("bad-tailnet-override-env", "scro/gate/deploy/tailnet.yml",
     "services:\n  proxy:\n    environment: !override\n      FOO: bar\n"),
    ("bad-tailnet-caddy-image", "scro/gate/deploy/tailnet.yml",
     "services:\n  caddy:\n    image: evil:latest\n"),
    ("bad-tailnet-caddy-dockerfile", "scro/gate/deploy/tailnet.yml",
     "services:\n  caddy:\n    build:\n      context: caddy-dns\n      dockerfile: ../evil\n"),
    ("bad-small-vm-privileged", "scro/gate/deploy/small-vm.yml",
     "services:\n  proxy:\n    privileged: true\n"),
    ("bad-override-yml", "scro/gate/deploy/override.yml",
     "services:\n  proxy:\n    privileged: true\n"),
    ("bad-extra-yaml", "scro/gate/deploy/admission-fence/extra.yaml",
     "services:\n  proxy:\n    privileged: true\n"),
]:
    make_tar(standard_entries(extra=[(arc_path, body.encode(), 0o644, tarfile.REGTYPE, "")]),
             os.path.join(out_dir, f"{fname}.tar.gz"))

# Fallback compose validator regressions (tabs, control chars, unrecognized lines).
for fname, snippet in [
    ("bad-tab-privileged", "    privileged:\ttrue\n"),
    ("bad-tab-build", "    build:\t.\n"),
    ("bad-tab-comment", "    # comment\twith tab\n"),
    ("bad-tab-quoted", "    environment:\n      A: \"x\ty\"\n"),
    ("bad-ctrl-bel", "    read_only: true\x07\n"),
    ("bad-ctrl-cr", "    read_only: true\r\n"),
    ("bad-ctrl-del", "    read_only: true\x7f\n"),
    ("bad-unrec-space-colon", "    privileged : true\n"),
    ("bad-unrec-nested-colon", "    extra: bar: baz\n"),
    ("bad-unrec-block-scalar", "    extra: |\n      hello\n"),
    ("bad-unrec-bareword", "    bareword\n"),
]:
    bad_cmp = good_base.replace("  proxy:\n", "  proxy:\n" + snippet, 1)
    make_tar(standard_entries(compose_override=bad_cmp), os.path.join(out_dir, f"{fname}.tar.gz"))
PY

  # Write valid latest.json and GitHub fallback JSON fixtures.
  cat >"$fixture/fixtures/latest.json" <<'EOF'
{
  "v": 1,
  "version": "0.15.0",
  "publishedAt": "2026-12-30T12:00:00Z",
  "changelogUrl": "https://scro.dev/docs/reference/changelog/#v0150--2026-12-30",
  "summary": "Add host self-upgrade command.",
  "security": true,
  "estimatedDuration": "~2–3 min",
  "noRollback": true
}
EOF
  cat >"$fixture/fixtures/gh-latest.json" <<'EOF'
{"tag_name": "v0.15.0", "draft": false, "prerelease": false}
EOF

  # 1. Flag conflicts and invalid --version tags.
  for args in "--check --dry-run" "--check --apply" "--dry-run --apply" "--bogus" "--version" "--version v01.2.3" "--version 0.15.0-rc.0" "--version notaversion"; do
    # shellcheck disable=SC2086
    if out=$( (cmd_self_upgrade $args) 2>&1 ); then
      fail "cmd_self_upgrade accepted invalid args: $args ($out)"
    fi
  done
  echo "ok: self-upgrade rejects conflicting flags and invalid version tags"

  # 2. Fetch security controls with a curl stub validating flags and redirect policy.
  local curl_log=$fixture/curl-log curl_scenario="" hop_file=$fixture/curl-hop
  curl() {
    local arg hdr="" out="" url="" hop=0 args_line="$*"
    printf '%s\n' "$args_line" >>"$curl_log"
    [[ $1 == -q ]] || { echo "missing -q as first curl arg" >&2; return 99; }
    [[ $args_line == *" -g "* && $args_line == *"--proto =https"* && $args_line == *"--proto-redir =https"* &&
       $args_line == *"--tlsv1.3"* && $args_line == *"--netrc-file /dev/null"* &&
       $args_line == *"--max-redirs 0"* && $args_line == *"-A scro"* && $args_line == *" -- https://"* ]] || {
      echo "curl missing mandatory hardening flags: $args_line" >&2
      return 99
    }
    [[ $args_line != *"Authorization"* && $args_line != *"Cookie"* && $args_line != *" -k "* && $args_line != *"--insecure"* ]] || {
      echo "curl received forbidden auth/insecure flag: $args_line" >&2
      return 99
    }
    while [[ $# -gt 0 ]]; do
      case $1 in
        -D) hdr=$2; shift 2 ;;
        -o) out=$2; shift 2 ;;
        -w|-A|--proto|--proto-redir|--netrc-file|--max-redirs|--connect-timeout|--max-time|--max-filesize) shift 2 ;;
        -q|-g|--tlsv1.3|-sS|--) shift ;;
        *) url=$1; shift ;;
      esac
    done
    hop=$(( $(cat "$hop_file" 2>/dev/null || echo 0) + 1 ))
    echo "$hop" >"$hop_file"
    case $curl_scenario in
      allow-chain)
        if [[ $hop -eq 1 ]]; then
          printf 'HTTP/1.1 200 Connection established\r\n\r\nHTTP/2 302\r\nlocation: https://release-assets.githubusercontent.com/a/b\r\n\r\n' >"$hdr"
          printf '302'
        elif [[ $hop -eq 2 ]]; then
          printf 'HTTP/2 307\r\nLocation: https://objects.githubusercontent.com/c/d\r\n\r\n' >"$hdr"
          printf '307'
        else
          printf 'HTTP/2 200\r\n\r\n' >"$hdr"
          printf 'ok-body' >"$out"
          printf '200'
        fi
        ;;
      redir-http)
        printf 'HTTP/2 302\r\nLocation: http://release-assets.githubusercontent.com/x\r\n\r\n' >"$hdr"; printf '302' ;;
      redir-evil)
        printf 'HTTP/2 302\r\nLocation: https://evil.example/x\r\n\r\n' >"$hdr"; printf '302' ;;
      redir-ip)
        printf 'HTTP/2 302\r\nLocation: https://127.0.0.1/x\r\n\r\n' >"$hdr"; printf '302' ;;
      redir-userinfo)
        printf 'HTTP/2 302\r\nLocation: https://user:pass@github.com/x\r\n\r\n' >"$hdr"; printf '302' ;;
      redir-port)
        printf 'HTTP/2 302\r\nLocation: https://github.com:8443/x\r\n\r\n' >"$hdr"; printf '302' ;;
      redir-dot)
        printf 'HTTP/2 302\r\nLocation: https://github.com./x\r\n\r\n' >"$hdr"; printf '302' ;;
      redir-upper)
        printf 'HTTP/2 302\r\nLocation: https://GITHUB.COM/x\r\n\r\n' >"$hdr"; printf '302' ;;
      redir-multi-loc)
        printf 'HTTP/2 302\r\nLocation: https://release-assets.githubusercontent.com/a\r\nLocation: https://evil.example/b\r\n\r\n' >"$hdr"; printf '302' ;;
      redir-loop)
        printf 'HTTP/2 302\r\nLocation: https://github.com/hop-%d\r\n\r\n' "$hop" >"$hdr"; printf '302' ;;
      oversized)
        printf 'HTTP/2 200\r\n\r\n' >"$hdr"
        printf '0123456789' >"$out"
        printf '200' ;;
      http-503)
        printf 'HTTP/2 503\r\n\r\n' >"$hdr"; printf '503' ;;
      *)
        printf 'HTTP/2 404\r\n\r\n' >"$hdr"; printf '404' ;;
    esac
  }

  local bhosts=github.com,release-assets.githubusercontent.com,objects.githubusercontent.com
  : >"$curl_log"
  echo 0 >"$hop_file"
  curl_scenario=allow-chain
  self_upgrade_fetch "https://github.com/dsfaccini/scro/releases/download/v0.15.0/a" "$fixture/out" 100 10 github.com "$bhosts" ||
    fail "valid redirect chain failed"
  [[ $(cat "$fixture/out") == ok-body && $(cat "$hop_file") -eq 3 ]] || fail "unexpected redirect chain output"

  for bad_sc in redir-http redir-evil redir-ip redir-userinfo redir-port redir-dot redir-upper redir-multi-loc redir-loop oversized; do
    curl_scenario=$bad_sc
    echo 0 >"$hop_file"
    rc=0
    self_upgrade_fetch "https://github.com/dsfaccini/scro/releases/download/v0.15.0/a" "$fixture/out" 5 10 github.com "$bhosts" >/dev/null 2>&1 || rc=$?
    [[ $rc -eq 3 ]] || fail "fetch scenario $bad_sc returned $rc, expected 3 (policy refusal)"
    [[ ! -e $fixture/out ]] || fail "fetch scenario $bad_sc left output file behind"
  done
  curl_scenario=http-503
  echo 0 >"$hop_file"
  rc=0
  self_upgrade_fetch "https://scro.dev/releases/latest.json" "$fixture/out" 100 10 scro.dev scro.dev >/dev/null 2>&1 || rc=$?
  [[ $rc -eq 2 ]] || fail "HTTP 503 returned $rc, expected 2 (transport/HTTP error)"
  # Non-printable-ASCII URL refused as policy failure.
  rc=0
  self_upgrade_fetch $'https://scro.dev/releases/\u0085latest.json' "$fixture/out" 100 10 scro.dev scro.dev >/dev/null 2>&1 || rc=$?
  [[ $rc -eq 3 ]] || fail "non-ASCII URL returned $rc, expected 3 (policy refusal)"
  echo "ok: self-upgrade fetch enforces TLS 1.3, .curlrc/.netrc off, -g/--, per-hop host allowlist, max 5 hops, and size cap"

  # 3. Manifest & GitHub fallback parsing tests.
  SELF_UPGRADE_SIGSTORE_TRUST_ROOT_JSON=$(cat "$fixture/fixtures/test-trust-root.json")
  local mock_latest_rc=0 mock_latest_file=$fixture/fixtures/latest.json
  local mock_gh_rc=0 mock_gh_file=$fixture/fixtures/gh-latest.json
  local mock_sha_file=$fixture/fixtures/scro-deploy-v0.15.0.tar.gz.sha256
  local mock_bundle_rc=0 mock_bundle_file=$fixture/fixtures/scro-deploy-v0.15.0.tar.gz.sha256.sigstore.json
  local mock_tar_file=$fixture/fixtures/scro-deploy-v0.15.0.tar.gz
  local fetch_calls=$fixture/fetch-calls
  self_upgrade_fetch() {
    local url=$1 out=$2
    echo "$url" >>"$fetch_calls"
    case $url in
      "$SELF_UPGRADE_LATEST_URL")
        [[ $mock_latest_rc -eq 0 ]] || return "$mock_latest_rc"
        cp "$mock_latest_file" "$out" ;;
      "$SELF_UPGRADE_GITHUB_LATEST_URL")
        [[ $mock_gh_rc -eq 0 ]] || return "$mock_gh_rc"
        cp "$mock_gh_file" "$out" ;;
      *.sha256.sigstore.json)
        [[ $mock_bundle_rc -eq 0 ]] || return "$mock_bundle_rc"
        cp "$mock_bundle_file" "$out" ;;
      *.sha256) cp "$mock_sha_file" "$out" ;;
      *.tar.gz) cp "$mock_tar_file" "$out" ;;
      *) return 2 ;;
    esac
  }

  # Valid --check from scro.dev.
  : >"$fetch_calls"
  out=$(cmd_self_upgrade --check 2>&1) || fail "--check failed: $out"
  [[ $out == *"current: v0.14.0"* && $out == *"target: v0.15.0 (scro.dev)"* &&
     $out == *"security: true"* && $out == *"noRollback: true"* &&
     $out == *"summary: Add host self-upgrade command."* &&
     ! -e $SCRO.new && $(cat "$fetch_calls") == "$SELF_UPGRADE_LATEST_URL" ]] ||
    fail "unexpected --check output or extra fetches: $out"

  # Fallback on transport/HTTP error (rc=2).
  : >"$fetch_calls"
  mock_latest_rc=2 mock_gh_rc=0
  out=$(cmd_self_upgrade --check 2>&1) || fail "--check fallback failed: $out"
  [[ $out == *"target: v0.15.0 (github)"* && $(wc -l <"$fetch_calls") -eq 2 ]] ||
    fail "unexpected fallback output: $out"

  # NO fallback on policy error (rc=3).
  : >"$fetch_calls"
  mock_latest_rc=3
  if out=$( (cmd_self_upgrade --check) 2>&1 ); then fail "--check allowed policy error fallback: $out"; fi
  [[ $(wc -l <"$fetch_calls") -eq 1 ]] || fail "policy error fell back to GitHub"

  # NO fallback on latest.json schema error (prerelease, v=2, extra key, multiline summary, dup key).
  mock_latest_rc=0
  for bad_json in \
    '{"v":1,"version":"0.15.0-rc.1","publishedAt":"2026-12-30T12:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0150","summary":"x","security":false,"estimatedDuration":"1m","noRollback":false}' \
    '{"v":2,"version":"0.15.0","publishedAt":"2026-12-30T12:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0150","summary":"x","security":false,"estimatedDuration":"1m","noRollback":false}' \
    '{"v":1,"version":"0.15.0","publishedAt":"2026-12-30T12:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0150","summary":"x","security":false,"estimatedDuration":"1m","noRollback":false,"extra":1}' \
    '{"v":1,"version":"0.15.0","publishedAt":"2026-12-30T12:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0150","summary":"a\nb","security":false,"estimatedDuration":"1m","noRollback":false}' \
    '{"v":1,"version":"0.15.0","publishedAt":"2026-12-30T12:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0150","summary":"a\u0085b","security":false,"estimatedDuration":"1m","noRollback":false}' \
    '{"v":1,"version":"0.15.0","publishedAt":"2026-12-30T12:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0150","summary":"a\u2028b","security":false,"estimatedDuration":"1m","noRollback":false}' \
    '{"v":1,"v":1,"version":"0.15.0","publishedAt":"2026-12-30T12:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0150","summary":"x","security":false,"estimatedDuration":"1m","noRollback":false}'; do
    printf '%s\n' "$bad_json" >"$fixture/bad-latest.json"
    mock_latest_file=$fixture/bad-latest.json
    : >"$fetch_calls"
    if out=$( (cmd_self_upgrade --check) 2>&1 ); then fail "accepted invalid latest.json: $bad_json ($out)"; fi
    [[ $(wc -l <"$fetch_calls") -eq 1 ]] || fail "schema error fell back to GitHub for $bad_json"
  done

  # GitHub fallback rejects prerelease, draft, and -rc tag.
  mock_latest_rc=2
  for bad_gh in \
    '{"tag_name":"v0.15.0","draft":false,"prerelease":true}' \
    '{"tag_name":"v0.15.0","draft":true,"prerelease":false}' \
    '{"tag_name":"v0.15.0-rc.1","draft":false,"prerelease":false}'; do
    printf '%s\n' "$bad_gh" >"$fixture/bad-gh.json"
    mock_gh_file=$fixture/bad-gh.json
    if out=$( (cmd_self_upgrade --check) 2>&1 ); then fail "accepted invalid GitHub release: $bad_gh ($out)"; fi
  done
  mock_latest_rc=0 mock_latest_file=$fixture/fixtures/latest.json mock_gh_file=$fixture/fixtures/gh-latest.json
  echo "ok: self-upgrade discovery validates latest.json, falls back only on transport/HTTP error, and rejects prereleases"

  # 4. --dry-run verifies bundle, warns about migration/stateVersion/noRollback, leaves $SCRO.new absent.
  out=$(cmd_self_upgrade --dry-run 2>&1) || fail "--dry-run failed: $out"
  [[ $out == *"dry-run ok: v0.15.0 verified; nothing staged or changed"* &&
     $out == *"new gate migration(s): 0043_next.ts"* &&
     $out == *"proxy stateVersion rises from 5 to 6"* &&
     $out == *"noRollback: true"* &&
     ! -e $SCRO.new && ! -e $SELF_UPGRADE_RECEIPT ]] ||
    fail "unexpected --dry-run output: $out"

  # Already at current tag exits 0 without downloading bundle.
  [[ $EUID -eq 0 ]] || lock_host_transition() { :; }
  : >"$fetch_calls"
  out=$(cmd_self_upgrade --version v0.14.0 2>&1) || fail "already-at-tag failed: $out"
  [[ $out == *"already at v0.14.0"* && ! -s $fetch_calls ]] || fail "unexpected already-at-tag behavior: $out"
  echo "ok: self-upgrade --dry-run and already-at-tag work without mutating state"

  # 5. .sha256 format and mismatch rejections.
  local good_sha
  good_sha=$(awk '{print $1}' "$fixture/fixtures/scro-deploy-v0.15.0.tar.gz.sha256")
  for bad_sha in \
    "${good_sha}  ../scro-deploy-v0.15.0.tar.gz"$'\n' \
    "${good_sha}  scro-deploy-v0.15.0.tar.gz"$'\n'"${good_sha}  other.tar.gz"$'\n' \
    "${good_sha^^}  scro-deploy-v0.15.0.tar.gz"$'\n' \
    "0000000000000000000000000000000000000000000000000000000000000000  scro-deploy-v0.15.0.tar.gz"$'\n'; do
    printf '%s' "$bad_sha" >"$fixture/bad.sha256"
    if self_upgrade_verify_sha256 "$fixture/bad.sha256" "$fixture/fixtures/scro-deploy-v0.15.0.tar.gz" v0.15.0 >/dev/null 2>&1; then
      fail "accepted bad .sha256: $bad_sha"
    fi
  done
  echo "ok: self-upgrade rejects malformed and mismatched .sha256 files"

  # 5b. Sigstore bundle cryptographic verification (valid + sharded Rekor v1 + negative invariants).
  self_upgrade_verify_sigstore "$fixture/fixtures/scro-deploy-v0.15.0.tar.gz.sha256" "$fixture/fixtures/scro-deploy-v0.15.0.tar.gz.sha256.sigstore.json" v0.15.0 ||
    fail "valid v0.15.0 Sigstore bundle was rejected"
  self_upgrade_verify_sigstore "$fixture/fixtures/scro-deploy-v0.15.0.tar.gz.sha256" "$fixture/fixtures/good-sigstore-sharded.sigstore.json" v0.15.0 ||
    fail "valid sharded Rekor v1 Sigstore bundle was rejected"
  printf '0000000000000000000000000000000000000000000000000000000000000000  scro-deploy-v0.15.0.tar.gz\n' >"$fixture/tampered.sha256"
  if (self_upgrade_verify_sigstore "$fixture/tampered.sha256" "$fixture/fixtures/scro-deploy-v0.15.0.tar.gz.sha256.sigstore.json" v0.15.0) >/dev/null 2>&1; then
    fail "accepted tampered .sha256 against valid Sigstore bundle"
  fi
  for bad_bundle in \
    bad-sigstore-wrong-workflow.sigstore.json \
    bad-sigstore-wrong-tag.sigstore.json \
    bad-sigstore-wrong-issuer.sigstore.json \
    bad-sigstore-mixed-issuer.sigstore.json \
    bad-sigstore-untrusted.sigstore.json \
    bad-sigstore-ca-leaf.sigstore.json \
    bad-sigstore-expired.sigstore.json \
    bad-sigstore-tampered-set.sigstore.json \
    bad-sigstore-missing-eku.sigstore.json \
    bad-sigstore-wrong-ku.sigstore.json; do
    if (self_upgrade_verify_sigstore "$fixture/fixtures/scro-deploy-v0.15.0.tar.gz.sha256" "$fixture/fixtures/$bad_bundle" v0.15.0) >/dev/null 2>&1; then
      fail "accepted invalid Sigstore bundle: $bad_bundle"
    fi
  done
  # Missing bundle fails closed in cmd_self_upgrade before downloading the tarball.
  mock_bundle_rc=2
  : >"$fetch_calls"
  if out=$( (cmd_self_upgrade --dry-run) 2>&1 ); then fail "cmd_self_upgrade succeeded with missing Sigstore bundle: $out"; fi
  if grep -qE '\.tar\.gz$' "$fetch_calls"; then fail "downloaded tarball after missing Sigstore bundle: $(cat "$fetch_calls")"; fi
  mock_bundle_rc=0
  echo "ok: self-upgrade cryptographically verifies Sigstore bundle and fails closed on missing/tampered/wrong-identity/untrusted bundles"

  # 6. Archive safety & streaming gzip-bomb & compose.yml/release.json validation rejections.
  local extract_check=$fixture/extract-check
  mkdir -p "$extract_check"
  for bad_tar in \
    bad-symlink bad-hardlink bad-fifo bad-traversal bad-prefix bad-abs \
    bad-setuid bad-setgid bad-sticky bad-groupwrite \
    bad-.env bad-env-dir-prefix bad-compose.local.yml bad-versions.json bad-compose.build.yml \
    bad-scro-host-nonexec bad-no-notice \
    bad-owner bad-unpinned bad-extra-service bad-flow-image bad-dup-image bad-digest-mismatch \
    bad-flow-quoted bad-plain-quote-bypass bad-escaped-key bad-explicit-key \
    bad-build-proxy bad-build-extra bad-include bad-extends bad-privileged \
    bad-dup-services bad-anchor-alias bad-multidoc \
    bad-r21-privileged bad-r21-build bad-r21-image \
    bad-tailnet-privileged bad-tailnet-build-dot bad-tailnet-proxy-build \
    bad-tailnet-override-env bad-tailnet-caddy-image bad-tailnet-caddy-dockerfile \
    bad-small-vm-privileged bad-override-yml bad-extra-yaml \
    bad-tab-privileged bad-tab-build bad-tab-comment bad-tab-quoted \
    bad-ctrl-bel bad-ctrl-cr bad-ctrl-del \
    bad-unrec-space-colon bad-unrec-nested-colon bad-unrec-block-scalar bad-unrec-bareword \
    bad-gzip-bomb-member bad-gzip-bomb-trailing bad-too-many-entries \
    bad-no-release bad-version-mismatch; do
    if self_upgrade_validate_bundle "$fixture/fixtures/$bad_tar.tar.gz" v0.15.0 "$extract_check" >/dev/null 2>&1; then
      fail "self_upgrade_validate_bundle accepted $bad_tar.tar.gz"
    fi
    [[ -z $(ls -A "$extract_check") ]] || fail "self_upgrade_validate_bundle extracted files before rejecting $bad_tar.tar.gz"
  done
  [[ " ${HOST_KEYS[*]} " == *" SCRO_UPDATE_CHECK "* && " ${ENV_KEYS[*]} " == *" SCRO_UPDATE_CHECK "* ]] ||
    fail "SCRO_UPDATE_CHECK missing from HOST_KEYS/ENV_KEYS"
  echo "ok: self-upgrade rejects gzip bombs, unsafe tar members, host-state files, wrong GHCR owner, unexpected YAML, overlay violations, and closed-YAML bypasses before extraction"

  # 6a. Fallback validator (python3-yaml forced unavailable) rejects tabs/controls/unrecognized lines/overlay violations
  #     and accepts every real production compose file in this repo.
  local no_yaml=$fixture/no-yaml
  mkdir -p "$no_yaml"
  printf 'raise ImportError("yaml forced unavailable for test")\n' >"$no_yaml/yaml.py"
  for bad_tar in \
    bad-r21-privileged bad-r21-build bad-r21-image \
    bad-tailnet-privileged bad-tailnet-build-dot bad-tailnet-proxy-build \
    bad-tailnet-override-env bad-tailnet-caddy-image bad-tailnet-caddy-dockerfile \
    bad-small-vm-privileged \
    bad-tab-privileged bad-tab-build bad-tab-comment bad-tab-quoted \
    bad-ctrl-bel bad-ctrl-cr bad-ctrl-del \
    bad-unrec-space-colon bad-unrec-nested-colon bad-unrec-block-scalar bad-unrec-bareword; do
    if PYTHONPATH="$no_yaml" self_upgrade_validate_bundle "$fixture/fixtures/$bad_tar.tar.gz" v0.15.0 "$extract_check" >/dev/null 2>&1; then
      fail "fallback validator (no PyYAML) accepted $bad_tar.tar.gz"
    fi
    [[ -z $(ls -A "$extract_check") ]] || fail "fallback validator extracted files before rejecting $bad_tar.tar.gz"
  done
  python3 - "$deploy/compose.yml" "$fixture/pinned-compose.yml" "$proxy_digest" "$gate_digest" <<'PY'
import sys
src, dst, pd, gd = sys.argv[1:]
text = open(src, "r", encoding="utf-8").read()
text = text.replace("ghcr.io/dsfaccini/scro-proxy:unreleased", f"ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:{pd}")
text = text.replace("ghcr.io/dsfaccini/scro-gate:unreleased", f"ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:{gd}")
open(dst, "w", encoding="utf-8").write(text)
PY
  cat >"$fixture/pinned-release.json" <<EOF
{
  "version": "v0.15.0",
  "images": {
    "proxy": "ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:${proxy_digest}",
    "gate": "ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:${gate_digest}"
  },
  "gateMigrations": ["0001_init.sql"],
  "proxyStateVersion": 5
}
EOF
  self_upgrade_validate_compose_and_release \
    "$fixture/pinned-release.json" "$fixture/pinned-compose.yml" v0.15.0 \
    tailnet "$deploy/tailnet.yml" \
    r21 "$deploy/admission-fence/compose.r21.yml" \
    small-vm "$deploy/small-vm.yml" >/dev/null ||
    fail "real repo compose files failed self_upgrade_validate_compose_and_release"
  PYTHONPATH="$no_yaml" self_upgrade_validate_compose_and_release \
    "$fixture/pinned-release.json" "$fixture/pinned-compose.yml" v0.15.0 \
    tailnet "$deploy/tailnet.yml" \
    r21 "$deploy/admission-fence/compose.r21.yml" \
    small-vm "$deploy/small-vm.yml" >/dev/null ||
    fail "real repo compose files failed fallback validator (no PyYAML)"
  echo "ok: fallback validator (no PyYAML) rejects tabs/control/unrecognized lines and accepts all repo compose files"

  # 6b. Real build-deploy-bundle.mjs output passes self_upgrade_validate_bundle (with and without PyYAML).
  if command -v node >/dev/null && [[ -f $deploy/../../scripts/build-deploy-bundle.mjs ]]; then
    mkdir -p "$fixture/real-bundle"
    SOURCE_DATE_EPOCH=1700000000 node "$deploy/../../scripts/build-deploy-bundle.mjs" \
      --tag v0.15.0 \
      --proxy-image "ghcr.io/dsfaccini/scro-proxy:0.15.0@sha256:$proxy_digest" \
      --gate-image "ghcr.io/dsfaccini/scro-gate:0.15.0@sha256:$gate_digest" \
      --out "$fixture/real-bundle" >/dev/null || fail "build-deploy-bundle.mjs failed"
    self_upgrade_verify_sha256 \
      "$fixture/real-bundle/scro-deploy-v0.15.0.tar.gz.sha256" \
      "$fixture/real-bundle/scro-deploy-v0.15.0.tar.gz" v0.15.0 >/dev/null ||
      fail "real deploy bundle .sha256 failed verification"
    self_upgrade_validate_bundle "$fixture/real-bundle/scro-deploy-v0.15.0.tar.gz" v0.15.0 >/dev/null ||
      fail "real deploy bundle failed self_upgrade_validate_bundle"
    PYTHONPATH="$no_yaml" self_upgrade_validate_bundle "$fixture/real-bundle/scro-deploy-v0.15.0.tar.gz" v0.15.0 >/dev/null ||
      fail "real deploy bundle failed self_upgrade_validate_bundle (no PyYAML)"
    echo "ok: real build-deploy-bundle.mjs output passes SHA-256 and archive/compose validation"
  else
    echo "skip: real build-deploy-bundle.mjs compatibility check skipped (node or script missing)"
  fi

  # 6c. upgrade_stage_inspect diffs admission-fence/compose.r21.yml and skips stage_builds when requested.
  (
    local inspect_new=$fixture/inspect-new
    mkdir -p "$DEPLOY/admission-fence" "$inspect_new/gate/deploy/admission-fence" "$inspect_new/gate/deploy/host"
    cp "$SCRO/gate/deploy/compose.yml" "$inspect_new/gate/deploy/compose.yml"
    cp "$SCRO/gate/deploy/host/scro-host" "$inspect_new/gate/deploy/host/scro-host"
    printf 'services:\n  proxy:\n    environment:\n      A: "1"\n' >"$DEPLOY/admission-fence/compose.r21.yml"
    printf 'services:\n  proxy:\n    environment:\n      A: "2"\n' >"$inspect_new/gate/deploy/admission-fence/compose.r21.yml"
    pull_images() { :; }
    stage_builds() { fail "upgrade_stage_inspect invoked stage_builds when skip_builds=1"; }
    print_restart_plan() { :; }
    self_upgrade_warn_rollback() { :; }
    out=$(upgrade_stage_inspect "$inspect_new" false "sudo scro-host self-upgrade --apply" 1 2>&1) ||
      fail "upgrade_stage_inspect with skip_builds=1 failed: $out"
    [[ $out == *"admission-fence/compose.r21.yml"* && $out == *'-      A: "1"'* && $out == *'+      A: "2"'* ]] ||
      fail "upgrade_stage_inspect did not diff admission-fence/compose.r21.yml: $out"
    rm -rf "$DEPLOY/admission-fence" "$inspect_new"
  )
  echo "ok: upgrade_stage_inspect diffs admission-fence/compose.r21.yml and skips stage_builds for self-upgrade"

  # 7. Downgrade guards (unconditional refusal on schema regression even with --allow-downgrade).
  # Default discovery newer-than-latest refusal.
  printf '{"v":1,"version":"0.13.0","publishedAt":"2026-12-30T12:00:00Z","changelogUrl":"https://scro.dev/docs/reference/changelog/#v0130","summary":"Older.","security":false,"estimatedDuration":"1m","noRollback":false}\n' >"$fixture/older-latest.json"
  mock_latest_file=$fixture/older-latest.json
  if out=$( (cmd_self_upgrade --check) 2>&1 ); then fail "default --check allowed downgrade: $out"; fi
  mock_latest_file=$fixture/fixtures/latest.json
  # Explicit older version without --allow-downgrade refused.
  if out=$( (cmd_self_upgrade --version v0.13.0 --dry-run) 2>&1 ); then fail "downgrade without --allow-downgrade succeeded: $out"; fi
  # Explicit older version WITH --allow-downgrade and incompatible migration refused!
  mock_sha_file=$fixture/fixtures/scro-deploy-v0.12.0-mig.tar.gz.sha256
  mock_bundle_file=$fixture/fixtures/scro-deploy-v0.12.0-mig.tar.gz.sha256.sigstore.json
  mock_tar_file=$fixture/fixtures/scro-deploy-v0.12.0-mig.tar.gz
  if out=$( (cmd_self_upgrade --version v0.12.0 --dry-run --allow-downgrade) 2>&1 ); then fail "downgrade across migration succeeded: $out"; fi
  [[ $out == *"0042_known_devices.ts"* && $out == *"fix forward instead"* ]] || fail "unexpected migration downgrade error: $out"
  # Explicit older version WITH --allow-downgrade and lower proxyStateVersion refused!
  mock_sha_file=$fixture/fixtures/scro-deploy-v0.12.0-sv.tar.gz.sha256
  mock_bundle_file=$fixture/fixtures/scro-deploy-v0.12.0-sv.tar.gz.sha256.sigstore.json
  mock_tar_file=$fixture/fixtures/scro-deploy-v0.12.0-sv.tar.gz
  if out=$( (cmd_self_upgrade --version v0.12.0 --dry-run --allow-downgrade) 2>&1 ); then fail "downgrade across stateVersion succeeded: $out"; fi
  [[ $out == *"proxy stateVersion 5, higher than v0.12.0 (4)"* && $out == *"fix forward instead"* ]] || fail "unexpected stateVersion downgrade error: $out"
  # Compatible older version WITH --allow-downgrade succeeds in --dry-run (and omits noRollback when pinned).
  mock_sha_file=$fixture/fixtures/scro-deploy-v0.13.0.tar.gz.sha256
  mock_bundle_file=$fixture/fixtures/scro-deploy-v0.13.0.tar.gz.sha256.sigstore.json
  mock_tar_file=$fixture/fixtures/scro-deploy-v0.13.0.tar.gz
  out=$(cmd_self_upgrade --version v0.13.0 --dry-run --allow-downgrade 2>&1) || fail "compatible downgrade --dry-run failed: $out"
  [[ $out == *"dry-run ok: v0.13.0 verified"* && $out != *"noRollback:"* ]] || fail "unexpected compatible downgrade output: $out"
  # Source-tree (non-semver tree_version) schema regression is still refused even without cmp_res == 1.
  mv "$DEPLOY/release.json" "$fixture/release.json.bak"
  mkdir -p "$SCRO/gate/apps/web/src/server/db/migrations" "$SCRO/proxy/internal/store"
  touch "$SCRO/gate/apps/web/src/server/db/migrations/0001_init.sql" "$SCRO/gate/apps/web/src/server/db/migrations/0042_known_devices.ts"
  printf 'package store\nconst stateVersion = 5\n' >"$SCRO/proxy/internal/store/store.go"
  touch "$DEPLOY/compose.build.yml"
  mock_sha_file=$fixture/fixtures/scro-deploy-v0.12.0-mig.tar.gz.sha256
  mock_bundle_file=$fixture/fixtures/scro-deploy-v0.12.0-mig.tar.gz.sha256.sigstore.json
  mock_tar_file=$fixture/fixtures/scro-deploy-v0.12.0-mig.tar.gz
  if out=$( (cmd_self_upgrade --version v0.12.0 --dry-run) 2>&1 ); then fail "source-tree schema regression succeeded: $out"; fi
  [[ $out == *"0042_known_devices.ts"* && $out == *"fix forward instead"* ]] || fail "unexpected source-tree regression error: $out"
  rm -rf "$DEPLOY/compose.build.yml" "$SCRO/gate/apps" "$SCRO/proxy"
  mv "$fixture/release.json.bak" "$DEPLOY/release.json"
  mock_sha_file=$fixture/fixtures/scro-deploy-v0.15.0.tar.gz.sha256
  mock_bundle_file=$fixture/fixtures/scro-deploy-v0.15.0.tar.gz.sha256.sigstore.json
  mock_tar_file=$fixture/fixtures/scro-deploy-v0.15.0.tar.gz
  echo "ok: self-upgrade refuses schema-incompatible downgrades even with --allow-downgrade or source trees"

  # 8. Active upgrade-notice refuses staging and --apply (both self-upgrade and stdin upgrade).
  touch "$SELF_UPGRADE_NOTICE"
  if out=$( (cmd_self_upgrade) 2>&1 ); then fail "self-upgrade staged during active upgrade-notice: $out"; fi
  if out=$( (cmd_self_upgrade --apply) 2>&1 ); then fail "self-upgrade --apply ran during active upgrade-notice: $out"; fi
  if out=$( (printf '' | cmd_upgrade) 2>&1 ); then fail "stdin upgrade staged during active upgrade-notice: $out"; fi
  rm -f "$SELF_UPGRADE_NOTICE"
  echo "ok: active upgrade-notice refuses staging and --apply"

  # 9. Negative receipt integrity checks (symlink, wrong mode, non-root owner, wrong tag/sha).
  mkdir -p "$SCRO.new"
  chmod 700 "$SCRO.new"
  printf '{"tag":"v0.15.0","sha256":"%s"}\n' "$good_sha" >"$fixture/real-receipt.json"
  chmod 600 "$fixture/real-receipt.json"
  ln -sf "$fixture/real-receipt.json" "$SELF_UPGRADE_RECEIPT"
  ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "accepted symlink receipt"
  rm -f "$SELF_UPGRADE_RECEIPT"
  cp "$fixture/real-receipt.json" "$SELF_UPGRADE_RECEIPT"
  chmod 644 "$SELF_UPGRADE_RECEIPT"
  ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "accepted 0644 receipt"
  chmod 600 "$SELF_UPGRADE_RECEIPT"
  ! self_upgrade_receipt_valid "$SCRO.new" v0.16.0 "$good_sha" || fail "accepted mismatched tag receipt"
  ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "0000000000000000000000000000000000000000000000000000000000000000" || fail "accepted mismatched sha256 receipt"
  rm -rf "$SCRO.new" "$SELF_UPGRADE_RECEIPT"
  echo "ok: self-upgrade receipt checks reject symlinks, wrong modes, and tag/sha mismatches"

  # 10. Full EUID=0 stage + receipt reuse + --apply happy path (runs in CI via sudo).
  if [[ $EUID -eq 0 ]]; then
    local tar_dl_file=$fixture/tar-downloads
    self_upgrade_fetch() {
      local url=$1 out=$2
      case $url in
        "$SELF_UPGRADE_LATEST_URL") cp "$mock_latest_file" "$out" ;;
        *.sha256.sigstore.json) cp "$mock_bundle_file" "$out" ;;
        *.sha256) cp "$mock_sha_file" "$out" ;;
        *.tar.gz)
          echo $(( $(cat "$tar_dl_file" 2>/dev/null || echo 0) + 1 )) >"$tar_dl_file"
          cp "$mock_tar_file" "$out"
          ;;
        *) return 2 ;;
      esac
    }
    pull_images() { :; }
    stage_builds() { fail "self-upgrade staging must not invoke stage_builds"; }
    print_restart_plan() { echo "==> plan: stub"; }
    r21_nft_preflight() { :; }
    r21_model() { echo "172.30.0.11 172.30.0.12 172.30.0.1 scro_default"; }
    ensure_staged_builds() { :; }
    promote_staged_images() { :; }
    record_images() { :; }
    lock_host_transition() { :; }

    # Stage v0.15.0.
    echo 0 >"$tar_dl_file"
    out=$(cmd_self_upgrade 2>&1) || fail "stage v0.15.0 failed: $out"
    [[ $(cat "$tar_dl_file") -eq 1 && -d $SCRO.new && $(stat -c '%u:%a' "$SCRO.new") == 0:700 &&
       -f $SELF_UPGRADE_RECEIPT && $(stat -c '%u:%a' "$SELF_UPGRADE_RECEIPT") == 0:600 &&
       $out == *"sudo scro-host self-upgrade --apply"* &&
       $out == *"the host kit changes"* && $out == *"rollback will be refused after --apply"* ]] ||
      fail "unexpected stage output or permissions (tar_downloads=$(cat "$tar_dl_file")): $out"

    # Tampered mode, symlink, wrong tag, wrong sha256, duplicate JSON key, and compose.build.yml fail receipt validation.
    cp "$SELF_UPGRADE_RECEIPT" "$fixture/receipt.bak"
    chmod 644 "$SELF_UPGRADE_RECEIPT"
    ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "accepted 0644 receipt as root"
    rm -f "$SELF_UPGRADE_RECEIPT"
    ln -sf "$fixture/receipt.bak" "$SELF_UPGRADE_RECEIPT"
    ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "accepted symlink receipt as root"
    rm -f "$SELF_UPGRADE_RECEIPT"
    printf '{"tag":"v0.15.0","tag":"v0.15.0","sha256":"%s"}\n' "$good_sha" >"$SELF_UPGRADE_RECEIPT"
    chmod 600 "$SELF_UPGRADE_RECEIPT"
    ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "accepted duplicate-key receipt as root"
    cp "$fixture/receipt.bak" "$SELF_UPGRADE_RECEIPT"
    chmod 600 "$SELF_UPGRADE_RECEIPT"
    ! self_upgrade_receipt_valid "$SCRO.new" v0.16.0 "$good_sha" || fail "accepted mismatched tag receipt as root"
    ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "0000000000000000000000000000000000000000000000000000000000000000" || fail "accepted mismatched sha256 receipt as root"
    touch "$SCRO.new/gate/deploy/compose.build.yml"
    ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "accepted staged compose.build.yml as root"
    rm -f "$SCRO.new/gate/deploy/compose.build.yml"
    self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "valid root receipt was rejected"

    # Tampered compose.yml, tampered overlay, or unexpected YAML inside staged dir fails receipt validation.
    cp "$SCRO.new/gate/deploy/compose.yml" "$fixture/compose.bak"
    printf '\n  rogue:\n    image: evil:latest\n' >>"$SCRO.new/gate/deploy/compose.yml"
    ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "accepted tampered staged compose.yml"
    mv "$fixture/compose.bak" "$SCRO.new/gate/deploy/compose.yml"
    mkdir -p "$SCRO.new/gate/deploy/admission-fence"
    printf 'services:\n  proxy:\n    privileged: true\n' >"$SCRO.new/gate/deploy/admission-fence/compose.r21.yml"
    ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "accepted tampered staged compose.r21.yml"
    rm -rf "$SCRO.new/gate/deploy/admission-fence"
    printf 'services:\n  proxy:\n    privileged: true\n' >"$SCRO.new/gate/deploy/tailnet.yml"
    ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "accepted tampered staged tailnet.yml"
    rm -f "$SCRO.new/gate/deploy/tailnet.yml"
    printf 'services:\n  proxy:\n    privileged: true\n' >"$SCRO.new/gate/deploy/override.yml"
    ! self_upgrade_receipt_valid "$SCRO.new" v0.15.0 "$good_sha" || fail "accepted unexpected staged override.yml"
    rm -f "$SCRO.new/gate/deploy/override.yml"

    # --apply reuses verified staged dir (tar_downloads stays 0), preserves .env/compose.local.yml/versions.json,
    # leaves $SCRO.old without .env, and clears receipt before exec.
    echo 0 >"$tar_dl_file"
    out=$(cmd_self_upgrade --version v0.15.0 --apply 2>&1) || fail "--apply failed: $out"
    [[ $(cat "$tar_dl_file") -eq 0 && $out == *"reusing verified staged bundle v0.15.0"* &&
       ! -e $SELF_UPGRADE_RECEIPT && -f $SCRO.old/gate/deploy/compose.yml &&
       ! -e $SCRO.old/gate/deploy/.env &&
       $(cat "$SCRO/gate/deploy/.env") == $'SCRO_HOST_NETWORK=public\nSCRO_GATE_SEAM_SECRET=keep-me' &&
       -f $SCRO/gate/deploy/compose.local.yml && -f $SCRO/gate/deploy/versions.json &&
       $(tree_version "$SCRO") == v0.15.0 ]] ||
      fail "unexpected --apply result: $out (tar_downloads=$(cat "$tar_dl_file"))"
    echo "ok: self-upgrade stages with receipt, reuses verified /opt/scro.new on --apply, preserves state, and clears receipt"
  else
    echo "skip: EUID=0 self-upgrade receipt write/reuse and --apply happy-path run under sudo in CI"
  fi
)

# Deterministic offline regression test for the quiescent rollback state.json re-check and
# automatic compatible-tree restoration in apply_restart.
# Can run standalone without root/Docker via `bash gate/deploy/host/scro-host.test.sh --rollback-quiescent-only`,
# and is also executed by --self-upgrade-only and the full sudo test suite.
# shellcheck disable=SC2030,SC2034,SC2317,SC2329
rollback_quiescent_controls() (
  local kit=$1 fixture=$2 out='' rc=0
  local proxy_dir=$fixture/proxy-data log_file=$fixture/events.log
  mkdir -p "$fixture/scro/gate/deploy" "$fixture/scro.rolled-back/gate/deploy" "$proxy_dir" "$fixture/run"
  # shellcheck source=/dev/null
  source "$kit"

  SCRO=$fixture/scro
  DEPLOY=$SCRO/gate/deploy
  HOST=$DEPLOY/host
  KIT=$SCRO.rolled-back/gate/deploy/host
  SELF_UPGRADE_NOTICE=$fixture/run/upgrade-notice
  PENDING_ROLLBACK=$fixture/run/pending-rollback.json
  GATES_DIR=$fixture/gates
  GATES_FILE=$GATES_DIR/proxy-gate.env
  IMAGES=$fixture/run/images

  # $SCRO starts as the swapped-in older tree (max stateVersion 4).
  printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$SCRO/gate/deploy/release.json"
  printf 'services: {}\n' >"$SCRO/gate/deploy/compose.yml"
  printf 'SCRO_HOST_NETWORK=public\n' >"$SCRO/gate/deploy/.env"
  printf 'services: {}\n' >"$SCRO/gate/deploy/compose.local.yml"
  printf '{"pinned": true}\n' >"$SCRO/gate/deploy/versions.json"
  printf 'SCRO_PROXY_GATES=none\n' >"$SCRO/gate/deploy/proxy-gate.env.example"

  # $SCRO.rolled-back holds the compatible newer tree (base 4, max 5).
  printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$SCRO.rolled-back/gate/deploy/release.json"
  printf 'services: {}\n' >"$SCRO.rolled-back/gate/deploy/compose.yml"
  printf 'SCRO_PROXY_GATES=none\n' >"$SCRO.rolled-back/gate/deploy/proxy-gate.env.example"

  # Stub host/Docker helpers to simulate state.json advancing from v4 to v5 right as proxy stops.
  r21_tree() { return 1; }
  proxy_data_dir_strict() { printf '%s\n' "$proxy_dir"; }
  service_needs_recreate() {
    echo "its image changed"
    return 0
  }
  write_planned_restart() { echo "planned-restart:$1" >>"$log_file"; }
  setup_audit() { echo "setup-audit" >>"$log_file"; }
  record_images() { echo "record-images:$(tree_version "$1")" >>"$log_file"; }
  record_proxy_version() { echo "record-proxy-version" >>"$log_file"; }
  backend_ready() { echo "backend-ready:$1" >>"$log_file"; }
  restore_agent_route() {
    [[ $KIT == "$HOST" ]] || fail "restore_agent_route saw stale KIT=$KIT (want $HOST)"
    echo "restore-agent-route:$1:$2" >>"$log_file"
  }
  start_caddy() { echo "start-caddy" >>"$log_file"; }
  wait_for_unlock() { echo "wait-for-unlock" >>"$log_file"; }
  compose() {
    local tree_ver
    tree_ver=$(tree_version "$SCRO")
    case "$*" in
      "ps -q proxy") echo "cid-proxy" ;;
      "ps -q gate") echo "cid-gate" ;;
      "stop gate") echo "stop-gate:$tree_ver" >>"$log_file" ;;
      "stop proxy")
        echo "stop-proxy:$tree_ver" >>"$log_file"
        # Simulate an in-flight write bumping state.json from v4 to v5 before quiescence.
        printf '{"version": 5}\n' >"$proxy_dir/state.json"
        ;;
      "config --format json")
        printf '{"services":{"proxy":{"image":"scro-proxy:local"},"gate":{"image":"scro-gate:local"}}}\n'
        ;;
      "up -d --no-build --force-recreate --no-deps proxy")
        echo "up-downgraded-proxy:$tree_ver" >>"$log_file"
        ;;
      "up -d --no-build --no-deps proxy")
        echo "up-restored-proxy:$tree_ver" >>"$log_file"
        ;;
      "up -d --no-build --no-deps gate")
        echo "up-restored-gate:$tree_ver" >>"$log_file"
        ;;
      *)
        echo "compose:$*:$tree_ver" >>"$log_file"
        ;;
    esac
  }
  docker() {
    case "$1 $2" in
      "tag sha256:compatproxy") echo "docker-tag:$2=$3" >>"$log_file" ;;
      "tag sha256:compatgate") echo "docker-tag:$2=$3" >>"$log_file" ;;
      "image inspect")
        case "$5" in
          scro-proxy:local) echo "sha256:compatproxy" ;;
          scro-gate:local) echo "sha256:compatgate" ;;
          *) echo "sha256:unknown" ;;
        esac
        ;;
      *) echo "docker:$*" >>"$log_file" ;;
    esac
  }

  # Pre-flight rollback_check saw state.json at version 4 (compatible with v0.9.1).
  printf '{"version": 4}\n' >"$proxy_dir/state.json"
  rollback_state_check "$SCRO.rolled-back" "$SCRO" || fail "pre-flight rollback_state_check failed on v4 state.json"

  : >"$log_file"
  SCRO_ROLLBACK_FROM=$SCRO.rolled-back
  SCRO_ROLLBACK_SAVED_IMAGES=$'scro-proxy:local sha256:compatproxy\nscro-gate:local sha256:compatgate'
  FINISH_PROXY_IMAGE=sha256:oldproxy
  FINISH_GATE_IMAGE=sha256:oldgate
  : >"$SELF_UPGRADE_NOTICE"

  out=$(apply_restart 2>&1) || rc=$?
  [[ $rc -ne 0 ]] || fail "quiescent rollback re-check unexpectedly succeeded: $out"
  [[ $out == *"state.json is at version 5"* &&
     $out == *"rollback aborted after stopping proxy because state.json is incompatible with the previous tree; restored v0.9.2"* ]] ||
    fail "unexpected quiescent rollback abort output: $out"
  ! grep -q "up-downgraded-proxy" "$log_file" ||
    fail "downgraded proxy was started despite incompatible state.json: $(cat "$log_file")"
  grep -qx "stop-proxy:v0.9.1" "$log_file" ||
    fail "proxy was not stopped before re-check: $(cat "$log_file")"
  grep -qx "docker-tag:sha256:compatproxy=scro-proxy:local" "$log_file" ||
    fail "saved proxy :local tag was not restored: $(cat "$log_file")"
  grep -qx "docker-tag:sha256:compatgate=scro-gate:local" "$log_file" ||
    fail "saved gate :local tag was not restored: $(cat "$log_file")"
  grep -qx "up-restored-proxy:v0.9.2" "$log_file" ||
    fail "compatible proxy was not restarted: $(cat "$log_file")"
  grep -qx "up-restored-gate:v0.9.2" "$log_file" ||
    fail "compatible gate was not restarted: $(cat "$log_file")"
  grep -qx "planned-restart:v0.9.2" "$log_file" ||
    fail "planned-restart.json was not refreshed with restored tree version: $(cat "$log_file")"
  grep -qx "restore-agent-route:sha256:compatproxy:sha256:compatgate" "$log_file" ||
    fail "agent route was not restored with compatible images: $(cat "$log_file")"
  [[ $(tree_version "$SCRO") == v0.9.2 && $(tree_version "$SCRO.old") == v0.9.1 &&
     ! -e $SCRO.old/gate/deploy/.env && -f $SCRO/gate/deploy/.env &&
     -f $SCRO/gate/deploy/compose.local.yml && -f $SCRO/gate/deploy/versions.json ]] ||
    fail "tree swap restoration left inconsistent files"
  echo "ok: quiescent rollback re-check aborts after stopping proxy and restores the compatible tree"

  # Safe root open checks: symlink, dangling symlink, FIFO, oversized file, and empty mountpoint.
  printf '{"version": 4}\n' >"$fixture/real-v4-state.json"
  rm -f "$proxy_dir/state.json"
  ln -s "$fixture/real-v4-state.json" "$proxy_dir/state.json"
  rc=0
  out=$(rollback_state_check "$SCRO" "$SCRO.old" 2>&1) || rc=$?
  [[ $rc -ne 0 && $out == *"symlink"* ]] || fail "symlink state.json was not refused: rc=$rc out=$out"

  rm -f "$proxy_dir/state.json"
  ln -s "$fixture/does-not-exist.json" "$proxy_dir/state.json"
  rc=0
  out=$(rollback_state_check "$SCRO" "$SCRO.old" 2>&1) || rc=$?
  [[ $rc -ne 0 && $out == *"symlink"* ]] || fail "dangling symlink state.json was not refused: rc=$rc out=$out"

  rm -f "$proxy_dir/state.json"
  mkfifo "$proxy_dir/state.json"
  rc=0
  out=$(
    timeout 5s bash -s "$kit" "$SCRO" "$SCRO.old" "$proxy_dir" <<'EOF' 2>&1
set -euo pipefail
source "$1"
fifo_dir=$4
proxy_data_dir_strict() { printf "%s\n" "$fifo_dir"; }
rollback_state_check "$2" "$3"
EOF
  ) || rc=$?
  [[ $rc -ne 0 && $rc -ne 124 && $out == *"not a regular file"* ]] ||
    fail "FIFO state.json hung or was not refused: rc=$rc out=$out"

  rm -f "$proxy_dir/state.json"
  truncate -s $((17 * 1024 * 1024)) "$proxy_dir/state.json"
  rc=0
  out=$(rollback_state_check "$SCRO" "$SCRO.old" 2>&1) || rc=$?
  [[ $rc -ne 0 && $out == *"exceeds"* ]] || fail "oversized state.json was not refused: rc=$rc out=$out"
  rm -f "$proxy_dir/state.json"

  rc=0
  out=$(bash -c '
    set -euo pipefail
    source "$1"
    docker() { printf "   \n"; }
    compose() { printf "{\"services\":{\"proxy\":{\"volumes\":[{\"type\":\"volume\",\"source\":\"pd\",\"target\":\"/data\"}]}},\"volumes\":{\"pd\":{\"name\":\"scro_pd\"}}}\n"; }
    proxy_data_dir_strict
  ' _ "$kit" 2>&1) || rc=$?
  [[ $rc -ne 0 && $out == *"empty or missing mountpoint"* ]] ||
    fail "empty docker volume mountpoint failed open: rc=$rc out=$out"
  echo "ok: rollback_state_check rejects symlink, FIFO, oversized state.json, and empty mountpoints"

  # End-to-end --rollback -> interrupted finish_images -> fresh-process --finish resume checks.
  # Drive both incompatible (state.json bumped to v5 before quiescence) and compatible (stays v4)
  # scenarios through normal cmd_upgrade --rollback with no pre-arranged swapped trees.
  run_rollback_finish_resume() {
    local mode=$1 case_dir=$fixture/e2e-$1 rc2=0 out2=''
    local c_scro=$case_dir/scro c_proxy=$case_dir/proxy-data c_log=$case_dir/events.log
    local c_pending=$case_dir/run/pending-rollback.json c_notice=$case_dir/run/upgrade-notice
    local c_receipt=$case_dir/run/staged-self-upgrade.json c_flag=$case_dir/finish-should-pass
    mkdir -p "$c_scro/gate/deploy/host" "$c_scro.old/gate/deploy" "$c_scro.rolled-back/stale-marker" "$c_proxy" "$case_dir/run" "$case_dir/gates"
    printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$c_scro/gate/deploy/release.json"
    printf 'services: {}\n' >"$c_scro/gate/deploy/compose.yml"
    printf 'SCRO_HOST_NETWORK=public\n' >"$c_scro/gate/deploy/.env"
    printf 'services: {}\n' >"$c_scro/gate/deploy/compose.local.yml"
    printf '{"pinned": true}\n' >"$c_scro/gate/deploy/versions.json"
    printf 'SCRO_PROXY_GATES=none\n' >"$c_scro/gate/deploy/proxy-gate.env.example"
    printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$c_scro.old/gate/deploy/release.json"
    printf 'services: {}\n' >"$c_scro.old/gate/deploy/compose.yml"
    printf 'SCRO_PROXY_GATES=none\n' >"$c_scro.old/gate/deploy/proxy-gate.env.example"
    printf '{"version": 4}\n' >"$c_proxy/state.json"
    printf '#!/usr/bin/env python3\n' >"$c_scro/gate/deploy/host/upgrade-notice.py"

    # Helper invoked both as the exec'd kit during --rollback and as the fresh-process --finish runner.
    cat >"$c_scro/gate/deploy/host/scro-host" <<'WRAP'
#!/usr/bin/env bash
set -euo pipefail
source "$TEST_REAL_KIT"
SCRO=$TEST_SCRO
DEPLOY=$SCRO/gate/deploy
HOST=$DEPLOY/host
KIT=$TEST_ROLLED/gate/deploy/host
PENDING_ROLLBACK=$TEST_PENDING
SELF_UPGRADE_NOTICE=$TEST_NOTICE
SELF_UPGRADE_RECEIPT=$TEST_RECEIPT
GATES_DIR=$TEST_GATES_DIR
GATES_FILE=$GATES_DIR/proxy-gate.env
IMAGES=$TEST_CASE_DIR/run/images
require_root() { return 0; }
lock_host_transition() { return 0; }
r21_tree() { return 1; }
proxy_data_dir_strict() { printf '%s\n' "$TEST_PROXY_DIR"; }
service_needs_recreate() { echo "its image changed"; return 0; }
write_planned_restart() { echo "planned-restart:$1" >>"$TEST_LOG"; }
setup_audit() { echo "setup-audit" >>"$TEST_LOG"; }
record_images() { echo "record-images:$(tree_version "$1")" >>"$TEST_LOG"; }
record_proxy_version() { echo "record-proxy-version" >>"$TEST_LOG"; }
backend_ready() { echo "backend-ready:$1" >>"$TEST_LOG"; }
restore_agent_route() { echo "restore-agent-route:$1:$2" >>"$TEST_LOG"; }
start_caddy() { echo "start-caddy" >>"$TEST_LOG"; }
wait_for_unlock() { echo "wait-for-unlock" >>"$TEST_LOG"; }
build_inputs() { printf 'proxy scro-proxy:local\ngate scro-gate:local\n'; }
rollback_image() { printf '%s\n' "$3"; }
pull_images() { return 0; }
cmd_status() { return 0; }
finish_images() {
  if [[ ! -e $TEST_FINISH_PASS ]]; then
    echo "finish-images:interrupted" >>"$TEST_LOG"
    return 1
  fi
  echo "finish-images:ok" >>"$TEST_LOG"
  return 0
}
compose() {
  local tree_ver
  tree_ver=$(tree_version "$SCRO")
  case "$*" in
    "ps -q proxy") echo "cid-proxy" ;;
    "ps -q gate") echo "cid-gate" ;;
    "stop gate") echo "stop-gate:$tree_ver" >>"$TEST_LOG" ;;
    "stop proxy")
      echo "stop-proxy:$tree_ver" >>"$TEST_LOG"
      if [[ $TEST_MODE == incompatible ]]; then
        printf '{"version": 5}\n' >"$TEST_PROXY_DIR/state.json"
      fi
      ;;
    "config --format json")
      printf '{"services":{"proxy":{"image":"scro-proxy:local"},"gate":{"image":"scro-gate:local"}}}\n'
      ;;
    "up -d --no-build --force-recreate --no-deps proxy")
      echo "up-downgraded-proxy:$tree_ver" >>"$TEST_LOG"
      ;;
    "up -d --no-build --no-deps proxy")
      echo "up-restored-proxy:$tree_ver" >>"$TEST_LOG"
      ;;
    "up -d --no-build --no-deps gate")
      echo "up-restored-gate:$tree_ver" >>"$TEST_LOG"
      ;;
    *) echo "compose:$*:$tree_ver" >>"$TEST_LOG" ;;
  esac
}
docker() {
  case "$1 $2" in
    "inspect -f") echo "sha256:compatproxy" ;;
    "tag sha256:compatproxy") echo "docker-tag:$2=$3" >>"$TEST_LOG" ;;
    "tag sha256:compatgate") echo "docker-tag:$2=$3" >>"$TEST_LOG" ;;
    "image inspect")
      case "${5:-}" in
        scro-proxy:local) echo "sha256:compatproxy" ;;
        scro-gate:local) echo "sha256:compatgate" ;;
        *) echo "sha256:compatproxy" ;;
      esac
      ;;
    *) return 0 ;;
  esac
}
if [[ ${1:-} == upgrade ]]; then
  shift
fi
cmd_upgrade "$@"
WRAP
    chmod +x "$c_scro/gate/deploy/host/scro-host"
    : >"$c_log"
    rc2=0
    out2=$(
      env -i PATH="$PATH" HOME="$HOME" \
        TEST_REAL_KIT="$kit" TEST_SCRO="$c_scro" TEST_ROLLED="$c_scro.rolled-back" \
        TEST_PENDING="$c_pending" TEST_NOTICE="$c_notice" TEST_RECEIPT="$c_receipt" \
        TEST_GATES_DIR="$case_dir/gates" TEST_CASE_DIR="$case_dir" TEST_PROXY_DIR="$c_proxy" \
        TEST_LOG="$c_log" TEST_FINISH_PASS="$c_flag" TEST_MODE="$mode" \
        bash "$c_scro/gate/deploy/host/scro-host" --rollback 2>&1
    ) || rc2=$?
    [[ $rc2 -ne 0 && $out2 == *"could not get the new images"* ]] ||
      fail "[$mode] normal --rollback did not stop at interrupted finish_images: rc=$rc2 out=$out2"
    [[ -f $c_pending && $(stat -c '%a' "$c_pending") == "600" ]] ||
      fail "[$mode] pending-rollback.json missing or wrong mode after interrupted finish_images"
    __CAPTURED="$c_pending" __EXPECT_TARGET="$c_scro" __EXPECT_FROM="$c_scro.rolled-back" python3 -c '
import json, os, sys
data = json.load(open(os.environ["__CAPTURED"]))
want_target = os.environ["__EXPECT_TARGET"]
want_from = os.environ["__EXPECT_FROM"]
want_pre_old = want_target + ".old"
got_phase = data.get("phase")
got_target = data.get("target")
got_from = data.get("from")
got_pre_old = data.get("pre_swap_old")
got_max = data.get("target_max_state")
got_targets = data.get("target_images")
if got_phase != "swapping":
    sys.exit(f"phase={got_phase!r}, want swapping")
if got_target != want_target:
    sys.exit(f"target={got_target!r}, want {want_target!r}")
if got_from != want_from:
    sys.exit(f"from={got_from!r}, want {want_from!r}")
if got_pre_old != want_pre_old:
    sys.exit(f"pre_swap_old={got_pre_old!r}, want {want_pre_old!r}")
if got_max != 4:
    sys.exit(f"target_max_state={got_max!r}, want 4")
if not isinstance(got_targets, list):
    sys.exit(f"target_images={got_targets!r}, want list")
' || fail "[$mode] pending-rollback.json metadata mismatch after normal --rollback"
    [[ $(tree_version "$c_scro") == v0.9.1 && $(tree_version "$c_scro.rolled-back") == v0.9.2 && ! -e $c_scro.rolled-back/stale-marker ]] ||
      fail "[$mode] tree swap did not happen cleanly during --rollback (or stale .rolled-back survived)"

    # Resume in a completely fresh process with no SCRO_ROLLBACK_* env vars.
    : >"$c_flag"
    rc2=0
    out2=$(
      env -i PATH="$PATH" HOME="$HOME" \
        TEST_REAL_KIT="$kit" TEST_SCRO="$c_scro" TEST_ROLLED="$c_scro.rolled-back" \
        TEST_PENDING="$c_pending" TEST_NOTICE="$c_notice" TEST_RECEIPT="$c_receipt" \
        TEST_GATES_DIR="$case_dir/gates" TEST_CASE_DIR="$case_dir" TEST_PROXY_DIR="$c_proxy" \
        TEST_LOG="$c_log" TEST_FINISH_PASS="$c_flag" TEST_MODE="$mode" \
        bash "$c_scro.rolled-back/gate/deploy/host/scro-host" --finish "" "$c_scro" 2>&1
    ) || rc2=$?
    if [[ $mode == incompatible ]]; then
      [[ $rc2 -ne 0 ]] || fail "[incompatible] fresh-process --finish unexpectedly succeeded: $out2"
      [[ $out2 == *"state.json is at version 5"* &&
         $out2 == *"rollback aborted after stopping proxy because state.json is incompatible with the previous tree; restored v0.9.2"* ]] ||
        fail "[incompatible] unexpected fresh-process --finish output: $out2"
      ! grep -q "up-downgraded-proxy" "$c_log" ||
        fail "[incompatible] downgraded proxy started on fresh-process --finish: $(cat "$c_log")"
      grep -qx "up-restored-proxy:v0.9.2" "$c_log" ||
        fail "[incompatible] compatible proxy not restored on fresh-process --finish: $(cat "$c_log")"
      [[ $(tree_version "$c_scro") == v0.9.2 ]] ||
        fail "[incompatible] tree not restored to v0.9.2 on fresh-process --finish"
    else
      [[ $rc2 -eq 0 ]] || fail "[compatible] fresh-process --finish failed: rc=$rc2 out=$out2"
      grep -qx "stop-proxy:v0.9.1" "$c_log" ||
        fail "[compatible] proxy not stopped before quiescent check on fresh-process --finish: $(cat "$c_log")"
      grep -qx "up-downgraded-proxy:v0.9.1" "$c_log" ||
        fail "[compatible] target v0.9.1 proxy not started on fresh-process --finish: $(cat "$c_log")"
      [[ $(tree_version "$c_scro") == v0.9.1 ]] ||
        fail "[compatible] tree did not stay at v0.9.1"
    fi
    [[ ! -e $c_pending ]] || fail "[$mode] pending-rollback.json was not cleared after fresh-process --finish"
    echo "ok: [$mode] normal --rollback -> interrupted finish_images -> fresh-process --finish"
  }
  run_rollback_finish_resume incompatible
  run_rollback_finish_resume compatible

  # Boundary test (a): write_pending_rollback failure before any docker tag or mv leaves $SCRO,
  # $SCRO.old, and docker tags completely untouched (works even as root: file blocks mkdir -p).
  local wf_dir=$fixture/wal-fail wf_scro=$fixture/wal-fail/scro wf_log=$fixture/wal-fail/events.log
  mkdir -p "$wf_scro/gate/deploy/host" "$wf_scro.old/gate/deploy" "$wf_dir/proxy-data" "$wf_dir/run"
  printf 'blocker\n' >"$wf_dir/not-a-dir"
  printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$wf_scro/gate/deploy/release.json"
  printf 'services: {}\n' >"$wf_scro/gate/deploy/compose.yml"
  printf 'SCRO_HOST_NETWORK=public\n' >"$wf_scro/gate/deploy/.env"
  printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$wf_scro.old/gate/deploy/release.json"
  printf 'services: {}\n' >"$wf_scro.old/gate/deploy/compose.yml"
  printf '{"version": 4}\n' >"$wf_dir/proxy-data/state.json"
  : >"$wf_log"
  rc=0
  out=$(
    SCRO=$wf_scro
    DEPLOY=$wf_scro/gate/deploy
    HOST=$DEPLOY/host
    PENDING_ROLLBACK=$wf_dir/not-a-dir/pending-rollback.json
    SELF_UPGRADE_RECEIPT=$wf_dir/run/staged-self-upgrade.json
    require_root() { return 0; }
    lock_host_transition() { return 0; }
    r21_tree() { return 1; }
    proxy_data_dir_strict() { printf '%s\n' "$wf_dir/proxy-data"; }
    build_inputs() { printf 'proxy scro-proxy:local\ngate scro-gate:local\n'; }
    rollback_image() { printf '%s\n' "scro-proxy:previous"; }
    record_images() { echo "record-images" >>"$wf_log"; }
    compose() {
      case "$*" in
        "ps -q proxy") echo "cid-proxy" ;;
        *) echo "compose:$*" >>"$wf_log" ;;
      esac
    }
    docker() {
      case "$1 $2" in
        "inspect -f") echo "sha256:compatproxy" ;;
        "image inspect") echo "sha256:compatproxy" ;;
        "tag "*) echo "docker-tag:$*" >>"$wf_log" ;;
        *) return 0 ;;
      esac
    }
    cmd_upgrade --rollback 2>&1
  ) || rc=$?
  [[ $rc -ne 0 && $out == *"could not persist pending rollback context; nothing changed"* ]] ||
    fail "write_pending_rollback failure did not fail closed: rc=$rc out=$out"
  [[ ! -s $wf_log ]] || fail "write_pending_rollback failure mutated tags or state: $(cat "$wf_log")"
  [[ $(tree_version "$wf_scro") == v0.9.2 && $(tree_version "$wf_scro.old") == v0.9.1 &&
     ! -e $wf_scro.rolled-back && ! -e $wf_scro.old/gate/deploy/.env && -f $wf_scro/gate/deploy/.env ]] ||
    fail "write_pending_rollback failure left trees modified"
  echo "ok: write_pending_rollback failure leaves trees and docker tags untouched"

  # Boundary test (b): mid-swap crash (between first mv and second mv, with pending-rollback.json
  # already persisted by WAL) still completes the swap, enforces quiescent v5 state.json check on
  # fresh-process --finish, refuses to start v0.9.1, restores v0.9.2 + tags, and clears the WAL.
  local ms_dir=$fixture/mid-swap ms_scro=$fixture/mid-swap/scro ms_proxy=$fixture/mid-swap/proxy-data ms_log=$fixture/mid-swap/events.log
  local ms_pending=$fixture/mid-swap/run/pending-rollback.json ms_notice=$fixture/mid-swap/run/upgrade-notice ms_receipt=$fixture/mid-swap/run/staged-self-upgrade.json
  mkdir -p "$ms_scro/gate/deploy/host" "$ms_scro.old/gate/deploy" "$ms_proxy" "$ms_dir/run" "$ms_dir/gates"
  printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$ms_scro/gate/deploy/release.json"
  printf 'services: {}\n' >"$ms_scro/gate/deploy/compose.yml"
  printf 'SCRO_HOST_NETWORK=public\n' >"$ms_scro/gate/deploy/.env"
  printf 'SCRO_PROXY_GATES=none\n' >"$ms_scro/gate/deploy/proxy-gate.env.example"
  printf '#!/usr/bin/env python3\n' >"$ms_scro/gate/deploy/host/upgrade-notice.py"
  printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$ms_scro.old/gate/deploy/release.json"
  printf 'services: {}\n' >"$ms_scro.old/gate/deploy/compose.yml"
  printf 'SCRO_PROXY_GATES=none\n' >"$ms_scro.old/gate/deploy/proxy-gate.env.example"
  printf '{"version": 4}\n' >"$ms_proxy/state.json"
  cat >"$ms_scro/gate/deploy/host/scro-host" <<'MSWRAP'
#!/usr/bin/env bash
set -euo pipefail
source "$TEST_REAL_KIT"
SCRO=$TEST_SCRO
DEPLOY=$SCRO/gate/deploy
HOST=$DEPLOY/host
KIT=$TEST_ROLLED/gate/deploy/host
PENDING_ROLLBACK=$TEST_PENDING
SELF_UPGRADE_NOTICE=$TEST_NOTICE
SELF_UPGRADE_RECEIPT=$TEST_RECEIPT
GATES_DIR=$TEST_GATES_DIR
GATES_FILE=$GATES_DIR/proxy-gate.env
IMAGES=$TEST_CASE_DIR/run/images
require_root() { return 0; }
lock_host_transition() { return 0; }
r21_tree() { return 1; }
proxy_data_dir_strict() { printf '%s\n' "$TEST_PROXY_DIR"; }
service_needs_recreate() { echo "its image changed"; return 0; }
write_planned_restart() { echo "planned-restart:$1" >>"$TEST_LOG"; }
setup_audit() { echo "setup-audit" >>"$TEST_LOG"; }
record_images() { echo "record-images:$(tree_version "$1")" >>"$TEST_LOG"; }
record_proxy_version() { echo "record-proxy-version" >>"$TEST_LOG"; }
backend_ready() { echo "backend-ready:$1" >>"$TEST_LOG"; }
restore_agent_route() { echo "restore-agent-route:$1:$2" >>"$TEST_LOG"; }
start_caddy() { echo "start-caddy" >>"$TEST_LOG"; }
wait_for_unlock() { echo "wait-for-unlock" >>"$TEST_LOG"; }
finish_images() { echo "finish-images:ok" >>"$TEST_LOG"; return 0; }
cmd_status() { return 0; }
compose() {
  local tree_ver
  tree_ver=$(tree_version "$SCRO")
  case "$*" in
    "ps -q proxy") echo "cid-proxy" ;;
    "ps -q gate") echo "cid-gate" ;;
    "stop gate") echo "stop-gate:$tree_ver" >>"$TEST_LOG" ;;
    "stop proxy")
      echo "stop-proxy:$tree_ver" >>"$TEST_LOG"
      printf '{"version": 5}\n' >"$TEST_PROXY_DIR/state.json"
      ;;
    "config --format json")
      printf '{"services":{"proxy":{"image":"scro-proxy:local"},"gate":{"image":"scro-gate:local"}}}\n'
      ;;
    "up -d --no-build --force-recreate --no-deps proxy") echo "up-downgraded-proxy:$tree_ver" >>"$TEST_LOG" ;;
    "up -d --no-build --no-deps proxy") echo "up-restored-proxy:$tree_ver" >>"$TEST_LOG" ;;
    "up -d --no-build --no-deps gate") echo "up-restored-gate:$tree_ver" >>"$TEST_LOG" ;;
    *) echo "compose:$*:$tree_ver" >>"$TEST_LOG" ;;
  esac
}
docker() {
  case "$1 $2" in
    "tag sha256:compatproxy") echo "docker-tag:$2=$3" >>"$TEST_LOG" ;;
    "tag sha256:compatgate") echo "docker-tag:$2=$3" >>"$TEST_LOG" ;;
    "image inspect")
      case "${5:-}" in
        scro-proxy:local) echo "sha256:compatproxy" ;;
        scro-gate:local) echo "sha256:compatgate" ;;
        *) echo "sha256:compatproxy" ;;
      esac
      ;;
    *) return 0 ;;
  esac
}
if [[ ${1:-} == upgrade ]]; then shift; fi
cmd_upgrade "$@"
MSWRAP
  chmod +x "$ms_scro/gate/deploy/host/scro-host"
  # Persist WAL before swap, copy .env as --rollback does, then simulate crash after first mv.
  (
    PENDING_ROLLBACK=$ms_pending
    write_pending_rollback "$ms_scro.rolled-back" $'scro-proxy:local sha256:compatproxy\nscro-gate:local sha256:compatgate' "$ms_scro" "$ms_scro.old" "$ms_scro.old"
  ) || fail "mid-swap write_pending_rollback failed"
  install -m 600 "$ms_scro/gate/deploy/.env" "$ms_scro.old/gate/deploy/.env"
  mv "$ms_scro" "$ms_scro.rolled-back"
  [[ ! -e $ms_scro && -d $ms_scro.rolled-back && -d $ms_scro.old ]] || fail "mid-swap fixture setup invalid"
  : >"$ms_log"
  rc=0
  out=$(
    env -i PATH="$PATH" HOME="$HOME" \
      TEST_REAL_KIT="$kit" TEST_SCRO="$ms_scro" TEST_ROLLED="$ms_scro.rolled-back" \
      TEST_PENDING="$ms_pending" TEST_NOTICE="$ms_notice" TEST_RECEIPT="$ms_receipt" \
      TEST_GATES_DIR="$ms_dir/gates" TEST_CASE_DIR="$ms_dir" TEST_PROXY_DIR="$ms_proxy" \
      TEST_LOG="$ms_log" \
      bash "$ms_scro.rolled-back/gate/deploy/host/scro-host" --finish "" "$ms_scro" 2>&1
  ) || rc=$?
  [[ $rc -ne 0 ]] || fail "mid-swap fresh-process --finish unexpectedly succeeded: $out"
  [[ $out == *"state.json is at version 5"* &&
     $out == *"rollback aborted after stopping proxy because state.json is incompatible with the previous tree; restored v0.9.2"* ]] ||
    fail "unexpected mid-swap fresh-process --finish output: $out"
  ! grep -q "up-downgraded-proxy" "$ms_log" ||
    fail "downgraded proxy started after mid-swap resume: $(cat "$ms_log")"
  grep -qx "up-restored-proxy:v0.9.2" "$ms_log" ||
    fail "compatible proxy not restored after mid-swap resume: $(cat "$ms_log")"
  [[ $(tree_version "$ms_scro") == v0.9.2 && ! -e $ms_pending ]] ||
    fail "mid-swap resume did not restore v0.9.2 and clear pending-rollback.json"
  echo "ok: mid-swap interruption resumes via WAL, catches v5 state.json, restores v0.9.2, and clears WAL"

  # Conditional-context swap failure check: failed first mv must return non-zero immediately
  # without executing the second mv or nesting pre_old inside $SCRO (even with set -e suppressed).
  local mv_dir=$fixture/mv-fail mv_scro=$fixture/mv-fail/scro mv_log=$fixture/mv-fail/events.log
  mkdir -p "$mv_scro/gate/deploy" "$mv_scro.old/gate/deploy"
  printf 'SCRO_HOST_NETWORK=public\n' >"$mv_scro/gate/deploy/.env"
  : >"$mv_log"
  rc=0
  (
    SCRO=$mv_scro
    DEPLOY=$mv_scro/gate/deploy
    SCRO_ROLLBACK_FROM=$mv_scro.rolled-back
    SCRO_ROLLBACK_PRE_SWAP_OLD=$mv_scro.old
    SCRO_ROLLBACK_TARGET_IMAGES=""
    mv() {
      echo "mv:$1->$2" >>"$mv_log"
      return 1
    }
    advance_pending_rollback_swap
  ) || rc=$?
  [[ $rc -ne 0 ]] || fail "advance_pending_rollback_swap unexpectedly succeeded when first mv failed"
  [[ $(wc -l <"$mv_log") -eq 1 && $(cat "$mv_log") == "mv:$mv_scro->$mv_scro.rolled-back" &&
     -d $mv_scro && -d $mv_scro.old && ! -e $mv_scro/scro.old ]] ||
    fail "first mv failure fell through into second mv: $(cat "$mv_log")"
  echo "ok: failed first mv returns non-zero without running second mv or nesting directories"

  # Pre-retag interruption check: WAL target_images tags and deploy overlay/versions.json are
  # replayed idempotently on fresh-process --finish, and parked secrets/overlay are removed.
  local rt_dir=$fixture/retag-replay rt_scro=$fixture/retag-replay/scro rt_proxy=$fixture/retag-replay/proxy-data rt_log=$fixture/retag-replay/events.log
  local rt_pending=$fixture/retag-replay/run/pending-rollback.json rt_notice=$fixture/retag-replay/run/upgrade-notice rt_receipt=$fixture/retag-replay/run/staged-self-upgrade.json
  mkdir -p "$rt_scro/gate/deploy/host" "$rt_scro.old/gate/deploy" "$rt_proxy" "$rt_dir/run" "$rt_dir/gates"
  printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$rt_scro/gate/deploy/release.json"
  printf 'services: {}\n' >"$rt_scro/gate/deploy/compose.yml"
  printf 'SCRO_HOST_NETWORK=public\n' >"$rt_scro/gate/deploy/.env"
  printf 'services: {}\n' >"$rt_scro/gate/deploy/compose.local.yml"
  printf '{"pinned": true}\n' >"$rt_scro/gate/deploy/versions.json"
  printf 'SCRO_PROXY_GATES=none\n' >"$rt_scro/gate/deploy/proxy-gate.env.example"
  printf '#!/usr/bin/env python3\n' >"$rt_scro/gate/deploy/host/upgrade-notice.py"
  printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$rt_scro.old/gate/deploy/release.json"
  printf 'services: {}\n' >"$rt_scro.old/gate/deploy/compose.yml"
  printf 'services: {stale: true}\n' >"$rt_scro.old/gate/deploy/compose.local.yml"
  printf '{"pinned": false}\n' >"$rt_scro.old/gate/deploy/versions.json"
  printf 'SCRO_PROXY_GATES=none\n' >"$rt_scro.old/gate/deploy/proxy-gate.env.example"
  printf '{"version": 4}\n' >"$rt_proxy/state.json"
  printf '{"receipt": true}\n' >"$rt_receipt"
  cat >"$rt_scro/gate/deploy/host/scro-host" <<'RTWRAP'
#!/usr/bin/env bash
set -euo pipefail
source "$TEST_REAL_KIT"
SCRO=$TEST_SCRO
DEPLOY=$SCRO/gate/deploy
HOST=$DEPLOY/host
KIT=$TEST_ROLLED/gate/deploy/host
PENDING_ROLLBACK=$TEST_PENDING
SELF_UPGRADE_NOTICE=$TEST_NOTICE
SELF_UPGRADE_RECEIPT=$TEST_RECEIPT
GATES_DIR=$TEST_GATES_DIR
GATES_FILE=$GATES_DIR/proxy-gate.env
IMAGES=$TEST_CASE_DIR/run/images
require_root() { return 0; }
lock_host_transition() { return 0; }
r21_tree() { return 1; }
proxy_data_dir_strict() { printf '%s\n' "$TEST_PROXY_DIR"; }
service_needs_recreate() { echo "its image changed"; return 0; }
write_planned_restart() { echo "planned-restart:$1" >>"$TEST_LOG"; }
setup_audit() { echo "setup-audit" >>"$TEST_LOG"; }
record_images() { echo "record-images:$(tree_version "$1")" >>"$TEST_LOG"; }
record_proxy_version() { echo "record-proxy-version" >>"$TEST_LOG"; }
backend_ready() { echo "backend-ready:$1" >>"$TEST_LOG"; }
restore_agent_route() { echo "restore-agent-route:$1:$2" >>"$TEST_LOG"; }
start_caddy() { echo "start-caddy" >>"$TEST_LOG"; }
wait_for_unlock() { echo "wait-for-unlock" >>"$TEST_LOG"; }
finish_images() { echo "finish-images:ok" >>"$TEST_LOG"; return 0; }
cmd_status() { return 0; }
compose() {
  local tree_ver
  tree_ver=$(tree_version "$SCRO")
  case "$*" in
    "ps -q proxy") echo "cid-proxy" ;;
    "ps -q gate") echo "cid-gate" ;;
    "stop gate") echo "stop-gate:$tree_ver" >>"$TEST_LOG" ;;
    "stop proxy") echo "stop-proxy:$tree_ver" >>"$TEST_LOG" ;;
    "config --format json") printf '{"services":{"proxy":{"image":"scro-proxy:local"},"gate":{"image":"scro-gate:local"}}}\n' ;;
    "up -d --no-build --force-recreate --no-deps proxy") echo "up-target-proxy:$tree_ver" >>"$TEST_LOG" ;;
    "up -d --no-build --no-deps gate") echo "up-target-gate:$tree_ver" >>"$TEST_LOG" ;;
    *) echo "compose:$*:$tree_ver" >>"$TEST_LOG" ;;
  esac
}
docker() {
  case "$1 $2" in
    "tag "*) echo "docker-tag:$2=$3" >>"$TEST_LOG" ;;
    "image inspect")
      case "${5:-}" in
        scro-proxy:local) echo "sha256:compatproxy" ;;
        scro-gate:local) echo "sha256:compatgate" ;;
        *) echo "sha256:unknown" ;;
      esac
      ;;
    *) return 0 ;;
  esac
}
if [[ ${1:-} == upgrade ]]; then shift; fi
cmd_upgrade "$@"
RTWRAP
  chmod +x "$rt_scro/gate/deploy/host/scro-host"
  (
    PENDING_ROLLBACK=$rt_pending
    write_pending_rollback "$rt_scro.rolled-back" \
      $'scro-proxy:local sha256:compatproxy\nscro-gate:local sha256:compatgate' \
      "$rt_scro" "$rt_scro.old" "$rt_scro.old" \
      $'scro-proxy:local sha256:targetproxy\nscro-gate:local sha256:targetgate' \
      "swapping"
  ) || fail "retag-replay write_pending_rollback failed"
  : >"$rt_log"
  rc=0
  out=$(
    env -i PATH="$PATH" HOME="$HOME" \
      TEST_REAL_KIT="$kit" TEST_SCRO="$rt_scro" TEST_ROLLED="$rt_scro.rolled-back" \
      TEST_PENDING="$rt_pending" TEST_NOTICE="$rt_notice" TEST_RECEIPT="$rt_receipt" \
      TEST_GATES_DIR="$rt_dir/gates" TEST_CASE_DIR="$rt_dir" TEST_PROXY_DIR="$rt_proxy" \
      TEST_LOG="$rt_log" \
      bash "$rt_scro/gate/deploy/host/scro-host" --finish "" "$rt_scro" 2>&1
  ) || rc=$?
  [[ $rc -eq 0 ]] || fail "retag-replay fresh-process --finish failed: rc=$rc out=$out"
  grep -qx "docker-tag:sha256:targetproxy=scro-proxy:local" "$rt_log" ||
    fail "target proxy tag was not replayed: $(cat "$rt_log")"
  grep -qx "docker-tag:sha256:targetgate=scro-gate:local" "$rt_log" ||
    fail "target gate tag was not replayed: $(cat "$rt_log")"
  grep -qx "record-images:v0.9.1" "$rt_log" ||
    fail "record_images was not replayed on target tree: $(cat "$rt_log")"
  [[ $(tree_version "$rt_scro") == v0.9.1 && -f $rt_scro/gate/deploy/.env &&
     $(cat "$rt_scro/gate/deploy/compose.local.yml") == "services: {}" &&
     $(cat "$rt_scro/gate/deploy/versions.json") == '{"pinned": true}' &&
     ! -e $rt_scro.rolled-back/gate/deploy/.env && ! -e $rt_scro.rolled-back/gate/deploy/compose.local.yml &&
     ! -e $rt_receipt && ! -e $rt_pending ]] ||
    fail "retag-replay left stale configs, inconsistent files, or parked secrets"
  echo "ok: pre-retag interruption replays target_images, configs, and cleanup on --finish"

  # R21 stop check: --rollback to a tree from before R21 stops R21 just before the first mv. A run cut
  # short before that mv is resumed by --finish, which must stop R21 first, and swap nothing when the
  # stop fails. A resume after the first mv must not stop it again.
  (
    local rs_dir=$fixture/r21-stop rs_scro=$fixture/r21-stop/scro rs_log=$fixture/r21-stop/events.log rs_stop_rc=0
    local rs_marker=gate/deploy/admission-fence/compose.r21.yml
    rs_tree() {
      mkdir -p "$1/gate/deploy"
      printf '{"version": "%s"}\n' "$2" >"$1/gate/deploy/release.json"
      printf 'SCRO_HOST_NETWORK=public\n' >"$1/gate/deploy/.env"
      if [[ $3 == r21 ]]; then
        mkdir -p "$1/gate/deploy/admission-fence"
        printf 'services: {}\n' >"$1/$rs_marker"
      fi
    }
    rs_reset() {
      rm -rf "$rs_dir"
      mkdir -p "$rs_dir"
      rs_tree "$rs_scro" v0.9.2 r21
      rs_tree "$rs_scro.old" v0.9.1 "$1"
      : >"$rs_log"
    }
    SCRO=$rs_scro
    DEPLOY=$SCRO/gate/deploy
    KIT=$SCRO/gate/deploy/host
    SELF_UPGRADE_RECEIPT=$rs_dir/receipt.json
    SCRO_ROLLBACK_FROM=$SCRO.rolled-back
    SCRO_ROLLBACK_PRE_SWAP_OLD=$SCRO.old
    SCRO_ROLLBACK_TARGET_IMAGES=""
    r21_tree() { [[ -f ${1:-$DEPLOY}/admission-fence/compose.r21.yml ]]; }
    sync_deploy_configs() { return 0; }
    record_images() { return 0; }
    r21_stop_for_rollback() {
      echo "r21-stop:$(tree_version "$SCRO")" >>"$rs_log"
      return "$rs_stop_rc"
    }

    rs_reset pre-r21
    rs_stop_rc=1
    ! advance_pending_rollback_swap || fail "a failed R21 stop did not fail the resumed rollback"
    [[ $(tree_version "$SCRO") == v0.9.2 && -d $SCRO.old && ! -e $SCRO.rolled-back ]] ||
      fail "a failed R21 stop still swapped the trees"
    rs_stop_rc=0
    advance_pending_rollback_swap || fail "the resumed rollback failed after R21 stopped"
    [[ $(cat "$rs_log") == $'r21-stop:v0.9.2\nr21-stop:v0.9.2' ]] ||
      fail "the resumed rollback did not stop R21 before the swap: $(cat "$rs_log")"
    [[ $(tree_version "$SCRO") == v0.9.1 && $(tree_version "$SCRO.rolled-back") == v0.9.2 ]] ||
      fail "the resumed rollback did not swap the trees"

    rs_reset pre-r21
    mv "$SCRO" "$SCRO.rolled-back"
    advance_pending_rollback_swap || fail "the rollback did not resume between the two mvs"
    [[ ! -s $rs_log && $(tree_version "$SCRO") == v0.9.1 ]] || fail "a resume after the first mv stopped R21 again"

    rs_reset r21
    advance_pending_rollback_swap || fail "the rollback between two R21 trees did not resume"
    [[ ! -s $rs_log && $(tree_version "$SCRO") == v0.9.1 ]] || fail "a rollback between two R21 trees stopped R21"
  ) || fail "resumed R21 rollback control failed"
  (
    # Each step of the real stop must end it, also where the caller turned set -e off.
    local st_log=$fixture/r21-stop/steps.log st_fail=""
    CADDY_UNIT=$fixture/r21-stop/no-caddy
    r21_stop_ingress() { echo ingress >>"$st_log"; [[ $st_fail != ingress ]]; }
    compose() { echo "compose $1" >>"$st_log"; [[ $st_fail != "compose $1" ]]; }
    r21_reconcile_web_firewall() { echo firewall >>"$st_log"; [[ $st_fail != firewall ]]; }
    r21_remove_policy() { echo policy >>"$st_log"; [[ $st_fail != policy ]]; }
    for st_fail in ingress "compose stop" "compose ps" firewall policy; do
      : >"$st_log"
      ! r21_stop_for_rollback || fail "the R21 stop passed although $st_fail failed"
      [[ $(tail -n 1 "$st_log") == "$st_fail" ]] || fail "the R21 stop went on after $st_fail failed: $(cat "$st_log")"
    done
    st_fail=""
    r21_stop_for_rollback || fail "the R21 stop failed with every step passing"
  ) || fail "R21 stop step control failed"
  echo "ok: a rollback resumed by --finish stops R21 before the swap, once, and swaps nothing when that fails"

  # Aborting-phase resume check: if rollback_abort_restore failed mid-way, --finish must resume
  # aborting and restore v0.9.2 without ever re-swapping or starting v0.9.1.
  local ab_dir=$fixture/abort-resume ab_scro=$fixture/abort-resume/scro ab_proxy=$fixture/abort-resume/proxy-data ab_log=$fixture/abort-resume/events.log
  local ab_pending=$fixture/abort-resume/run/pending-rollback.json ab_notice=$fixture/abort-resume/run/upgrade-notice ab_receipt=$fixture/abort-resume/run/staged-self-upgrade.json
  mkdir -p "$ab_scro/gate/deploy" "$ab_scro.rolled-back/gate/deploy/host" "$ab_proxy" "$ab_dir/run" "$ab_dir/gates"
  printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$ab_scro/gate/deploy/release.json"
  printf 'services: {}\n' >"$ab_scro/gate/deploy/compose.yml"
  printf 'SCRO_HOST_NETWORK=public\n' >"$ab_scro/gate/deploy/.env"
  printf 'SCRO_PROXY_GATES=none\n' >"$ab_scro/gate/deploy/proxy-gate.env.example"
  printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$ab_scro.rolled-back/gate/deploy/release.json"
  printf 'services: {}\n' >"$ab_scro.rolled-back/gate/deploy/compose.yml"
  printf 'SCRO_PROXY_GATES=none\n' >"$ab_scro.rolled-back/gate/deploy/proxy-gate.env.example"
  printf '{"version": 5}\n' >"$ab_proxy/state.json"
  cat >"$ab_scro.rolled-back/gate/deploy/host/scro-host" <<'ABWRAP'
#!/usr/bin/env bash
set -euo pipefail
source "$TEST_REAL_KIT"
SCRO=$TEST_SCRO
DEPLOY=$SCRO/gate/deploy
HOST=$DEPLOY/host
KIT=$TEST_ROLLED/gate/deploy/host
PENDING_ROLLBACK=$TEST_PENDING
SELF_UPGRADE_NOTICE=$TEST_NOTICE
SELF_UPGRADE_RECEIPT=$TEST_RECEIPT
GATES_DIR=$TEST_GATES_DIR
GATES_FILE=$GATES_DIR/proxy-gate.env
IMAGES=$TEST_CASE_DIR/run/images
require_root() { return 0; }
lock_host_transition() { return 0; }
r21_tree() { return 1; }
record_images() { echo "record-images:$(tree_version "$1")" >>"$TEST_LOG"; }
record_proxy_version() { echo "record-proxy-version" >>"$TEST_LOG"; }
setup_audit() { echo "setup-audit" >>"$TEST_LOG"; }
backend_ready() { echo "backend-ready:$1" >>"$TEST_LOG"; }
start_caddy() { echo "start-caddy" >>"$TEST_LOG"; }
write_planned_restart() { echo "planned-restart:$1" >>"$TEST_LOG"; }
finish_images() { echo "finish-images:should-not-run" >>"$TEST_LOG"; return 1; }
compose() {
  local tree_ver
  tree_ver=$(tree_version "$SCRO")
  case "$*" in
    "config --format json") printf '{"services":{"proxy":{"image":"scro-proxy:local"},"gate":{"image":"scro-gate:local"}}}\n' ;;
    "up -d --no-build --force-recreate --no-deps proxy") echo "up-downgraded-proxy:$tree_ver" >>"$TEST_LOG" ;;
    "up -d --no-build --no-deps proxy") echo "up-restored-proxy:$tree_ver" >>"$TEST_LOG" ;;
    "up -d --no-build --no-deps gate") echo "up-restored-gate:$tree_ver" >>"$TEST_LOG" ;;
    *) echo "compose:$*:$tree_ver" >>"$TEST_LOG" ;;
  esac
}
docker() {
  case "$1 $2" in
    "tag "*) echo "docker-tag:$2=$3" >>"$TEST_LOG" ;;
    "image inspect")
      case "${5:-}" in
        scro-proxy:local) echo "sha256:compatproxy" ;;
        scro-gate:local) echo "sha256:compatgate" ;;
        *) echo "sha256:compatproxy" ;;
      esac
      ;;
    *) return 0 ;;
  esac
}
if [[ ${1:-} == upgrade ]]; then shift; fi
cmd_upgrade "$@"
ABWRAP
  chmod +x "$ab_scro.rolled-back/gate/deploy/host/scro-host"
  (
    PENDING_ROLLBACK=$ab_pending
    write_pending_rollback "$ab_scro.rolled-back" \
      $'scro-proxy:local sha256:compatproxy\nscro-gate:local sha256:compatgate' \
      "$ab_scro" "$ab_scro" "$ab_scro.old" \
      $'scro-proxy:local sha256:targetproxy\nscro-gate:local sha256:targetgate' \
      "aborting" "4"
  ) || fail "abort-resume write_pending_rollback failed"
  : >"$ab_log"
  rc=0
  out=$(
    env -i PATH="$PATH" HOME="$HOME" \
      TEST_REAL_KIT="$kit" TEST_SCRO="$ab_scro" TEST_ROLLED="$ab_scro.rolled-back" \
      TEST_PENDING="$ab_pending" TEST_NOTICE="$ab_notice" TEST_RECEIPT="$ab_receipt" \
      TEST_GATES_DIR="$ab_dir/gates" TEST_CASE_DIR="$ab_dir" TEST_PROXY_DIR="$ab_proxy" \
      TEST_LOG="$ab_log" \
      bash "$ab_scro.rolled-back/gate/deploy/host/scro-host" --finish "" "$ab_scro" 2>&1
  ) || rc=$?
  [[ $rc -ne 0 && $out == *"restored v0.9.2"* ]] ||
    fail "abort-resume fresh-process --finish did not restore v0.9.2: rc=$rc out=$out"
  ! grep -q "finish-images" "$ab_log" || fail "abort-resume re-entered finish_images: $(cat "$ab_log")"
  ! grep -q "up-downgraded-proxy" "$ab_log" || fail "abort-resume started downgraded proxy: $(cat "$ab_log")"
  grep -qx "docker-tag:sha256:compatproxy=scro-proxy:local" "$ab_log" ||
    fail "abort-resume did not restore compatible proxy tag: $(cat "$ab_log")"
  grep -qx "up-restored-proxy:v0.9.2" "$ab_log" ||
    fail "abort-resume did not restart compatible v0.9.2 proxy: $(cat "$ab_log")"
  [[ $(tree_version "$ab_scro") == v0.9.2 && ! -e $ab_pending ]] ||
    fail "abort-resume left wrong tree or stale pending-rollback.json"
  echo "ok: aborting-phase WAL resume restores compatible v0.9.2 without re-swapping"

  # Interrupted abort settings-preservation checks:
  # (a) mid-abort after mv $SCRO -> $old (-d $rolled, ! -e $SCRO, active settings only in $old)
  # (b) after mv $rolled -> $SCRO (! -e $rolled, -d $SCRO, active settings only in $old)
  # (c) injected install failure onto $DEPLOY/.env must fail without deleting $old/gate/deploy/.env
  local ac_case ac_dir ac_scro ac_proxy ac_log ac_pending ac_notice ac_receipt
  for ac_case in mid_abort post_mv_abort install_fail; do
    ac_dir=$fixture/abort-cfg-$ac_case
    ac_scro=$ac_dir/scro
    ac_proxy=$ac_dir/proxy-data
    ac_log=$ac_dir/events.log
    ac_pending=$ac_dir/run/pending-rollback.json
    ac_notice=$ac_dir/run/upgrade-notice
    ac_receipt=$ac_dir/run/staged-self-upgrade.json
    mkdir -p "$ac_scro.old/gate/deploy" "$ac_proxy" "$ac_dir/run" "$ac_dir/gates"
    printf 'SCRO_HOST_NETWORK=public\nACTIVE_CFG=yes\n' >"$ac_scro.old/gate/deploy/.env"
    printf 'services: {active: true}\n' >"$ac_scro.old/gate/deploy/compose.local.yml"
    printf '{"pinned": "active"}\n' >"$ac_scro.old/gate/deploy/versions.json"
    printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$ac_scro.old/gate/deploy/release.json"
    printf 'services: {}\n' >"$ac_scro.old/gate/deploy/compose.yml"
    if [[ $ac_case == mid_abort ]]; then
      mkdir -p "$ac_scro.rolled-back/gate/deploy/host"
      printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$ac_scro.rolled-back/gate/deploy/release.json"
      printf 'services: {}\n' >"$ac_scro.rolled-back/gate/deploy/compose.yml"
      printf 'SCRO_PROXY_GATES=none\n' >"$ac_scro.rolled-back/gate/deploy/proxy-gate.env.example"
    else
      mkdir -p "$ac_scro/gate/deploy/host"
      printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$ac_scro/gate/deploy/release.json"
      printf 'services: {}\n' >"$ac_scro/gate/deploy/compose.yml"
      printf 'SCRO_PROXY_GATES=none\n' >"$ac_scro/gate/deploy/proxy-gate.env.example"
    fi
    (
      PENDING_ROLLBACK=$ac_pending
      write_pending_rollback "$ac_scro.rolled-back" \
        $'scro-proxy:local sha256:compatproxy\nscro-gate:local sha256:compatgate' \
        "$ac_scro" "$ac_scro.old" "$ac_scro.old" "" "aborting" "4" "sha256:noticeimg"
    ) || fail "[$ac_case] write_pending_rollback failed"
    : >"$ac_notice"
    : >"$ac_log"
    rc=0
    out=$(
      unset SCRO_ROLLBACK_FROM SCRO_ROLLBACK_PHASE SCRO_ROLLBACK_PRE_SWAP_OLD \
        SCRO_ROLLBACK_SAVED_IMAGES SCRO_ROLLBACK_TARGET_IMAGES SCRO_ROLLBACK_TARGET_MAX_STATE \
        SCRO_ROLLBACK_NOTICE_IMAGE FINISH_PROXY_IMAGE FINISH_GATE_IMAGE
      AC_CASE=$ac_case
      SCRO=$ac_scro
      DEPLOY=$ac_scro/gate/deploy
      HOST=$DEPLOY/host
      KIT=$ac_scro.rolled-back/gate/deploy/host
      PENDING_ROLLBACK=$ac_pending
      SELF_UPGRADE_NOTICE=$ac_notice
      SELF_UPGRADE_RECEIPT=$ac_receipt
      GATES_DIR=$ac_dir/gates
      GATES_FILE=$GATES_DIR/proxy-gate.env
      IMAGES=$ac_dir/run/images
      require_root() { return 0; }
      lock_host_transition() { return 0; }
      r21_tree() { return 1; }
      setup_audit() { echo "setup-audit" >>"$ac_log"; }
      record_images() { echo "record-images:$(tree_version "$1")" >>"$ac_log"; }
      record_proxy_version() { echo "record-proxy-version" >>"$ac_log"; }
      backend_ready() { echo "backend-ready:$1" >>"$ac_log"; }
      write_planned_restart() { echo "planned-restart:$1" >>"$ac_log"; }
      start_caddy() { echo "start-caddy" >>"$ac_log"; }
      restore_agent_route() {
        [[ -s $DEPLOY/.env && $(cat "$DEPLOY/.env") == *$'ACTIVE_CFG=yes'* ]] ||
          fail "[$AC_CASE] restore_agent_route ran without restored deploy/.env"
        echo "restore-agent-route:$1:$2" >>"$ac_log"
      }
      if [[ $ac_case == install_fail ]]; then
        install() {
          if [[ $* == *"$DEPLOY/.env"* ]]; then
            return 1
          fi
          command install "$@"
        }
      fi
      compose() {
        local tree_ver
        tree_ver=$(tree_version "$SCRO")
        case "$*" in
          "config --format json") printf '{"services":{"proxy":{"image":"scro-proxy:local"},"gate":{"image":"scro-gate:local"}}}\n' ;;
          "up -d --no-build --no-deps proxy")
            [[ -s $DEPLOY/.env && $(cat "$DEPLOY/.env") == *$'ACTIVE_CFG=yes'* ]] ||
              fail "[$AC_CASE] compose up proxy ran without active deploy/.env"
            echo "up-restored-proxy:$tree_ver" >>"$ac_log"
            ;;
          "up -d --no-build --no-deps gate") echo "up-restored-gate:$tree_ver" >>"$ac_log" ;;
          *) echo "compose:$*:$tree_ver" >>"$ac_log" ;;
        esac
      }
      docker() {
        case "$1 $2" in
          "tag "*) echo "docker-tag:$2=$3" >>"$ac_log" ;;
          "image inspect")
            case "${5:-}" in
              scro-proxy:local) echo "sha256:compatproxy" ;;
              scro-gate:local) echo "sha256:compatgate" ;;
              *) echo "sha256:compatproxy" ;;
            esac
            ;;
          *) return 0 ;;
        esac
      }
      cmd_upgrade --finish "" "$ac_scro" 2>&1
    ) || rc=$?
    if [[ $ac_case == install_fail ]]; then
      [[ $rc -ne 0 && $out == *"could not restore deploy settings"* ]] ||
        fail "[install_fail] expected install failure refusal: rc=$rc out=$out"
      [[ -f $ac_scro.old/gate/deploy/.env && $(cat "$ac_scro.old/gate/deploy/.env") == *$'ACTIVE_CFG=yes'* ]] ||
        fail "[install_fail] deleted last copy of .env in \$old after install failure"
    else
      [[ $rc -ne 0 && $out == *"restored v0.9.2"* ]] ||
        fail "[$ac_case] fresh --finish did not restore v0.9.2: rc=$rc out=$out"
      [[ $(cat "$ac_scro/gate/deploy/.env") == *$'ACTIVE_CFG=yes'* &&
         $(cat "$ac_scro/gate/deploy/compose.local.yml") == "services: {active: true}" &&
         $(cat "$ac_scro/gate/deploy/versions.json") == '{"pinned": "active"}' &&
         ! -e $ac_scro.old/gate/deploy/.env && ! -e $ac_scro.old/gate/deploy/compose.local.yml ]] ||
        fail "[$ac_case] did not restore active configs before deleting \$old copy"
      grep -qx "restore-agent-route:sha256:compatproxy:sha256:compatgate" "$ac_log" ||
        fail "[$ac_case] fresh --finish without positional image arg skipped restore_agent_route: $(cat "$ac_log")"
      [[ ! -e $ac_notice && ! -e $ac_pending ]] ||
        fail "[$ac_case] notice marker or pending-rollback.json survived abort restore"
    fi
  done
  echo "ok: interrupted abort preserves and restores active settings and clears notice without positional arg"

  # Notice-cleanup retry check: fail compose up proxy during aborting, then run fresh --finish
  # with NO positional notice image arg and assert restore_agent_route runs and notice is removed.
  local nt_dir=$fixture/abort-notice nt_scro=$fixture/abort-notice/scro nt_log=$fixture/abort-notice/events.log
  local nt_pending=$fixture/abort-notice/run/pending-rollback.json nt_notice=$fixture/abort-notice/run/upgrade-notice nt_receipt=$fixture/abort-notice/run/staged-self-upgrade.json
  mkdir -p "$nt_scro/gate/deploy/host" "$nt_scro.rolled-back/gate/deploy/host" "$nt_dir/run" "$nt_dir/gates"
  printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$nt_scro/gate/deploy/release.json"
  printf 'services: {}\n' >"$nt_scro/gate/deploy/compose.yml"
  printf 'SCRO_HOST_NETWORK=public\n' >"$nt_scro/gate/deploy/.env"
  printf 'SCRO_PROXY_GATES=none\n' >"$nt_scro/gate/deploy/proxy-gate.env.example"
  printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$nt_scro.rolled-back/gate/deploy/release.json"
  printf 'services: {}\n' >"$nt_scro.rolled-back/gate/deploy/compose.yml"
  printf 'SCRO_PROXY_GATES=none\n' >"$nt_scro.rolled-back/gate/deploy/proxy-gate.env.example"
  (
    PENDING_ROLLBACK=$nt_pending
    write_pending_rollback "$nt_scro.rolled-back" \
      $'scro-proxy:local sha256:compatproxy\nscro-gate:local sha256:compatgate' \
      "$nt_scro" "$nt_scro.rolled-back" "$nt_scro.old" "" "aborting" "4" "sha256:notice-orig"
  ) || fail "notice-retry write_pending_rollback failed"
  : >"$nt_notice"
  : >"$nt_log"
  rc=0
  out=$(
    unset SCRO_ROLLBACK_FROM SCRO_ROLLBACK_PHASE SCRO_ROLLBACK_PRE_SWAP_OLD \
      SCRO_ROLLBACK_SAVED_IMAGES SCRO_ROLLBACK_TARGET_IMAGES SCRO_ROLLBACK_TARGET_MAX_STATE \
      SCRO_ROLLBACK_NOTICE_IMAGE FINISH_PROXY_IMAGE FINISH_GATE_IMAGE
    SCRO=$nt_scro DEPLOY=$nt_scro/gate/deploy HOST=$nt_scro/gate/deploy/host KIT=$nt_scro.rolled-back/gate/deploy/host
    PENDING_ROLLBACK=$nt_pending SELF_UPGRADE_NOTICE=$nt_notice SELF_UPGRADE_RECEIPT=$nt_receipt
    GATES_DIR=$nt_dir/gates GATES_FILE=$nt_dir/gates/proxy-gate.env IMAGES=$nt_dir/run/images
    require_root() { return 0; }
    lock_host_transition() { return 0; }
    r21_tree() { return 1; }
    setup_audit() { :; }
    record_images() { :; }
    record_proxy_version() { :; }
    backend_ready() { :; }
    write_planned_restart() { :; }
    start_caddy() { :; }
    restore_agent_route() { echo "restore-agent-route:$1:$2" >>"$nt_log"; }
    compose() {
      case "$*" in
        "config --format json") printf '{"services":{"proxy":{"image":"scro-proxy:local"},"gate":{"image":"scro-gate:local"}}}\n' ;;
        "up -d --no-build --no-deps proxy")
          if [[ ! -e $nt_dir/allow-up ]]; then return 1; fi
          echo "up-restored-proxy" >>"$nt_log"
          ;;
        *) : ;;
      esac
    }
    docker() {
      case "$1 $2" in
        "tag "*) : ;;
        "image inspect") echo "sha256:compatproxy" ;;
        *) return 0 ;;
      esac
    }
    cmd_upgrade --finish 2>&1
  ) || rc=$?
  [[ $rc -ne 0 && -e $nt_notice && -e $nt_pending ]] ||
    fail "first abort attempt should leave notice and WAL after proxy start failure: rc=$rc out=$out"
  : >"$nt_dir/allow-up"
  rc=0
  out=$(
    unset SCRO_ROLLBACK_FROM SCRO_ROLLBACK_PHASE SCRO_ROLLBACK_PRE_SWAP_OLD \
      SCRO_ROLLBACK_SAVED_IMAGES SCRO_ROLLBACK_TARGET_IMAGES SCRO_ROLLBACK_TARGET_MAX_STATE \
      SCRO_ROLLBACK_NOTICE_IMAGE FINISH_PROXY_IMAGE FINISH_GATE_IMAGE
    SCRO=$nt_scro DEPLOY=$nt_scro/gate/deploy HOST=$nt_scro/gate/deploy/host KIT=$nt_scro.rolled-back/gate/deploy/host
    PENDING_ROLLBACK=$nt_pending SELF_UPGRADE_NOTICE=$nt_notice SELF_UPGRADE_RECEIPT=$nt_receipt
    GATES_DIR=$nt_dir/gates GATES_FILE=$nt_dir/gates/proxy-gate.env IMAGES=$nt_dir/run/images
    require_root() { return 0; }
    lock_host_transition() { return 0; }
    r21_tree() { return 1; }
    setup_audit() { :; }
    record_images() { :; }
    record_proxy_version() { :; }
    backend_ready() { :; }
    write_planned_restart() { :; }
    start_caddy() { :; }
    restore_agent_route() { echo "restore-agent-route:$1:$2" >>"$nt_log"; }
    compose() {
      case "$*" in
        "config --format json") printf '{"services":{"proxy":{"image":"scro-proxy:local"},"gate":{"image":"scro-gate:local"}}}\n' ;;
        "up -d --no-build --no-deps proxy") echo "up-restored-proxy" >>"$nt_log" ;;
        *) : ;;
      esac
    }
    docker() {
      case "$1 $2" in
        "tag "*) : ;;
        "image inspect") echo "sha256:compatproxy" ;;
        *) return 0 ;;
      esac
    }
    cmd_upgrade --finish 2>&1
  ) || rc=$?
  grep -qx "restore-agent-route:sha256:compatproxy:sha256:compatproxy" "$nt_log" ||
    fail "retry --finish without positional notice arg skipped restore_agent_route: $(cat "$nt_log")"
  [[ ! -e $nt_notice && ! -e $nt_pending ]] ||
    fail "retry --finish left notice marker or WAL behind"
  echo "ok: aborting-phase retry without positional notice arg runs restore_agent_route and clears notice"

  # record_images install -d failure check: advance_pending_rollback_swap must fail nonzero and
  # stop --finish before setup_audit.
  local ri_dir=$fixture/record-images-fail ri_scro=$fixture/record-images-fail/scro ri_log=$fixture/record-images-fail/events.log
  mkdir -p "$ri_scro/gate/deploy" "$ri_scro.rolled-back/gate/deploy/host" "$ri_dir/run"
  printf 'blocker\n' >"$ri_dir/not-a-dir"
  printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$ri_scro/gate/deploy/release.json"
  printf 'services: {}\n' >"$ri_scro/gate/deploy/compose.yml"
  printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$ri_scro.rolled-back/gate/deploy/release.json"
  printf 'services: {}\n' >"$ri_scro.rolled-back/gate/deploy/compose.yml"
  (
    PENDING_ROLLBACK=$ri_dir/run/pending-rollback.json
    write_pending_rollback "$ri_scro.rolled-back" "" "$ri_scro" "$ri_scro" "$ri_scro.old" "" "swapping" "4"
  ) || fail "record-images-fail write_pending_rollback failed"
  : >"$ri_log"
  rc=0
  out=$(
    bash -s "$kit" "$ri_scro" "$ri_dir" <<'EOF' 2>&1
set -euo pipefail
source "$1"
SCRO=$2 DEPLOY=$2/gate/deploy HOST=$2/gate/deploy/host KIT=$2.rolled-back/gate/deploy/host
PENDING_ROLLBACK=$3/run/pending-rollback.json SELF_UPGRADE_RECEIPT=$3/run/staged-self-upgrade.json
IMAGES=$3/not-a-dir/images
RI_LOG=$3/events.log
require_root() { return 0; }
lock_host_transition() { return 0; }
build_inputs() { printf 'proxy scro-proxy:local\n'; }
docker() { echo "sha256:x"; }
setup_audit() { echo "setup-audit" >>"$RI_LOG"; }
cmd_upgrade --finish
EOF
  ) || rc=$?
  [[ $rc -ne 0 && ! -s $ri_log && $out == *"could not complete pending rollback tree swap"* ]] ||
    fail "record_images install -d failure did not stop --finish before setup_audit: rc=$rc out=$out log=$(cat "$ri_log")"
  echo "ok: record_images install -d failure returns nonzero before setup_audit"

  # KIT retention check: during a compatible rollback onto an older target lacking upgrade-notice.py,
  # apply_restart must keep KIT pointed at $SCRO_ROLLBACK_FROM/gate/deploy/host through restore_agent_route.
  local kr_dir=$fixture/kit-retain kr_scro=$fixture/kit-retain/scro kr_proxy=$fixture/kit-retain/proxy-data kr_log=$fixture/kit-retain/events.log
  mkdir -p "$kr_scro/gate/deploy/host" "$kr_scro.rolled-back/gate/deploy/host" "$kr_proxy" "$kr_dir/gates" "$kr_dir/run"
  printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$kr_scro/gate/deploy/release.json"
  printf 'services: {}\n' >"$kr_scro/gate/deploy/compose.yml"
  printf 'SCRO_HOST_NETWORK=public\n' >"$kr_scro/gate/deploy/.env"
  printf 'SCRO_PROXY_GATES=none\n' >"$kr_scro/gate/deploy/proxy-gate.env.example"
  # Deliberately omit upgrade-notice.py in $kr_scro; place it only in $kr_scro.rolled-back.
  printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$kr_scro.rolled-back/gate/deploy/release.json"
  printf 'services: {}\n' >"$kr_scro.rolled-back/gate/deploy/compose.yml"
  printf 'SCRO_PROXY_GATES=none\n' >"$kr_scro.rolled-back/gate/deploy/proxy-gate.env.example"
  cat >"$kr_scro.rolled-back/gate/deploy/host/upgrade-notice.py" <<'NPY'
import os, sys
with open(os.environ["TEST_NOTICE_LOG"], "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
NPY
  printf '{"version": 4}\n' >"$kr_proxy/state.json"
  : >"$kr_log"
  rc=0
  bash -s "$kit" "$kr_scro" "$kr_dir" "$kr_proxy" "$kr_log" <<'EOF' || rc=$?
set -euo pipefail
source "$1"
SCRO=$2 DEPLOY=$2/gate/deploy HOST=$2/gate/deploy/host KIT=$2/gate/deploy/host
GATES_DIR=$3/gates GATES_FILE=$3/gates/proxy-gate.env IMAGES=$3/run/images
PENDING_ROLLBACK=$3/run/pending-rollback.json
SCRO_ROLLBACK_FROM=$2.rolled-back SCRO_ROLLBACK_TARGET_MAX_STATE=4
FINISH_PROXY_IMAGE=sha256:targetproxy FINISH_GATE_IMAGE=sha256:targetgate
KR_PROXY=$4
export TEST_NOTICE_LOG=$5
r21_tree() { return 1; }
proxy_data_dir_strict() { printf '%s\n' "$KR_PROXY"; }
service_needs_recreate() { echo "its image changed"; return 0; }
write_planned_restart() { :; }
record_proxy_version() { :; }
backend_ready() { :; }
agent_route_ready() { return 0; }
start_caddy() { :; }
wait_for_unlock() { :; }
compose() {
  case "$*" in
    "ps -q proxy") echo "cid-proxy" ;;
    "ps -q gate") echo "cid-gate" ;;
    *) : ;;
  esac
}
docker() {
  case "$*" in
    *"cid-proxy") echo "sha256:targetproxy" ;;
    *"cid-gate") echo "sha256:targetgate" ;;
    *) return 0 ;;
  esac
}
apply_restart
EOF
  [[ $rc -eq 0 ]] || fail "KIT retention apply_restart failed: rc=$rc"
  grep -qx "finish cid-proxy" "$kr_log" ||
    fail "apply_restart did not keep KIT bound to rolled tree through restore_agent_route: $(cat "$kr_log")"
  echo "ok: apply_restart keeps KIT bound to retained newer tree through restore_agent_route"

  # Absent optional deploy config symmetry check: stale compose.local.yml and versions.json in
  # .old must NOT be resurrected across uninterrupted --rollback, pre-retag --finish, mid-swap
  # --finish, post-move --finish, or incompatible abort restoration.
  local sc_mode sc_dir sc_scro sc_proxy sc_log sc_pending sc_notice sc_receipt
  for sc_mode in direct pre_retag mid_swap post_move abort_restore; do
    sc_dir=$fixture/sync-cfg-$sc_mode
    sc_scro=$sc_dir/scro
    sc_proxy=$sc_dir/proxy-data
    sc_log=$sc_dir/events.log
    sc_pending=$sc_dir/run/pending-rollback.json
    sc_notice=$sc_dir/run/upgrade-notice
    sc_receipt=$sc_dir/run/staged-self-upgrade.json
    mkdir -p "$sc_scro/gate/deploy/host" "$sc_scro.old/gate/deploy" "$sc_proxy" "$sc_dir/run" "$sc_dir/gates"
    printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$sc_scro/gate/deploy/release.json"
    printf 'services: {}\n' >"$sc_scro/gate/deploy/compose.yml"
    printf 'SCRO_HOST_NETWORK=public\n' >"$sc_scro/gate/deploy/.env"
    printf 'SCRO_PROXY_GATES=none\n' >"$sc_scro/gate/deploy/proxy-gate.env.example"
    printf '#!/usr/bin/env python3\n' >"$sc_scro/gate/deploy/host/upgrade-notice.py"
    printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$sc_scro.old/gate/deploy/release.json"
    printf 'services: {}\n' >"$sc_scro.old/gate/deploy/compose.yml"
    printf 'services: {stale: true}\n' >"$sc_scro.old/gate/deploy/compose.local.yml"
    printf '{"stale": true}\n' >"$sc_scro.old/gate/deploy/versions.json"
    printf 'SCRO_PROXY_GATES=none\n' >"$sc_scro.old/gate/deploy/proxy-gate.env.example"
    printf '{"version": 4}\n' >"$sc_proxy/state.json"
    cat >"$sc_scro/gate/deploy/host/scro-host" <<'SCWRAP'
#!/usr/bin/env bash
set -euo pipefail
source "$TEST_REAL_KIT"
SCRO=$TEST_SCRO DEPLOY=$TEST_SCRO/gate/deploy HOST=$TEST_SCRO/gate/deploy/host KIT=$TEST_ROLLED/gate/deploy/host
PENDING_ROLLBACK=$TEST_PENDING SELF_UPGRADE_NOTICE=$TEST_NOTICE SELF_UPGRADE_RECEIPT=$TEST_RECEIPT
GATES_DIR=$TEST_GATES_DIR GATES_FILE=$TEST_GATES_DIR/proxy-gate.env IMAGES=$TEST_CASE_DIR/run/images
require_root() { return 0; }
lock_host_transition() { return 0; }
r21_tree() { return 1; }
proxy_data_dir_strict() { printf '%s\n' "$TEST_PROXY_DIR"; }
service_needs_recreate() { echo "its image changed"; return 0; }
write_planned_restart() { :; }
setup_audit() { :; }
record_proxy_version() { :; }
backend_ready() { :; }
restore_agent_route() { :; }
start_caddy() { :; }
wait_for_unlock() { :; }
build_inputs() { printf 'proxy scro-proxy:local\ngate scro-gate:local\n'; }
rollback_image() { printf '%s\n' "$3"; }
finish_images() { return 0; }
cmd_status() { return 0; }
compose() {
  case "$*" in
    "ps -q proxy") echo "cid-proxy" ;;
    "ps -q gate") echo "cid-gate" ;;
    "stop proxy")
      if [[ $TEST_MODE == abort_restore ]]; then
        printf '{"version": 5}\n' >"$TEST_PROXY_DIR/state.json"
      fi
      ;;
    "config --format json") printf '{"services":{"proxy":{"image":"scro-proxy:local"},"gate":{"image":"scro-gate:local"}}}\n' ;;
    *) : ;;
  esac
}
docker() {
  case "$1 $2" in
    "inspect -f") echo "sha256:compatproxy" ;;
    "image inspect") echo "sha256:compatproxy" ;;
    *) return 0 ;;
  esac
}
if [[ ${1:-} == upgrade ]]; then shift; fi
cmd_upgrade "$@"
SCWRAP
    chmod +x "$sc_scro/gate/deploy/host/scro-host"
    local sc_runner=$sc_scro/gate/deploy/host/scro-host sc_arg=--rollback
    case $sc_mode in
      direct|abort_restore)
        ;;
      pre_retag)
        (
          DEPLOY=$sc_scro/gate/deploy PENDING_ROLLBACK=$sc_pending
          write_pending_rollback "$sc_scro.rolled-back" "" "$sc_scro" "$sc_scro.old" "$sc_scro.old" "" "swapping" "" "sha256:compatproxy"
        ) || fail "[$sc_mode] write_pending_rollback failed"
        sc_arg=--finish
        ;;
      mid_swap)
        (
          DEPLOY=$sc_scro/gate/deploy PENDING_ROLLBACK=$sc_pending
          write_pending_rollback "$sc_scro.rolled-back" "" "$sc_scro" "$sc_scro.old" "$sc_scro.old" "" "swapping" "" "sha256:compatproxy"
        ) || fail "[$sc_mode] write_pending_rollback failed"
        install -m 600 "$sc_scro/gate/deploy/.env" "$sc_scro.old/gate/deploy/.env"
        mv "$sc_scro" "$sc_scro.rolled-back"
        sc_runner=$sc_scro.rolled-back/gate/deploy/host/scro-host
        sc_arg=--finish
        ;;
      post_move)
        (
          DEPLOY=$sc_scro/gate/deploy PENDING_ROLLBACK=$sc_pending
          write_pending_rollback "$sc_scro.rolled-back" "" "$sc_scro" "$sc_scro.old" "$sc_scro.old" "" "swapping" "" "sha256:compatproxy"
        ) || fail "[$sc_mode] write_pending_rollback failed"
        install -m 600 "$sc_scro/gate/deploy/.env" "$sc_scro.old/gate/deploy/.env"
        mv "$sc_scro" "$sc_scro.rolled-back"
        mv "$sc_scro.old" "$sc_scro"
        sc_runner=$sc_scro.rolled-back/gate/deploy/host/scro-host
        sc_arg=--finish
        ;;
    esac
    rc=0
    out=$(
      env -i PATH="$PATH" HOME="$HOME" \
        TEST_REAL_KIT="$kit" TEST_SCRO="$sc_scro" TEST_ROLLED="$sc_scro.rolled-back" \
        TEST_PENDING="$sc_pending" TEST_NOTICE="$sc_notice" TEST_RECEIPT="$sc_receipt" \
        TEST_GATES_DIR="$sc_dir/gates" TEST_CASE_DIR="$sc_dir" TEST_PROXY_DIR="$sc_proxy" \
        TEST_LOG="$sc_log" TEST_MODE="$sc_mode" \
        bash "$sc_runner" "$sc_arg" "" "$sc_scro" 2>&1
    ) || rc=$?
    if [[ $sc_mode == abort_restore ]]; then
      [[ $rc -ne 0 && $out == *"restored v0.9.2"* ]] || fail "[$sc_mode] did not abort-restore: rc=$rc out=$out"
    else
      [[ $rc -eq 0 ]] || fail "[$sc_mode] failed: rc=$rc out=$out"
    fi
    [[ -f $sc_scro/gate/deploy/.env && ! -e $sc_scro/gate/deploy/compose.local.yml && ! -e $sc_scro/gate/deploy/versions.json ]] ||
      fail "[$sc_mode] resurrected stale compose.local.yml or versions.json"
  done
  echo "ok: absent optional deploy configs stay absent across direct, pre-retag, mid-swap, post-move, and abort paths"

  # First-iteration record_images write failure check: must fail nonzero, preserve prior $IMAGES
  # untouched, and stop --finish before setup_audit.
  local rw_dir=$fixture/rec-write-fail rw_scro=$fixture/rec-write-fail/scro rw_log=$fixture/rec-write-fail/events.log
  mkdir -p "$rw_scro/gate/deploy" "$rw_scro.rolled-back/gate/deploy/host" "$rw_dir/run"
  printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$rw_scro/gate/deploy/release.json"
  printf 'services: {}\n' >"$rw_scro/gate/deploy/compose.yml"
  printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$rw_scro.rolled-back/gate/deploy/release.json"
  printf 'services: {}\n' >"$rw_scro.rolled-back/gate/deploy/compose.yml"
  printf 'original-images\n' >"$rw_dir/run/images"
  (
    DEPLOY=$rw_scro/gate/deploy PENDING_ROLLBACK=$rw_dir/run/pending-rollback.json
    write_pending_rollback "$rw_scro.rolled-back" "" "$rw_scro" "$rw_scro" "$rw_scro.old" "" "swapping" "4"
  ) || fail "rec-write-fail write_pending_rollback failed"
  : >"$rw_log"
  rc=0
  out=$(
    bash -s "$kit" "$rw_scro" "$rw_dir" <<'EOF' 2>&1
set -euo pipefail
source "$1"
SCRO=$2 DEPLOY=$2/gate/deploy HOST=$2/gate/deploy/host KIT=$2.rolled-back/gate/deploy/host
PENDING_ROLLBACK=$3/run/pending-rollback.json SELF_UPGRADE_RECEIPT=$3/run/staged-self-upgrade.json
IMAGES=$3/run/images
RW_LOG=$3/events.log
require_root() { return 0; }
lock_host_transition() { return 0; }
build_inputs() { printf 'proxy scro-proxy:local h1\ngate scro-gate:local h2\n'; }
docker() { echo "sha256:x"; }
setup_audit() { echo "setup-audit" >>"$RW_LOG"; }
finish_images() { echo "finish-images" >>"$RW_LOG"; return 0; }
printf_calls=0
printf() {
  if [[ $1 == "%s %s %s %s\n" ]]; then
    printf_calls=$((printf_calls + 1))
    if (( printf_calls == 1 )); then
      return 1
    fi
  fi
  builtin printf "$@"
}
cmd_upgrade --finish
EOF
  ) || rc=$?
  [[ $rc -ne 0 && ! -s $rw_log && $(cat "$rw_dir/run/images") == "original-images" ]] ||
    fail "first-iteration record_images failure did not abort atomically: rc=$rc out=$out images=$(cat "$rw_dir/run/images") log=$(cat "$rw_log")"
  echo "ok: first-iteration record_images write failure fails nonzero and leaves prior images file untouched"

  # Fresh pre-retag --finish without positional image arg must pass saved SCRO_ROLLBACK_NOTICE_IMAGE
  # (not the older target proxy image) to upgrade-notice.py start.
  local ni_dir=$fixture/notice-img ni_scro=$fixture/notice-img/scro ni_proxy=$fixture/notice-img/proxy-data ni_log=$fixture/notice-img/events.log
  mkdir -p "$ni_scro/gate/deploy/host" "$ni_scro.old/gate/deploy" "$ni_proxy" "$ni_dir/run" "$ni_dir/gates"
  printf '{"version": "v0.9.2", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 5, "proxyBaseStateVersion": 4}\n' >"$ni_scro/gate/deploy/release.json"
  printf 'services: {}\n' >"$ni_scro/gate/deploy/compose.yml"
  printf 'SCRO_HOST_NETWORK=public\n' >"$ni_scro/gate/deploy/.env"
  printf 'SCRO_PROXY_GATES=none\n' >"$ni_scro/gate/deploy/proxy-gate.env.example"
  printf '{"version": "v0.9.1", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' >"$ni_scro.old/gate/deploy/release.json"
  printf 'services: {}\n' >"$ni_scro.old/gate/deploy/compose.yml"
  printf 'SCRO_PROXY_GATES=none\n' >"$ni_scro.old/gate/deploy/proxy-gate.env.example"
  printf '{"version": 4}\n' >"$ni_proxy/state.json"
  cat >"$ni_scro/gate/deploy/host/upgrade-notice.py" <<'NIPY'
import os, sys
with open(os.environ["NI_LOG"], "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
if sys.argv[1] == "start" and sys.argv[4] != "sha256:saved-notice-img":
    sys.exit(f"rejected target/wrong notice image: {sys.argv[4]}")
NIPY
  (
    DEPLOY=$ni_scro/gate/deploy PENDING_ROLLBACK=$ni_dir/run/pending-rollback.json
    write_pending_rollback "$ni_scro.rolled-back" "" "$ni_scro" "$ni_scro.old" "$ni_scro.old" "" "swapping" "" "sha256:saved-notice-img"
  ) || fail "notice-img write_pending_rollback failed"
  : >"$ni_log"
  rc=0
  out=$(
    bash -s "$kit" "$ni_scro" "$ni_dir" "$ni_proxy" "$ni_log" <<'EOF' 2>&1
set -euo pipefail
source "$1"
SCRO=$2 DEPLOY=$2/gate/deploy HOST=$2/gate/deploy/host KIT=$2.rolled-back/gate/deploy/host
PENDING_ROLLBACK=$3/run/pending-rollback.json SELF_UPGRADE_NOTICE=$3/run/upgrade-notice
SELF_UPGRADE_RECEIPT=$3/run/staged-self-upgrade.json
GATES_DIR=$3/gates GATES_FILE=$3/gates/proxy-gate.env IMAGES=$3/run/images
NI_PROXY=$4
export NI_LOG=$5
require_root() { return 0; }
lock_host_transition() { return 0; }
r21_tree() { return 1; }
proxy_data_dir_strict() { printf '%s\n' "$NI_PROXY"; }
setup_audit() { :; }
record_images() { :; }
record_proxy_version() { :; }
service_needs_recreate() { echo "its image changed"; return 0; }
write_planned_restart() { :; }
backend_ready() { :; }
agent_route_ready() { return 0; }
start_caddy() { :; }
wait_for_unlock() { :; }
finish_images() { return 0; }
cmd_status() { return 0; }
compose() {
  case "$*" in
    "ps -q proxy") echo "cid-proxy" ;;
    "ps -q gate") echo "cid-gate" ;;
    "config --format json") printf '{"services":{"proxy":{"image":"scro-proxy:local"},"gate":{"image":"scro-gate:local"}}}\n' ;;
    *) : ;;
  esac
}
docker() {
  case "$*" in
    *"scro-proxy:local"*) echo "sha256:targetproxy" ;;
    *"scro-gate:local"*) echo "sha256:targetgate" ;;
    *"cid-proxy"*) echo "sha256:targetproxy" ;;
    *"cid-gate"*) echo "sha256:targetgate" ;;
    *) return 0 ;;
  esac
}
cmd_upgrade --finish
EOF
  ) || rc=$?
  [[ $rc -eq 0 ]] || fail "fresh pre-retag --finish without positional notice arg failed: rc=$rc out=$out"
  grep -q "^start cid-proxy v0.9.1 sha256:saved-notice-img " "$ni_log" ||
    fail "upgrade-notice.py start did not receive saved notice image: $(cat "$ni_log")"
  echo "ok: fresh pre-retag --finish without positional arg passes saved SCRO_ROLLBACK_NOTICE_IMAGE to notice start"

  # record_images safety checks: (a) directory at $IMAGES fails cleanly without moving temp file
  # into it; (b) failed or empty docker image inspect fails cleanly and preserves prior $IMAGES.
  local rd_dir=$fixture/rec-dir-target
  mkdir -p "$rd_dir/run/images"
  rc=0
  bash -s "$kit" "$rd_dir" <<'EOF' || rc=$?
set -euo pipefail
source "$1"
IMAGES=$2/run/images
build_inputs() { printf 'proxy scro-proxy:local h1\n'; }
docker() { echo "sha256:ok"; }
record_images "$2"
EOF
  [[ $rc -ne 0 && -d $rd_dir/run/images && -z $(ls -A "$rd_dir/run/images") && -z $(find "$rd_dir/run" -name '.images.*') ]] ||
    fail "record_images with directory at \$IMAGES did not fail cleanly without leftovers"

  local re_dir=$fixture/rec-empty-inspect
  mkdir -p "$re_dir/run"
  printf 'prior-images\n' >"$re_dir/run/images"
  rc=0
  bash -s "$kit" "$re_dir" "fail" <<'EOF' || rc=$?
set -euo pipefail
source "$1"
IMAGES=$2/run/images
build_inputs() { printf 'proxy scro-proxy:local h1\n'; }
docker() { return 1; }
record_images "$2"
EOF
  [[ $rc -ne 0 && $(cat "$re_dir/run/images") == "prior-images" ]] ||
    fail "record_images with failed docker inspect did not preserve prior \$IMAGES"
  rc=0
  bash -s "$kit" "$re_dir" "empty" <<'EOF' || rc=$?
set -euo pipefail
source "$1"
IMAGES=$2/run/images
build_inputs() { printf 'proxy scro-proxy:local h1\n'; }
docker() { printf '\n'; }
record_images "$2"
EOF
  [[ $rc -ne 0 && $(cat "$re_dir/run/images") == "prior-images" ]] ||
    fail "record_images with empty docker inspect did not preserve prior \$IMAGES"
  echo "ok: record_images refuses directory targets and failed/empty image inspect while preserving prior images"
)

if [[ ${1:-} == --rollback-quiescent-only ]]; then
  t=$(mktemp -d)
  trap 'rm -rf "$t"' EXIT
  rollback_quiescent_controls "$deploy/host/scro-host" "$t/rollback-quiescent"
  exit 0
fi

if [[ ${1:-} == --self-upgrade-only ]]; then
  t=$(mktemp -d)
  trap 'rm -rf "$t"' EXIT
  self_upgrade_controls "$deploy/host/scro-host" "$t/self-upgrade"
  rollback_quiescent_controls "$deploy/host/scro-host" "$t/rollback-quiescent"
  exit 0
fi

[[ $EUID -eq 0 ]] || fail "run it with sudo"
[[ ! -e /var/lib/scro-host && -z $(docker ps -aq --filter label=com.docker.compose.project=scro) ]] ||
  fail "this machine runs scro"

python3 -B "$deploy/host/upgrade-notice.test.py"

t=$(mktemp -d)
kit=$t/scro/gate/deploy/host/scro-host
audit=/etc/audit/rules.d/90-scro-host.rules
made=
for d in /etc/audit /etc/audit/rules.d; do [[ -d $d ]] || made=${made:-$d}; done
cleanup() {
  [[ ! -x $kit ]] || "$kit" compose down -v --remove-orphans >/dev/null 2>&1 || true
  [[ -z ${registry:-} ]] || docker rm -f -v "$registry" >/dev/null 2>&1 || true
  drop_published || true
  docker image rm -f \
    scro-proxy:local scro-proxy:staged scro-proxy:previous \
    scro-gate:local scro-gate:staged scro-gate:previous \
    scro-test-base scro-test-py >/dev/null 2>&1 || true
  rm -rf "$t" "$audit"
  [[ -z $made ]] || rm -rf "$made"
}
# drop_published: removes this host's copies of the test registry's images.
drop_published() {
  [[ -n ${registry_port:-} ]] || return 0
  local refs
  mapfile -t refs < <(docker image ls --digests --format '{{.Repository}}@{{.Digest}}' |
    grep "^127.0.0.1:$registry_port/scro-" | sort -u)
  [[ ${#refs[@]} -eq 0 ]] || docker image rm -f "${refs[@]}" >/dev/null
}
trap cleanup EXIT

# setup_audit, which upgrade --finish runs, loads its rules with these.
mkdir -p "$t/bin" "${audit%/*}"
printf '#!/bin/sh\n' >"$t/bin/augenrules"
printf '#!/bin/sh\n' >"$t/bin/systemctl"
chmod +x "$t/bin/augenrules" "$t/bin/systemctl"
export PATH=$t/bin:$PATH

# Shared Python + OpenSSL layer built once, so base() stays fast when moving scro-test-base.
printf 'FROM alpine:3.22\nRUN apk add --no-cache python3 openssl >/dev/null\n' |
  docker build -q -t scro-test-py - >/dev/null
r21_runtime_inspect_controls "$deploy" "$t/runtime-inspect"

# base N: points scro-test-base at a new image, which every later build of the stand-ins starts from.
base() { printf 'FROM scro-test-py\nRUN echo %s > /base\n' "$1" | docker build -q -t scro-test-base - >/dev/null; }

# tree DIR [VERSION]: a scro tree at DIR, as the archive lays it out, with stand-in proxy and gate.
tree() {
  local dir=$1 ver=${2:-v0.9.1}
  mkdir -p "$dir/gate/deploy/host" "$dir/gate/apps/web/src/lib" \
    "$dir/gate/apps/web/src/server/db/migrations" "$dir/proxy/internal/store"
  cp -R "$deploy/compose.yml" "$deploy/compose.build.yml" "$deploy/tailnet.yml" "$deploy/Caddyfile" "$deploy/caddy-dns" \
    "$deploy/proxy-gate.env.example" "$dir/gate/deploy/"
  sed -i 's/"80:80"/"18080:80"/; s/"443:443/"18443:443/' "$dir/gate/deploy/compose.yml"
  sed "s|/var/lib/scro-host|$t/state|g" "$deploy/host/scro-host" >"$dir/gate/deploy/host/scro-host"
  chmod +x "$dir/gate/deploy/host/scro-host"
  # This fixture tests orchestration with stand-in images. Record whether
  # the installed proxy is still running when the notice is armed.
  cat >"$dir/gate/deploy/host/upgrade-notice.py" <<'PY'
import subprocess, sys
command = sys.argv[1]
if command in ("start", "finish"):
    assert subprocess.check_output(
        ["docker", "inspect", "-f", "{{.State.Running}}", sys.argv[2]], text=True
    ).strip() == "true"
print(f"test update notice {command}")
PY
  printf 'const described: string = "%s"\nconst commit: string = "0000000"\n' "$ver" \
    >"$dir/gate/apps/web/src/lib/version.ts"
  printf 'package store\nconst stateVersion = 4\n' >"$dir/proxy/internal/store/store.go"
  touch "$dir/gate/apps/web/src/server/db/migrations/0001_init.sql"
  echo initial >"$dir/proxy/source"

  cat >"$dir/proxy/stub.py" <<'PY'
#!/usr/bin/env python3
import hashlib, http.server, json, os, signal, socket, ssl, subprocess, sys, threading, time, urllib.request

if sys.argv[1:] == ["health"]:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8081/v1/status", timeout=3) as r:
            sys.exit(0 if r.status == 200 else 1)
    except Exception:
        sys.exit(1)

data_dir = os.environ.get("SCRO_PROXY_DATA_DIR", "/data")
os.makedirs(data_dir, exist_ok=True)
gates_file = os.environ.get("SCRO_PROXY_GATES_FILE", "")
src_bytes = open("/src/source", "rb").read() if os.path.exists("/src/source") else b"none"
build_id = hashlib.sha256(src_bytes).hexdigest()[:12]
started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

locked_by = "start"
upgrade_version = ""
planned_path = os.path.join(data_dir, "planned-restart.json")
if os.path.exists(planned_path):
    try:
        pr = json.load(open(planned_path))
        locked_by = "upgrade"
        upgrade_version = pr.get("version", "")
    except Exception:
        pass
    print(f"consuming planned restart in {os.uname().nodename}", file=sys.stderr, flush=True)
    os.remove(planned_path)

def load_gates():
    if gates_file and os.path.exists(gates_file):
        with open(os.path.join(data_dir, "last-gates.txt"), "w") as out:
            out.write(open(gates_file).read())

load_gates()

def on_sighup(_sig, _frame):
    load_gates()
    print("reloaded_gates", file=sys.stderr, flush=True)

def on_sigterm(_sig, _frame):
    with open(os.path.join(data_dir, "proxy-stop-ns.txt"), "w") as out:
        out.write(str(time.time_ns()))
    os._exit(0)

signal.signal(signal.SIGHUP, on_sighup)
signal.signal(signal.SIGTERM, on_sigterm)

# Generate a tiny test CA + leaf for vault.localhost on startup, in /dev/shm: the root file system is read-only.
subprocess.check_call(
    ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
     "-nodes", "-keyout", "/dev/shm/ca.key", "-out", "/dev/shm/ca.pem", "-days", "1",
     "-subj", "/CN=scro-test-ca", "-addext", "basicConstraints=critical,CA:TRUE",
     "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
with open("/dev/shm/ext.cnf", "w") as f:
    f.write("subjectAltName=DNS:vault.localhost\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
subprocess.check_call(
    ["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
     "-nodes", "-keyout", "/dev/shm/leaf.key", "-out", "/dev/shm/leaf.csr", "-subj", "/CN=vault.localhost"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
subprocess.check_call(
    ["openssl", "x509", "-req", "-in", "/dev/shm/leaf.csr", "-CA", "/dev/shm/ca.pem", "-CAkey", "/dev/shm/ca.key",
     "-CAcreateserial", "-out", "/dev/shm/leaf.pem", "-days", "1", "-extfile", "/dev/shm/ext.cnf"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
ca_pem = open("/dev/shm/ca.pem", "rb").read()

class VaultHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass
    def do_GET(self):
        if self.path in ("/v1/status", "/v1/vault-state"):
            if self.path == "/v1/vault-state" and self.headers.get("Authorization") != "Bearer " + os.environ["SCRO_PROXY_SEAM_SECRET"]:
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps({
                "vault": "uninitialized",
                "locked_by": locked_by,
                "upgrade_version": upgrade_version,
                "build": build_id,
                "started_at": started_at,
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/ca.pem":
            self.send_response(200)
            self.send_header("Content-Type", "application/x-pem-file")
            self.send_header("Content-Length", str(len(ca_pem)))
            self.end_headers()
            self.wfile.write(ca_pem)
        else:
            self.send_response(404)
            self.end_headers()

def serve_tls():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/dev/shm/leaf.pem", "/dev/shm/leaf.key")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 8080))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(5)
                tls.recv(4096)
                msg = b"scro: machine token missing, unknown or expired\n"
                resp = (
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n"
                    b"Content-Length: " + str(len(msg)).encode() + b"\r\n"
                    b"Connection: close\r\n\r\n" + msg
                )
                tls.sendall(resp)
        except Exception:
            conn.close()

threading.Thread(target=serve_tls, daemon=True).start()
fetch = http.server.ThreadingHTTPServer(("0.0.0.0", 8082), VaultHandler)
threading.Thread(target=fetch.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("0.0.0.0", 8081), VaultHandler).serve_forever()
PY
  chmod +x "$dir/proxy/stub.py"
  cat >"$dir/proxy/Dockerfile" <<'EOF'
FROM scro-test-base
COPY . /src
RUN cp /src/stub.py /scro-proxy && chmod +x /scro-proxy
ENTRYPOINT ["/scro-proxy"]
CMD ["serve"]
EOF

  cat >"$dir/gate/apps/web/stub.py" <<PY
#!/usr/bin/env python3
import http.server, json, os, signal, sys, time

ver = "$ver"
secret = os.environ.get("SCRO_GATE_SEAM_SECRET", "")

def on_sigterm(_sig, _frame):
    print(f"gate_stop_ns={time.time_ns()}", flush=True)
    os._exit(0)

signal.signal(signal.SIGTERM, on_sigterm)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass
    def do_GET(self):
        if self.path == "/api/health":
            body = json.dumps({"ok": True, "version": ver}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/status":
            if self.headers.get("Authorization") != f"Bearer {secret}":
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps({"version": ver, "pending": 1, "held": 2}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

http.server.ThreadingHTTPServer(("0.0.0.0", 3000), Handler).serve_forever()
PY
  cat >"$dir/gate/apps/web/Dockerfile" <<'EOF'
FROM scro-test-base
COPY apps/web/stub.py /stub.py
CMD ["python3", "/stub.py"]
EOF
}

# publish IMAGE VERSION CONTEXT DOCKERFILE: builds a stand-in image, pushes it to the test registry and
# drops the local copy. Prints its reference, pinned by digest as a release's is.
publish() {
  local ref=127.0.0.1:$registry_port/$1:$2 digest
  docker build -q -t "$ref" -f "$4" "$3" >/dev/null
  digest=$(docker push "$ref" | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p')
  docker image rm "$ref" >/dev/null
  [[ -n $digest ]] || fail "no digest for $ref"
  echo "$ref@$digest"
}

# bundle DIR VERSION: a deploy bundle's tree at DIR: no source, and stand-in images from the registry.
bundle() {
  local dir=$1 ver=$2 proxy gate
  tree "$dir" "$ver"
  echo "release $ver" >"$dir/proxy/source"
  proxy=$(publish scro-proxy "$ver" "$dir/proxy" "$dir/proxy/Dockerfile")
  gate=$(publish scro-gate "$ver" "$dir/gate" "$dir/gate/apps/web/Dockerfile")
  rm -rf "$dir/proxy" "$dir/gate/apps" "$dir/gate/deploy/compose.build.yml"
  sed -i "s|ghcr.io/dsfaccini/scro-proxy:unreleased|$proxy|; s|ghcr.io/dsfaccini/scro-gate:unreleased|$gate|" \
    "$dir/gate/deploy/compose.yml"
  printf '{"version": "%s", "gateMigrations": ["0001_init.sql"], "proxyStateVersion": 4}\n' "$ver" \
    >"$dir/gate/deploy/release.json"
}

# running SVC: the reference and the image id SVC's container runs.
running() { docker inspect -f '{{.Config.Image}} {{.Image}}' "$("$kit" compose ps -q "$1")"; }

# pinned SVC: the reference SVC has in the installed compose.yml.
pinned() { sed -n "s|^ *image: \(127.0.0.1:.*/scro-$1:.*\)|\1|p" "$t/scro/gate/deploy/compose.yml"; }

# swap TREE: puts TREE in place as the --apply of a kit that knows neither published images nor
# compose.build.yml does, up to its exec of the new kit's --finish.
swap() {
  rm -rf "$t/scro.old"
  cp "$t/scro/gate/deploy/.env" "$1/gate/deploy/.env"
  mv "$t/scro" "$t/scro.old"
  mv "$1" "$t/scro"
  rm -f "$t/scro.old/gate/deploy/.env"
}

# The host ingress of a bundle comes out of the proxy image.
ingress_from_image() (
  local fixture=$1 content
  mkdir -p "$fixture/bin" "$fixture/image"
  sed "s|/usr/local/bin/scro-ingress-fence|$fixture/bin/scro-ingress-fence|g" "$kit" >"$fixture/scro-host"
  # shellcheck source=/dev/null
  source "$fixture/scro-host"
  # The sourced kit reads these.
  # shellcheck disable=SC2034
  SCRO=$fixture/no-source FENCE_ETC=$fixture
  # shellcheck disable=SC2317,SC2329
  service_image() { echo scro-test-ingress; }
  trap 'docker image rm -f scro-test-ingress >/dev/null 2>&1' EXIT
  for content in one two; do
    echo "$content" >"$fixture/image/scro-ingress-fence"
    printf 'FROM scratch\nCOPY scro-ingress-fence /scro-ingress-fence\nCMD ["/scro-ingress-fence"]\n' \
      >"$fixture/image/Dockerfile"
    docker build -q -t scro-test-ingress "$fixture/image" >/dev/null
    r21_ingress_binary
    [[ $(cat "$fixture/bin/scro-ingress-fence") == "$content" && $(stat -c %a "$fixture/bin/scro-ingress-fence") == 755 ]] ||
      fail "the ingress binary is not the proxy image's"
  done
  printf 'FROM scratch\nCOPY scro-ingress-fence /other\nCMD ["/other"]\n' >"$fixture/image/Dockerfile"
  docker build -q -t scro-test-ingress "$fixture/image" >/dev/null
  if bash -ec 'source "$1"; SCRO=$2 FENCE_ETC=$2; service_image() { echo scro-test-ingress; }; r21_ingress_binary' \
    _ "$fixture/scro-host" "$fixture" 2>/dev/null; then
    fail "accepted a proxy image without the ingress binary"
  fi
  [[ $(cat "$fixture/bin/scro-ingress-fence") == two ]] || fail "a failed copy replaced the ingress binary"
  echo "ok: a bundle's host ingress comes out of its proxy image"
)

# ids: each running container of scro, by service.
ids() { docker ps --filter label=com.docker.compose.project=scro --format '{{.Label "com.docker.compose.service"}} {{.ID}}' | sort; }

# reinstall: what install runs after the host settings.
reinstall() { bash -c 'source "$1"; start_scro' scro-host "$kit" 2>&1; }

# stage TREE: pipes TREE's archive into upgrade (stages images and prints the restart plan).
stage() { tar -C "${1%/*}" -c "${1##*/}" | "$kit" upgrade 2>&1; }

# upgrade_to TREE: stages the archive of TREE, then applies it.
upgrade_to() { stage "$1" && "$kit" upgrade --apply 2>&1; }

restarts='the proxy process restarts'

base 1
tree "$t/scro" v0.9.1
cat >"$t/scro/gate/deploy/.env" <<'EOF'
SCRO_HOST_NETWORK=public
SCRO_GATE_HOST=gate.localhost
SCRO_VAULT_HOST=vault.localhost
SCRO_PROXY_SELF_ADDRS=192.0.2.1
SCRO_GATE_SEAM_SECRET=test-only-0123456789abcdef0123456789abcdef
SCRO_PROXY_VAULT_TRUSTED_PROXY=172.30.0.10
EOF
out=$(reinstall) || fail "install failed: $out"
first=$(ids)
r21_bridge_controls "$kit"
r21_admission_controls "$kit" "$t/r21-admission"
ssh_caddy_hardening_controls "$kit" "$t/ssh-caddy" "$deploy"
upgrade_finish_controls "$kit" "$t/upgrade-finish"
inspect_label_controls "$kit" "$t/inspect-labels"
telemetry_controls "$kit" "$t/telemetry"
self_upgrade_controls "$kit" "$t/self-upgrade"
rollback_quiescent_controls "$kit" "$t/rollback-quiescent"
(
  staged=$t/scro.new/gate/deploy
  mkdir -p "$staged/host" "$staged/admission-fence"
  cp "$deploy/compose.yml" "$staged/"
  cp "$deploy/admission-fence/compose.r21.yml" "$staged/admission-fence/"
  nft=$t/nft
  sed "s|/usr/sbin/nft|$nft|g" "$kit" >"$staged/host/scro-host"
  chmod +x "$staged/host/scro-host"
  apt_fixture=$t/apt
  mkdir "$apt_fixture"
  cat >"$apt_fixture/apt-get" <<'SH'
#!/bin/bash
echo "$*" >>"$APT_CALLS"
[[ $* != '-y -q install nftables' ]] || exit 1
SH
  chmod +x "$apt_fixture/apt-get"
  export APT_CALLS=$t/apt-calls PATH=$apt_fixture:$PATH
  image=$(docker image inspect -f '{{.Id}}' scro-proxy:local)
  if out=$("$staged/host/scro-host" upgrade --apply 2>&1); then
    fail "cutover accepted a failed nftables installation"
  fi
  [[ $out == *"nftables installation failed before cutover"* &&
     $(cat "$APT_CALLS") == $'update -q\n-y -q install nftables' ]] ||
    fail "cutover did not attempt to install missing nftables: $out"
  [[ -x $kit && ! -e $t/scro.old && ! -e $staged/.env &&
     $(docker image inspect -f '{{.Id}}' scro-proxy:local) == "$image" &&
     $(ids) == "$first" ]] || fail "failed prerequisite changed the running deployment"

  # Qualify a successful install and the already-present path with the same check.
  # shellcheck source=/dev/null
  source "$staged/host/scro-host"
  # Called by r21_nft_preflight above.
  # shellcheck disable=SC2317,SC2329
  apt-get() {
    echo "$*" >>"$APT_CALLS"
    if [[ $* == '-y -q install nftables' ]]; then install -m 700 /dev/null "$nft"; fi
  }
  : >"$APT_CALLS"
  r21_nft_preflight
  r21_nft_preflight
  [[ -x $nft && $(cat "$APT_CALLS") == $'update -q\n-y -q install nftables' ]] ||
    fail "nftables prerequisite was not installed once"
  rm -rf "$t/scro.new"
  echo "ok: R21 nftables preflight installs once and refuses a failed install before cutover"
)
[[ $(wc -l <<<"$first") -eq 3 ]] || fail "install started: $first"
status_out=$("$kit" status 2>&1) || fail "status failed after install: $status_out"
[[ $status_out == *"gate: v0.9.1 (healthy)"* ]] || fail "status missing gate version: $status_out"
[[ $status_out == *"proxy listener: tls ok (407 without token)"* ]] || fail "status missing proxy tls check: $status_out"
[[ $status_out == *"seam: ok (1 pending approval(s), 2 held call(s))"* ]] || fail "status missing seam check: $status_out"
echo "ok: install starts scro and status checks containers, health, tls and seam"

base 2
out=$(reinstall) || fail "a second install failed: $out"
[[ $(ids) == "$first" ]] || fail "a second install recreated a container: $out"
[[ $out != *"$restarts"* ]] || fail "a second install says the proxy process restarts: $out"
echo "ok: a second install keeps every container"

mkdir "$t/same"
tree "$t/same/scro" v0.9.1
out=$(upgrade_to "$t/same/scro") || fail "an upgrade to the same tree failed: $out"
[[ $(ids) == "$first" ]] || fail "an upgrade to the same tree recreated a container: $out"
[[ $out != *"$restarts"* ]] || fail "an upgrade to the same tree says the proxy process restarts: $out"
[[ $out == *"plan: proxy unchanged"* ]] || fail "same-tree plan did not say proxy unchanged: $out"
echo "ok: an upgrade to the same tree keeps every container"

mkdir "$t/docs"
tree "$t/docs/scro" v0.9.1
mkdir -p "$t/docs/scro/proxy/docs" "$t/docs/scro/proxy/internal"
echo "docs only" >"$t/docs/scro/proxy/docs/note.md"
echo "package x" >"$t/docs/scro/proxy/internal/x_test.go"
out=$(upgrade_to "$t/docs/scro") || fail "a proxy docs/test upgrade failed: $out"
[[ $(ids) == "$first" ]] || fail "a proxy docs/test upgrade recreated a container: $out"
[[ $out != *"$restarts"* ]] || fail "a proxy docs/test upgrade says the proxy process restarts: $out"
[[ $out == *"plan: proxy unchanged"* ]] || fail "docs/test plan did not say proxy unchanged: $out"
echo "ok: a docs-only or test-only change under proxy keeps every container"

mkdir "$t/gates"
tree "$t/gates/scro" v0.9.1
printf '\n# fetch list reload test\n' >>"$t/gates/scro/gate/deploy/proxy-gate.env.example"
out=$(upgrade_to "$t/gates/scro") || fail "a fetch-lists upgrade failed: $out"
after_gates=$(ids)
[[ $(grep '^proxy ' <<<"$after_gates") == "$(grep '^proxy ' <<<"$first")" ]] ||
  fail "a fetch-lists upgrade recreated proxy: $out"
[[ $(grep '^caddy ' <<<"$after_gates") == "$(grep '^caddy ' <<<"$first")" ]] ||
  fail "a fetch-lists upgrade recreated caddy: $out"
[[ $out != *"$restarts"* ]] || fail "a fetch-lists upgrade says the proxy process restarts: $out"
[[ $out == *"plan: proxy reloads its fetch lists (SIGHUP, no restart)"* ]] || fail "fetch-lists plan missing SIGHUP line: $out"
[[ $out == *"plan: gate has 1 pending approval(s), 2 held call(s)"* ]] || fail "plan missing gate status line: $out"
sleep 1
reloaded=$("$kit" compose exec -T proxy cat /data/last-gates.txt)
[[ $reloaded == *"fetch list reload test"* ]] || fail "proxy did not reload updated fetch lists on SIGHUP: $reloaded"
first=$after_gates
before_proxy_img=$(docker image inspect -f '{{.Id}}' scro-proxy:local)
echo "ok: a fetch-lists change reloads proxy via SIGHUP without restarting it"

mkdir "$t/next"
tree "$t/next/scro" v0.9.1
printf '\n# fetch list reload test\n' >>"$t/next/scro/gate/deploy/proxy-gate.env.example"
echo changed >"$t/next/scro/proxy/source"
stage_out=$(stage "$t/next/scro") || fail "staging proxy change failed: $stage_out"
[[ $(ids) == "$first" ]] || fail "staging touched running containers: $stage_out"
[[ $stage_out == *"plan: proxy restarts (its image changed) — the vault locks; you unlock it with one tap"* ]] ||
  fail "plan missing proxy restart line: $stage_out"
apply_out=$("$kit" upgrade --apply 2>&1) || fail "apply of proxy change failed: $apply_out"
after=$(ids)
[[ $(grep -v '^proxy ' <<<"$after") == "$(grep -v '^proxy ' <<<"$first")" ]] ||
  fail "a proxy source change recreated another container: $apply_out"
[[ $(grep '^proxy ' <<<"$after") != "$(grep '^proxy ' <<<"$first")" ]] ||
  fail "a proxy source change kept the proxy container: $apply_out"
said=$(grep -n -m1 "$restarts" <<<"$apply_out" | cut -d: -f1) || fail "a proxy source change restarted the proxy unannounced: $apply_out"
did=$(grep -n -m1 'scro-proxy-1 *Recreate' <<<"$apply_out" | cut -d: -f1) || fail "no recreate of scro-proxy-1 in: $apply_out"
[[ $said -lt $did ]] || fail "the proxy process restarted before the kit said so: $apply_out"
armed=$(grep -n -m1 'test update notice start' <<<"$apply_out" | cut -d: -f1)
restored=$(grep -n -m1 'test update notice finish' <<<"$apply_out" | cut -d: -f1)
[[ $armed -lt $said && $did -lt $restored ]] || fail "the notice did not bracket service replacement: $apply_out"
gate_stop_ns=$("$kit" compose logs gate 2>&1 | sed -n 's/.*gate_stop_ns=\([0-9]*\).*/\1/p' | tail -n1)
proxy_stop_ns=$("$kit" compose exec -T proxy cat /data/proxy-stop-ns.txt)
[[ -n $gate_stop_ns && -n $proxy_stop_ns && $gate_stop_ns -lt $proxy_stop_ns ]] ||
  fail "expected gate to stop before proxy (gate=$gate_stop_ns proxy=$proxy_stop_ns)"
pstatus=$(bash -c 'source "$1"; proxy_status_json' scro-host "$kit")
[[ $pstatus == *'"locked_by": "upgrade"'* && $pstatus == *'"upgrade_version": "v0.9.1"'* ]] ||
  fail "proxy did not consume planned-restart.json: $pstatus"
echo "ok: a proxy source change stages, stops gate before proxy, writes planned-restart.json, and restarts only proxy"

# Rollback refuses across a new gate migration or higher proxy stateVersion (Q10).
touch "$t/scro/gate/apps/web/src/server/db/migrations/0042_known_devices.ts"
rb_mig=$("$kit" upgrade --rollback 2>&1) && fail "rollback allowed across a new gate migration: $rb_mig"
[[ $rb_mig == *"added gate migration(s) (0042_known_devices.ts)"* ]] || fail "unexpected migration refusal: $rb_mig"
rm -f "$t/scro/gate/apps/web/src/server/db/migrations/0042_known_devices.ts"

printf 'package store\nconst stateVersion = 5\n' >"$t/scro/proxy/internal/store/store.go"
rb_sv=$("$kit" upgrade --rollback 2>&1) && fail "rollback allowed across a higher stateVersion: $rb_sv"
[[ $rb_sv == *"raised proxy stateVersion from 4 to 5"* ]] || fail "unexpected stateVersion refusal: $rb_sv"
printf 'package store\nconst stateVersion = 4\n' >"$t/scro/proxy/internal/store/store.go"

# Rollback restores the previous tree and :previous images with no build.
rb_out=$("$kit" upgrade --rollback 2>&1) || fail "rollback failed: $rb_out"
rb_after=$(ids)
[[ $(grep '^proxy ' <<<"$rb_after") != "$(grep '^proxy ' <<<"$after")" ]] ||
  fail "rollback did not recreate proxy back to previous image: $rb_out"
[[ $(docker image inspect -f '{{.Id}}' scro-proxy:local) == "$before_proxy_img" ]] ||
  fail "rollback did not restore the previous proxy image id"
rb_status=$("$kit" status 2>&1) || fail "status failed after rollback: $rb_status"
[[ $rb_status == *"tree: v0.9.1"* ]] || fail "rollback did not restore v0.9.1 tree: $rb_status"
echo "ok: upgrade --rollback refuses schema upgrades and restores the previous tree and images"

# From a source tree to a deploy bundle and back, with images from a registry.
registry=$(docker run -d -p 127.0.0.1::5000 registry:3)
registry_port=$(docker port "$registry" 5000/tcp | sed 's/.*://')
timeout 30 bash -c "until curl -fsS http://127.0.0.1:$registry_port/v2/ >/dev/null 2>&1; do sleep .1; done" ||
  fail "the test registry did not start"
source_ids=$(ids)
source_proxy=$(running proxy)
source_gate=$(running gate)

mkdir "$t/missing" "$t/release"
bundle "$t/missing/scro" v0.9.2
sed -i -E 's/(scro-gate:v0.9.2@sha256:).{8}/\100000000/' "$t/missing/scro/gate/deploy/compose.yml"
if out=$(stage "$t/missing/scro"); then fail "staged a bundle whose image the registry lacks: $out"; fi
[[ $out == *"could not pull the images; nothing changed"* && $(ids) == "$source_ids" ]] ||
  fail "a failed pull did not leave the deployment alone: $out"
echo "ok: a bundle whose image cannot be pulled changes nothing"

bundle "$t/release/scro" v0.9.2
cp -a "$t/release/scro" "$t/release/again"
out=$(stage "$t/release/scro") || fail "staging a bundle failed: $out"
[[ $(ids) == "$source_ids" && $out != *"building staged images"* ]] || fail "staging a bundle built or restarted: $out"
[[ $out == *"plan: proxy restarts (its image changed"* && $out == *"plan: gate restarts (its image changed"* ]] ||
  fail "a bundle's plan does not name the new images: $out"
out=$("$kit" upgrade --apply 2>&1) || fail "applying a bundle failed: $out"
for svc in proxy gate; do
  [[ $(running "$svc") == "$(pinned "$svc") "* ]] || fail "$svc does not run its pinned image: $(running "$svc")"
done
status_out=$("$kit" status 2>&1) || fail "status failed on a bundle: $status_out"
[[ $status_out == *"tree: v0.9.2 "* && $status_out == *"gate: v0.9.2 (healthy)"* ]] || fail "status on a bundle: $status_out"
bundle_ids=$(ids)
out=$(reinstall) || fail "a second install of a bundle failed: $out"
[[ $(ids) == "$bundle_ids" ]] || fail "a second install of a bundle recreated a container: $out"
echo "ok: a bundle runs its pinned images, and a second install keeps every container"

release=$t/scro/gate/deploy/release.json
cp "$release" "$t/release.json"
sed -i 's/"0001_init.sql"/"0001_init.sql", "0042_known_devices.ts"/' "$release"
rb_mig=$("$kit" upgrade --rollback 2>&1) && fail "a bundle rolled back across a gate migration: $rb_mig"
[[ $rb_mig == *"added gate migration(s) (0042_known_devices.ts)"* ]] || fail "unexpected bundle migration refusal: $rb_mig"
sed 's/"proxyStateVersion": 4/"proxyStateVersion": 5/' "$t/release.json" >"$release"
rb_sv=$("$kit" upgrade --rollback 2>&1) && fail "a bundle rolled back across a stateVersion: $rb_sv"
[[ $rb_sv == *"raised proxy stateVersion from 4 to 5"* ]] || fail "unexpected bundle stateVersion refusal: $rb_sv"
# Conditional stateVersion bump (base 4, max 5): inspects live state.json version.
sed 's/"proxyStateVersion": 4/"proxyStateVersion": 5, "proxyBaseStateVersion": 4/' "$t/release.json" >"$release"
proxy_vol=$("$kit" compose config --format json | python3 -c 'import json, sys; c=json.load(sys.stdin); p=c["services"]["proxy"]; d=(p.get("environment") or {}).get("SCRO_PROXY_DATA_DIR") or "/data"; m=[v for v in p["volumes"] if v["target"]==d][0]; print(c["volumes"][m["source"]]["name"])')
proxy_dir=$(docker volume inspect -f '{{.Mountpoint}}' "$proxy_vol")
printf '{"version": 5}\n' >"$proxy_dir/state.json"
rb_live_hi=$("$kit" upgrade --rollback 2>&1) && fail "a bundle rolled back with live state.json v5 > old max 4: $rb_live_hi"
[[ $rb_live_hi == *"state.json is at version 5"* && $rb_live_hi == *"max stateVersion 4"* ]] || fail "unexpected live state.json refusal: $rb_live_hi"
printf '{corrupt\n' >"$proxy_dir/state.json"
rb_live_bad=$("$kit" upgrade --rollback 2>&1) && fail "a bundle rolled back with corrupt state.json: $rb_live_bad"
[[ $rb_live_bad == *"could not read state.json version"* ]] || fail "unexpected corrupt state.json refusal: $rb_live_bad"
rm -f "$proxy_dir/state.json"
ln -s "$proxy_dir/missing-state.json" "$proxy_dir/state.json"
rb_live_dangling=$("$kit" upgrade --rollback 2>&1) && fail "a bundle rolled back with dangling state.json symlink: $rb_live_dangling"
[[ $rb_live_dangling == *"is a symlink"* ]] || fail "unexpected dangling symlink refusal: $rb_live_dangling"
rm -f "$proxy_dir/state.json"
echo '{"version": "v0.9.2"}' >"$release"
rb_bad=$("$kit" upgrade --rollback 2>&1) && fail "a bundle without its migrations rolled back: $rb_bad"
[[ $rb_bad == *"could not read the migrations or stateVersion"* ]] || fail "unexpected malformed release.json refusal: $rb_bad"
rm -f "$release"
rb_missing=$("$kit" upgrade --rollback 2>&1) && fail "a bundle missing release.json rolled back: $rb_missing"
[[ $rb_missing == *"could not read the migrations or stateVersion"* ]] || fail "unexpected missing release.json refusal: $rb_missing"
# Boundary-write race regression on real Docker: state.json advances from v4 to v5 right as
# `compose stop proxy` runs after pre-flight rollback_check already passed.
sed 's/"proxyStateVersion": 4/"proxyStateVersion": 5, "proxyBaseStateVersion": 4/' "$t/release.json" >"$release"
printf '{"version": 4}\n' >"$proxy_dir/state.json"
[[ $(ids) == "$bundle_ids" ]] || fail "a refused rollback changed a container"
shim_dir=$t/docker-race-shim
real_docker=$(command -v docker)
mkdir -p "$shim_dir"
cat >"$shim_dir/docker" <<EOF
#!/usr/bin/env bash
if [[ ! -e "$shim_dir/bumped" && \$* == *"compose "*"stop proxy"* ]]; then
  : >"$shim_dir/bumped"
  printf '{"version": 5}\n' >"$proxy_dir/state.json"
fi
exec "$real_docker" "\$@"
EOF
chmod 755 "$shim_dir/docker"
rb_race=$(env PATH="$shim_dir:$(printenv PATH)" "$kit" upgrade --rollback 2>&1) &&
  fail "a bundle rolled back despite state.json advancing to v5 during proxy stop: $rb_race"
[[ -e $shim_dir/bumped &&
   $rb_race == *"state.json is at version 5"* &&
   $rb_race == *"rollback aborted after stopping proxy because state.json is incompatible with the previous tree"* &&
   $(running proxy) == "$(pinned proxy) "* &&
   $(running gate) == "$(pinned gate) "* &&
   -f $t/scro/gate/deploy/.env &&
   ! -e $t/scro.old/gate/deploy/.env ]] ||
  fail "boundary-write rollback abort did not restore the compatible bundle containers and tree: $rb_race (proxy=$(running proxy), gate=$(running gate))"
rm -rf "$shim_dir"
# Conditional stateVersion bump with live state.json at version 4 is allowed.
sed 's/"proxyStateVersion": 4/"proxyStateVersion": 5, "proxyBaseStateVersion": 4/' "$t/release.json" >"$release"
printf '{"version": 4}\n' >"$proxy_dir/state.json"
rb_out=$("$kit" upgrade --rollback 2>&1) || fail "rollback from a bundle failed: $rb_out"
rm -f "$proxy_dir/state.json"
[[ $(running proxy) == "$source_proxy" && $(running gate) == "$source_gate" ]] ||
  fail "rollback from a bundle did not restore the source tree's images: $rb_out"
echo "ok: rollback from a bundle compares release.json and restores the images built before it"

# An older kit's --apply leaves the images to the new kit's --finish.
drop_published
swap "$t/release/again"
out=$("$kit" upgrade --finish 2>&1) || fail "finishing an older kit's upgrade to a bundle failed: $out"
[[ $out == *"pulling 127.0.0.1:"* && $(running proxy) == "$(pinned proxy) "* ]] || fail "--finish did not pull the bundle's images: $out"
rb_out=$("$kit" upgrade --rollback 2>&1) || fail "rollback after an older kit's upgrade failed: $rb_out"
[[ $(running proxy) == "$source_proxy" && $(running gate) == "$source_gate" ]] || fail "that rollback did not restore the images: $rb_out"
mkdir "$t/older"
tree "$t/older/scro" v0.9.3
echo "older kit" >"$t/older/scro/proxy/source"
swap "$t/older/scro"
out=$("$kit" upgrade --finish 2>&1) || fail "finishing an older kit's upgrade to a source tree failed: $out"
[[ $(running proxy) != "$source_proxy" && $("$kit" status 2>&1) == *"gate: v0.9.3 (healthy)"* ]] ||
  fail "--finish did not build the source tree's images: $out"
rb_out=$("$kit" upgrade --rollback 2>&1) || fail "rollback to the older source tree failed: $rb_out"
[[ $(running proxy) == "$source_proxy" && $(running gate) == "$source_gate" ]] ||
  fail "that rollback did not restore the source images: $rb_out"
echo "ok: --finish gets the images an older kit's --apply did not, and rollback still restores the previous ones"
ingress_from_image "$t/ingress"

(
  # shellcheck source=/dev/null
  source "$kit"
  # Keep the real Compose model, images and actions. Withhold just the hash
  # output seen by apply_restart, even though Compose can reuse the containers.
  # shellcheck disable=SC2329
  compose() {
    if [[ $* == "config --hash $withhold_hash" ||
          ( $withhold_hash == both && $1 == config && ${2:-} == --hash ) ]]; then
      return 0
    fi
    # shellcheck disable=SC2031
    compose_at "$DEPLOY" "$@"
  }
  for withhold_hash in gate proxy both; do
    model=$(SCRO_IMAGE_TAG=local compose config --format json)
    old_proxy=$(compose ps -q proxy)
    old_gate=$(compose ps -q gate)
    old_caddy=$(compose ps -q caddy)
    [[ -n $old_proxy && -n $old_gate && -n $old_caddy ]] || fail "fixture services were not running"
    images=$(docker inspect -f '{{.Image}}' "$old_proxy" "$old_gate")

    out=$(apply_restart 2>&1) || fail "restart failed with $withhold_hash hash withheld: $out"
    new_proxy=$(compose ps -q proxy)
    new_gate=$(compose ps -q gate)
    [[ $(SCRO_IMAGE_TAG=local compose config --format json) == "$model" &&
       $(docker inspect -f '{{.Image}}' "$new_proxy" "$new_gate") == "$images" &&
       $(compose ps -q caddy) == "$old_caddy" ]] ||
      fail "restart with $withhold_hash hash withheld changed the model, images or Caddy"
    if [[ $withhold_hash == gate ]]; then
      [[ $new_proxy == "$old_proxy" ]] || fail "Gate-only recreation also replaced Proxy: $out"
    else
      [[ $new_proxy != "$old_proxy" ]] || fail "restart kept Proxy with its desired hash withheld: $out"
      [[ $(compose logs proxy 2>&1) == *"consuming planned restart in ${new_proxy:0:12}"* ]] ||
        fail "the replacement Proxy did not consume the marker: $out"
    fi
    if [[ $withhold_hash == proxy ]]; then
      [[ $new_gate == "$old_gate" ]] || fail "Proxy-only recreation also replaced Gate: $out"
    else
      [[ $new_gate != "$old_gate" ]] || fail "restart kept Gate with its desired hash withheld: $out"
    fi
    compose exec -T proxy test ! -e /data/planned-restart.json ||
      fail "restart left a planned-restart marker with $withhold_hash hash withheld"
    echo "ok: withholding $withhold_hash desired hash replaced only the affected containers"
  done
  echo "ok: the new Proxy container consumed the planned-restart marker"
)

(
  # shellcheck source=/dev/null
  source "$kit"
  render=$t/r21-render
  mkdir -p "$render"
  cp -R "$deploy/compose.yml" "$deploy/tailnet.yml" "$deploy/admission-fence" "$render/"
  DEPLOY=$render
  cat >"$DEPLOY/.env" <<'EOF'
SCRO_HOST_NETWORK=public
SCRO_PROXY_VAULT_TRUSTED_PROXY=172.30.0.10
SCRO_GATE_HOST=gate.example.test
SCRO_VAULT_HOST=vault.example.test
SCRO_PROXY_SELF_ADDRS=192.0.2.1
SCRO_GATE_SEAM_SECRET=synthetic
SCRO_TAILNET_IP=100.100.10.3
EOF
  for model in public tailnet; do
    env_set SCRO_HOST_NETWORK "$model"
    [[ $(r21_model) == "172.30.0.11 172.30.0.12 172.30.0.1 scro_default" ]] ||
      fail "R21 render disagrees with the expected $model topology"
    [[ $(env_get SCRO_PROXY_VAULT_TRUSTED_PROXY) == 172.30.0.10 ]] ||
      fail "R21 changed the predecessor's trusted peer"
    echo "ok: $model R21 render preserves legacy settings and publishes only the agent listener"
  done
  cat >"$DEPLOY/compose.local.yml" <<'EOF'
services:
  gate:
    ports:
      - "127.0.0.1:13000:3000"
EOF
  if r21_model; then
    fail "local settings published an R21 backend"
  fi
  rm "$DEPLOY/compose.local.yml"
  env_set SCRO_R21_VAULT_TRUSTED_PROXY 172.30.0.10
  if r21_model; then
    fail "R21 accepted the predecessor address as bridge gateway"
  fi
  echo "ok: R21 rejects a local backend publish or an incorrect trusted peer"
)

export -f ufw_standin cold_restore_standin ids fail
if [[ -d /etc/ufw && -f /etc/default/ufw ]] && command -v ufw >/dev/null; then
  for model in public tailnet; do
    fixture=$t/ufw-$model
    mkdir -p "$fixture/default"
    cp -a /etc/ufw "$fixture/"
    cp /etc/default/ufw "$fixture/default/"
    caddy_container=$(docker create caddy:2.11)
    if ! docker cp "$caddy_container:/usr/bin/caddy" "$fixture/caddy"; then
      docker rm -v "$caddy_container" >/dev/null
      fail "could not extract the test Caddy binary"
    fi
    docker rm -v "$caddy_container" >/dev/null
    if [[ $model == tailnet ]]; then
      "$kit" compose stop gate proxy caddy
      for svc in proxy gate; do
        docker run --rm -v "scro_$svc-data:/data" scro-test-py \
          sh -ec 'printf "%s\n" "$1" >/data/cold-control; tar -C /data -cf - .' _ "pre-r21-$svc" \
          >"$fixture/$svc.tar"
        docker run --rm -v "scro_$svc-data:/data" scro-test-py \
          sh -ec 'printf "%s\n" "$1" >/data/cold-control; touch /data/r21-only' _ "r21-$svc"
      done
    fi
    unshare --mount --net --fork --kill-child "$BASH" -euo pipefail -c 'ufw_standin "$@"' _ "$fixture" "$model" "$deploy"
    if [[ $model == tailnet ]]; then
      for svc in proxy gate; do
        docker run --rm -i -v "scro_$svc-data:/data" scro-test-py sh -ec '
          test "$(cat /data/cold-control)" = "$1"
          find /data -mindepth 1 -maxdepth 1 -exec rm -rf {} +
          tar -xf - -C /data
        ' _ "r21-$svc" <"$fixture/$svc.tar"
      done
      "$kit" compose config --format json | python3 -c '
import json, sys
services = json.load(sys.stdin)["services"]
assert services["caddy"]["networks"]["default"]["ipv4_address"] == "172.30.0.10"
assert services["proxy"]["environment"]["SCRO_PROXY_VAULT_TRUSTED_PROXY"] == "172.30.0.10"
'
      "$kit" compose up -d --wait --no-build proxy
      "$kit" compose up -d --wait --no-build gate caddy
      for svc in proxy gate; do
        [[ $("$kit" compose exec -T "$svc" cat /data/cold-control) == "pre-r21-$svc" ]] ||
          fail "predecessor booted with incorrect retained $svc state"
        "$kit" compose exec -T "$svc" test ! -e /data/r21-only
      done
      "$kit" status || fail "predecessor did not serve after restoring both retained stores"
      echo "ok: guarded cold restore lets the predecessor start with both recovered stores"
    fi
  done
else
  echo "skip: UFW and cold-restore stand-in skipped (/etc/ufw, /etc/default/ufw or ufw missing)"
fi
