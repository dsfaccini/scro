#!/usr/bin/env bash
# Loopback development and e2e only. The vault listener is plaintext over
# loopback with origin https://vault.test. For self-hosting see docs/deploy/vm.md
# and deploy/admission-fence/README.md.
# Runs the deploy/compose.yml topology as plain processes on this machine, for
# local runs and end-to-end tests where Docker is not available.
#
#   deploy/run-local.sh start [work dir]   build both apps, start them, wait until they answer
#   deploy/run-local.sh build <bin dir>    build both apps, the proxy process's binaries into <bin dir>
#   deploy/run-local.sh restart <work dir> proxy|gate   stop one with SIGTERM and start it again
#                                           on the same data and ports, as a crash or an upgrade does
#   deploy/run-local.sh stop <work dir> [gate]   stop both, or just Gate during fixture bootstrap
#
# What is the same as compose: the proxy process calls the gate process
# /v1/authorize and /v1/agent/ at http://127.0.0.1:$SCRO_GATE_PORT, the gate reads GitHub through
# the fetch listener at http://127.0.0.1:$PROXY_FETCH_PORT with the same
# seam secret, and the proxy process gets the GitHub, AWS, Cloudflare and
# Railway fetch lists from deploy/proxy-gate.env.example.
#
# What differs: there is no Caddy and every listener binds 127.0.0.1. The gate
# process serves the UI origin http://localhost:$SCRO_GATE_PORT by default. The vault
# listener is plain HTTP on 127.0.0.1:$PROXY_VAULT_PORT with the vault origin
# https://vault.test, whose host is every passkey's RP ID: scro-proxy-testkit
# and the e2e's approver play the person there directly, and autonomous
# rehearsal reaches both origins with headless Chromium through a local HTTPS
# origin bridge (proxy/agent_docs/local-e2e.md, agent_docs/e2e.md,
# agent_docs/rehearse.md). The gate process takes that origin as
# SCRO_GATE_VAULT_URL, so the relay's X-Scro-Vault-Origin matches.
#
# Environment (all optional):
#   SCRO_PROXY_DIR    proxy process source; default ../proxy next to this folder
#   PROXY_BUILD         "test": the proxy process test build plus scro-proxy-testkit, so
#                        SCRO_PROXY_TEST_UPSTREAM works. Default: the production build.
#   BUILT_BIN           a <bin dir> that `build` wrote with the same PROXY_BUILD: `start`
#                        copies its binaries and builds nothing
#   SCRO_PROXY_TEST_UPSTREAM, SCRO_PROXY_TEST_UPSTREAM_CA, SCRO_PROXY_TEST_UPSTREAM_STRICT   passed to the test build
#   SCRO_PROXY_PASSKEY_OFFERS   passed to the proxy process; "on" only for a test or the canary box
#   SCRO_PROXY_BREACH_CANARIES  passed to the proxy process; "on" to enable breach-detection canaries
#   SCRO_PROXY_PG_BROKER        passed to the proxy process; "on" to enable named PostgreSQL broker
#   SCRO_PROXY_SSH_BROKER       passed to the proxy process; "off" signs no SSH logins (default: on)
#   SCRO_PROXY_TEST_CLOCK_FILE  offset in seconds for the test build's clock
#   SCRO_GATE_SEAM_SECRET   the seam secret; default: a fresh random one
#   SCRO_GATE_ORIGIN       logical UI origin for both processes, independent of the listener
#   SCRO_GATE_PUSH_RELAY_URL   push relay URL for the gate process; default: "off"
#   SCRO_GATE_PORT PROXY_LISTEN_PORT PROXY_VAULT_PORT PROXY_FETCH_PORT   default 3000 8080 8081 8082
#
# `start` writes into the work dir: bin/, proxy-data/, scro.db, proxy.log,
# gate.log, the pids, settings.sh, which `restart` reads, and topology.sh,
# which exports every address and the secret for the next step
# (`source "$work/topology.sh"`).
#
# An end-to-end run against a fake GitHub (proxy/agent_docs/local-e2e.md):
#   1. Serve the fake GitHub and make its CA (local-e2e.md step 2).
#   2. PROXY_BUILD=test SCRO_PROXY_TEST_UPSTREAM=api.github.com=127.0.0.1:9443,github.com=127.0.0.1:9443,uploads.github.com=127.0.0.1:9443 \
#      SCRO_PROXY_TEST_UPSTREAM_CA=<its CA> deploy/run-local.sh start "$work"
#   3. source "$work/topology.sh"
#      "$work/bin/scro-proxy-testkit" bootstrap --admin "$PROXY_VAULT_URL" --origin "$PROXY_VAULT_ORIGIN" \
#        --log "$PROXY_LOG" --state "$work/testkit/state.json" --github-token ghp_fake --agent-id scro-e2e \
#        --gate github --cidr 127.0.0.1/32 --proxy "$PROXY_LISTEN_ADDR" --window 1h --ttl 24h
#      The credential it stores is github-main. The gate reads GitHub with it as
#      the proxy process's one GitHub credential (C149).
#   4. Send requests through the proxy as in local-e2e.md step 5. Each one reaches
#      the gate process's /v1/authorize; a lookup goes back through the fetch listener.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
export PATH=$HOME/.local/go/bin:$PATH

# stop_one <work dir> <gate|proxy> sends SIGTERM and waits up to 10 s for the
# process to exit. One still running then is killed, and stop_one returns 1:
# it does not stop on SIGTERM as docker stop needs.
stop_one() {
  local work=$1 name=$2 pid status=0
  if [ -f "$work/$name.pid" ]; then
    pid=$(cat "$work/$name.pid")
    if kill "$pid" 2>/dev/null; then
      for _ in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
      if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
        echo "$name ($pid) did not stop within 10 s of SIGTERM; killed it" >&2
        status=1
      else
        echo "stopped $name ($pid)"
      fi
    fi
    rm -f "$work/$name.pid"
  fi
  return $status
}

stop() {
  local work=$1 status=0
  stop_one "$work" gate || status=1
  stop_one "$work" proxy || status=1
  return $status
}

wait_for() { # wait_for <what> <url> <log>
  for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null "$2" 2>/dev/null; then return 0; fi
    sleep 0.5
  done
  echo "$1 did not answer at $2; last lines of $3:" >&2
  tail -20 "$3" >&2
  return 1
}

# build <bin dir> <proxy source>
build() {
  local bin=$1 broker_dir=$2
  echo "building the proxy process from $broker_dir"
  mkdir -p "$bin"
  if [ "${PROXY_BUILD:-}" = test ]; then
    (cd "$broker_dir" && CGO_ENABLED=0 go build -trimpath -tags proxytest -o "$bin/scro-proxy-test" ./cmd/scro-proxy &&
      CGO_ENABLED=0 go build -trimpath -o "$bin/scro-proxy-testkit" ./cmd/scro-proxy-testkit)
  else
    (cd "$broker_dir" && CGO_ENABLED=0 go build -trimpath -o "$bin/scro-proxy" ./cmd/scro-proxy)
  fi

  echo "building the gate process"
  (cd "$repo" && bun install --frozen-lockfile >/dev/null && bun run --filter @scro/web build >/dev/null)
}

# start_proxy <work dir> starts the proxy process with settings.sh; its log
# goes on in proxy.log.
start_proxy() {
  local work=$1
  # shellcheck source=/dev/null
  . "$work/settings.sh"
  local admission=()
  if [ -n "${proxy_fence_path:-}" ]; then
    admission=("SCRO_PROXY_FENCE_PATH=$proxy_fence_path" "SCRO_PROXY_ADMISSION_KEY_FILE=$proxy_admission_key_file")
  fi
  # The proxy process refuses unknown SCRO_PROXY_ variables, so it gets exactly these.
  # shellcheck disable=SC2086,SC2154 # fetch_vars is one KEY=value per line; settings.sh sets the rest
  env -i PATH="$PATH" HOME="$HOME" \
    SCRO_PROXY_DATA_DIR="$work/proxy-data" \
    SCRO_PROXY_PROXY_ADDR="127.0.0.1:$proxy_port" \
    SCRO_PROXY_VAULT_ADDR="127.0.0.1:$admin_port" \
    SCRO_PROXY_FETCH_ADDR="127.0.0.1:$fetch_port" \
    SCRO_PROXY_VAULT_ORIGIN=https://vault.test \
    SCRO_PROXY_UI_ORIGIN="${gate_origin:-http://localhost:$gate_port}" \
    SCRO_PROXY_GATE_URL="http://127.0.0.1:${gate_seam_port:-$gate_port}" \
    SCRO_PROXY_SEAM_SECRET="$secret" \
    SCRO_PROXY_AGENT_HOST=scro.agent \
    $fetch_vars ${test_vars[@]+"${test_vars[@]}"} ${admission[@]+"${admission[@]}"} \
    "$broker_bin" serve >>"$work/proxy.log" 2>&1 &
  echo $! >"$work/proxy.pid"
}

# start_gate <work dir> starts the gate process with settings.sh over the same
# database; its log goes on in gate.log.
start_gate() {
  local work=$1
  # shellcheck source=/dev/null
  . "$work/settings.sh"
  local admission=()
  if [ -n "${gate_admission_key_file:-}" ]; then admission=("SCRO_GATE_ADMISSION_KEY_FILE=$gate_admission_key_file"); fi
  # shellcheck disable=SC2154 # settings.sh sets them
  (cd "$repo/apps/web" && exec env -i PATH="$PATH" HOME="$HOME" \
    NODE_ENV=production HOST=127.0.0.1 PORT="$gate_port" \
    SCRO_GATE_ORIGIN="${gate_origin:-http://localhost:$gate_port}" \
    SCRO_GATE_VAULT_URL=https://vault.test \
    SCRO_GATE_DATABASE="$work/scro.db" \
    SCRO_GATE_SEAM_SECRET="$secret" \
    SCRO_GATE_PROXY_FETCH_URL="http://127.0.0.1:$fetch_port" \
    SCRO_GATE_PUSH_RELAY_URL="${gate_push_relay_url:-off}" \
    ${admission[@]+"${admission[@]}"} \
    node node_modules/srvx/bin/srvx.mjs --prod dist/server/server.js >>"$work/gate.log" 2>&1) &
  echo $! >"$work/gate.pid"
}

wait_for_proxy() {
  # shellcheck source=/dev/null
  . "$1/settings.sh"
  # shellcheck disable=SC2154 # settings.sh sets it
  wait_for proxy "http://127.0.0.1:$admin_port/v1/status" "$1/proxy.log"
}

wait_for_gate() {
  # shellcheck source=/dev/null
  . "$1/settings.sh"
  # shellcheck disable=SC2154 # settings.sh sets it
  wait_for gate "http://127.0.0.1:$gate_port/api/health" "$1/gate.log"
}

validate_admission() {
  if [ -z "$proxy_fence_path" ] && [ -z "$proxy_admission_key_file" ] && [ -z "$gate_admission_key_file" ]; then return 0; fi
  if [ -n "$proxy_fence_path" ] && [ -n "$proxy_admission_key_file" ] && [ -n "$gate_admission_key_file" ]; then return 0; fi
  if [ "${1:-}" = staged-bootstrap ] && [ -n "$proxy_fence_path" ] && [ -n "$proxy_admission_key_file" ] &&
    [ -z "$gate_admission_key_file" ] && [ ! -e "$work/gate.pid" ]; then return 0; fi
  echo "run-local: set all three Fence and admission-key paths, or leave all three empty" >&2
  return 1
}

write_settings() (
  umask 077
  local file
  file=$(mktemp "$work/settings.XXXXXX")
  trap 'rm -f "$file"' EXIT
  {
    for name in gate_port gate_seam_port gate_origin gate_push_relay_url proxy_port admin_port fetch_port secret broker_bin fetch_vars proxy_fence_path proxy_admission_key_file gate_admission_key_file; do
      printf '%s=%q\n' "$name" "${!name}"
    done
    printf 'test_vars=('
    [ ${#test_vars[@]} -eq 0 ] || printf ' %q' "${test_vars[@]}"
    printf ' )\n'
  } >"$file"
  mv -f "$file" "$work/settings.sh"
)

start() {
  local proxy_fence_path=${SCRO_PROXY_FENCE_PATH:-}
  local proxy_admission_key_file=${SCRO_PROXY_ADMISSION_KEY_FILE:-}
  local gate_admission_key_file=${SCRO_GATE_ADMISSION_KEY_FILE:-}
  validate_admission
  local work=${1:-$(mktemp -d)}
  mkdir -p "$work"
  work=$(cd "$work" && pwd)
  local broker_dir=${SCRO_PROXY_DIR:-$repo/../proxy}
  local gate_port=${SCRO_GATE_PORT:-3000}
  local gate_seam_port=${SCRO_RUN_LOCAL_GATE_SEAM_PORT:-$gate_port}
  case $gate_seam_port in
    *[!0-9]*) echo "run-local: the Gate seam port must be numeric" >&2; return 1 ;;
  esac
  local gate_origin=${SCRO_GATE_ORIGIN:-http://localhost:$gate_port}
  local gate_push_relay_url=${SCRO_GATE_PUSH_RELAY_URL:-off}
  local proxy_port=${PROXY_LISTEN_PORT:-8080}
  local admin_port=${PROXY_VAULT_PORT:-8081}
  local fetch_port=${PROXY_FETCH_PORT:-8082}
  local secret=${SCRO_GATE_SEAM_SECRET:-$(openssl rand -hex 32)}
  local broker_bin=$work/bin/scro-proxy
  [ "${PROXY_BUILD:-}" = test ] && broker_bin=$work/bin/scro-proxy-test

  mkdir -p "$work/bin" "$work/proxy-data"
  chmod 700 "$work/proxy-data"
  if [ -n "${BUILT_BIN:-}" ]; then
    cp "$BUILT_BIN"/* "$work/bin/"
  else
    build "$work/bin" "$broker_dir"
  fi

  local fetch_vars
  fetch_vars=$(grep -E '^SCRO_PROXY_GATE_(GITHUB_FETCH_(QUERIES|PATHS)|AWS_FETCH_(OPERATIONS|PATHS|SUBRESOURCES)|CLOUDFLARE_FETCH_PATHS|RAILWAY_FETCH_QUERIES|FLY_FETCH_PATHS)=' "$repo/deploy/proxy-gate.env.example")
  local test_vars=()
  [ -n "${SCRO_PROXY_TEST_UPSTREAM:-}" ] && test_vars+=("SCRO_PROXY_TEST_UPSTREAM=$SCRO_PROXY_TEST_UPSTREAM")
  [ -n "${SCRO_PROXY_TEST_UPSTREAM_CA:-}" ] && test_vars+=("SCRO_PROXY_TEST_UPSTREAM_CA=$SCRO_PROXY_TEST_UPSTREAM_CA")
  [ -n "${SCRO_PROXY_TEST_UPSTREAM_STRICT:-}" ] && test_vars+=("SCRO_PROXY_TEST_UPSTREAM_STRICT=$SCRO_PROXY_TEST_UPSTREAM_STRICT")
  [ -n "${SCRO_PROXY_TEST_CLOCK_FILE:-}" ] && test_vars+=("SCRO_PROXY_TEST_CLOCK_FILE=$SCRO_PROXY_TEST_CLOCK_FILE")
  [ -n "${SCRO_PROXY_PASSKEY_OFFERS:-}" ] && test_vars+=("SCRO_PROXY_PASSKEY_OFFERS=$SCRO_PROXY_PASSKEY_OFFERS")
  [ -n "${SCRO_PROXY_BREACH_CANARIES:-}" ] && test_vars+=("SCRO_PROXY_BREACH_CANARIES=$SCRO_PROXY_BREACH_CANARIES")
  [ -n "${SCRO_PROXY_PG_BROKER:-}" ] && test_vars+=("SCRO_PROXY_PG_BROKER=$SCRO_PROXY_PG_BROKER")
  [ -n "${SCRO_PROXY_SSH_BROKER:-}" ] && test_vars+=("SCRO_PROXY_SSH_BROKER=$SCRO_PROXY_SSH_BROKER")

  # What start_proxy and start_gate read, here and at a restart. It holds the seam secret.
  write_settings
  : >"$work/proxy.log"
  : >"$work/gate.log"
  start_proxy "$work"
  start_gate "$work"

  wait_for_gate "$work" || { stop "$work"; exit 1; }
  wait_for_proxy "$work" || { stop "$work"; exit 1; }

  cat >"$work/topology.sh" <<EOF
export RUN_LOCAL_WORK=$work
export SCRO_GATE_URL=http://localhost:$gate_port
export PROXY_VAULT_URL=http://127.0.0.1:$admin_port
export PROXY_VAULT_ORIGIN=https://vault.test
export PROXY_LISTEN_ADDR=127.0.0.1:$proxy_port
export PROXY_FETCH_URL=http://127.0.0.1:$fetch_port
export PROXY_BIN=$broker_bin
export PROXY_LOG=$work/proxy.log
export SCRO_GATE_LOG=$work/gate.log
export SCRO_GATE_SEAM_SECRET=$secret
EOF
  chmod 600 "$work/topology.sh"
  cat <<EOF
gate     $work/gate.log    http://localhost:$gate_port
proxy    $work/proxy.log   proxy 127.0.0.1:$proxy_port, vault http://127.0.0.1:$admin_port, fetch 127.0.0.1:$fetch_port
next     source $work/topology.sh
stop     $0 stop $work
EOF
}

# restart <work dir> <proxy|gate>: SIGTERM, then the same process again on
# the same data dir and ports. A proxy process starts locked (proxy D5).
restart() {
  local work=$1 name=$2 status=0
  case $name in
    proxy | gate) ;;
    *) echo "usage: $0 restart <work dir> proxy|gate" >&2; exit 2 ;;
  esac
  local proxy_fence_path="" proxy_admission_key_file="" gate_admission_key_file=""
  local gate_port gate_origin gate_push_relay_url proxy_port admin_port fetch_port secret broker_bin fetch_vars test_vars
  local gate_seam_port=""
  # shellcheck source=/dev/null
  . "$work/settings.sh"
  local old_fence=$proxy_fence_path old_proxy_key=$proxy_admission_key_file old_gate_key=$gate_admission_key_file
  proxy_fence_path=${SCRO_PROXY_FENCE_PATH-$old_fence}
  proxy_admission_key_file=${SCRO_PROXY_ADMISSION_KEY_FILE-$old_proxy_key}
  gate_admission_key_file=${SCRO_GATE_ADMISSION_KEY_FILE-$old_gate_key}
  local admission_mode=""
  if [ "$name" = proxy ] && [ "${SCRO_RUN_LOCAL_ALLOW_STAGED_BOOTSTRAP:-}" = 1 ] &&
    [ -z "$old_fence$old_proxy_key$old_gate_key" ]; then admission_mode=staged-bootstrap; fi
  validate_admission "$admission_mode"
  if { [ "$name" = gate ] && { [ "$proxy_fence_path" != "$old_fence" ] || [ "$proxy_admission_key_file" != "$old_proxy_key" ]; }; } ||
    { [ "$name" = proxy ] && [ "$gate_admission_key_file" != "$old_gate_key" ]; }; then
    echo "run-local: restart cannot change admission paths for the other process" >&2
    return 1
  fi
  stop_one "$work" "$name" || status=1
  write_settings
  "start_$name" "$work"
  "wait_for_$name" "$work" || exit 1
  return $status
}

case ${1:-} in
  start) start "${2:-}" ;;
  build) build "${2:?usage: $0 build <bin dir>}" "${SCRO_PROXY_DIR:-$repo/../proxy}" ;;
  restart) restart "${2:?usage: $0 restart <work dir> proxy|gate}" "${3:?usage: $0 restart <work dir> proxy|gate}" ;;
  stop)
    case ${3:-} in
      gate) stop_one "${2:?usage: $0 stop <work dir> [gate]}" gate ;;
      "") stop "${2:?usage: $0 stop <work dir> [gate]}" ;;
      *) echo "usage: $0 stop <work dir> [gate]" >&2; exit 2 ;;
    esac
    ;;
  *) echo "usage (loopback dev/e2e only): $0 start [work dir] | build <bin dir> | restart <work dir> proxy|gate | stop <work dir> [gate]" >&2; exit 2 ;;
esac
