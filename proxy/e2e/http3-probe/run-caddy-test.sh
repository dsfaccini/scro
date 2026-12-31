#!/usr/bin/env bash
# Live Caddy 2.11 + real scro-ingress-fence + http3-probe check.
# Exercises BOTH defense-in-depth layers against real QUIC/HTTP3 traffic:
#   1. Default r21_caddy_config() (`servers { 0rtt off }`) -> MethodGet0RTT returns
#      200, spoofed single/duplicate X-Forwarded-For is replaced with 127.0.0.1,
#      zero 400 responses, and both origins record all 7 forwarded hits.
#   2. Standalone Caddyfile.host without `0rtt off` -> (no_early_data) returns
#      425 Too Early with Used0RTT=true, zero 400 responses, and zero extra
#      backend hits (6 hits per origin from the normal H1/H2/H3 requests only).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
proxy=$(cd "$here/../.." && pwd)
repo=$(cd "$proxy/.." && pwd)
caddyfile_host="$repo/gate/deploy/admission-fence/Caddyfile.host"
scro_host="$repo/gate/deploy/host/scro-host"
caddy_image="${SCRO_TEST_CADDY_IMAGE:-caddy:2.11}"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/scro-h3-caddy.XXXXXXXX")
chmod 755 "$tmp"
sockdir="$tmp/run"
mkdir -m 750 "$sockdir"

pids=()
containers=()
cleanup() {
  for c in "${containers[@]}"; do
    docker rm -f -v "$c" >/dev/null 2>&1 || true
  done
  for p in "${pids[@]}"; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$tmp"
}
trap cleanup EXIT

echo "building scro-ingress-fence and http3-probe..."
(cd "$proxy" && go build -o "$tmp/scro-ingress-fence" ./cmd/scro-ingress-fence)
(cd "$here" && go build -o "$tmp/http3-probe" .)

# Pick free loopback ports (TCP+UDP on https_port, TCP on http_port, gate/vault upstreams).
read -r http_port https_port gate_port vault_port < <(python3 -c '
import socket
def free_tcp():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
def free_tcp_udp():
    for _ in range(50):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u.bind(("127.0.0.1", p))
            s.close()
            u.close()
            return p
        except OSError:
            s.close()
            u.close()
    raise RuntimeError("could not find shared TCP/UDP port")
print(free_tcp(), free_tcp_udp(), free_tcp(), free_tcp())
')

# Create host-only 0600 admission key + enforced fence.json fixture.
python3 -c '
import hashlib, json, os, secrets, sys
tmp = sys.argv[1]
key = secrets.token_bytes(32)
key_path = os.path.join(tmp, "admission.key")
fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "wb") as f:
    f.write(key)
vault_id = hashlib.sha256(b"h3-probe-vault").hexdigest()
witness = hashlib.sha256(b"h3-probe-witness").hexdigest()
fence = {
    "v": 1,
    "vault_id": vault_id,
    "enforcement_mode": "enforced",
    "enforcement_generation": "1",
    "fence_seq": "1",
    "journal_epoch": "1",
    "witness_hash": witness,
}
with open(os.path.join(tmp, "fence.json"), "w") as f:
    json.dump(fence, f)
' "$tmp"

# Start attested R21 stub upstreams for proxy and gate that echo X-Forwarded-For and count hits.
python3 - "$tmp/admission.key" "$tmp/fence.json" "$vault_port" "$gate_port" "$tmp/hits.json" <<'PY' &
import base64, hashlib, hmac, http.server, json, os, secrets, sys, threading

key_path, fence_path, vault_port, gate_port, hits_path = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
adm_key = open(key_path, "rb").read()
fence = json.load(open(fence_path))
vault_id = fence["vault_id"]
witness = fence["witness_hash"]
lock = threading.Lock()
hits = {"gate": 0, "vault": 0}

def write_hits():
    with open(hits_path + ".tmp", "w") as f:
        json.dump(hits, f)
    os.replace(hits_path + ".tmp", hits_path)

write_hits()

def ack_for(role, boot_id, nonce, w_hash):
    msg = "\x00".join(["scro/v1/admission-ack", role, boot_id, nonce, "1", "enforced", w_hash]).encode()
    mac = hmac.new(adm_key, msg, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()

def make_handler(role, health_path, counter_key):
    boot_id = base64.urlsafe_b64encode(secrets.token_bytes(16)).rstrip(b"=").decode()
    w_hash = witness if role == "proxy" else ""
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *args):
            pass
        def do_GET(self):
            if self.path == health_path:
                nonce = self.headers.get("X-Scro-Admission-Nonce", "")
                body = {
                    "ok": True,
                    "r21_device_auth_v1": True,
                    "boot_id": boot_id,
                    "vault_id": vault_id,
                    "mode": "enforced",
                    "enforcement_generation": "1",
                }
                if w_hash:
                    body["fence_witness_hash"] = w_hash
                raw = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if nonce:
                    self.send_header("X-Scro-Admission-Ack", ack_for(role, boot_id, nonce, w_hash))
                self.end_headers()
                self.wfile.write(raw)
                return
            xff_values = self.headers.get_all("X-Forwarded-For") or []
            with lock:
                hits[counter_key] += 1
                write_hits()
            raw = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if len(xff_values) == 1:
                self.send_header("X-Echo-XFF", xff_values[0])
            else:
                self.send_header("X-Echo-XFF", ",".join(xff_values))
            self.end_headers()
            self.wfile.write(raw)
    return Handler

v_srv = http.server.ThreadingHTTPServer(("127.0.0.1", vault_port), make_handler("proxy", "/v1/health", "vault"))
g_srv = http.server.ThreadingHTTPServer(("127.0.0.1", gate_port), make_handler("gate", "/api/health", "gate"))
threading.Thread(target=v_srv.serve_forever, daemon=True).start()
g_srv.serve_forever()
PY
pids+=($!)

# Wait for upstreams.
for _ in $(seq 50); do
  if curl -fsS "http://127.0.0.1:$vault_port/v1/health" >/dev/null 2>&1 &&
     curl -fsS "http://127.0.0.1:$gate_port/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

# Start real scro-ingress-fence on Unix sockets.
"$tmp/scro-ingress-fence" \
  --vault-listen="unix://$sockdir/vault.sock" \
  --gate-listen="unix://$sockdir/gate.sock" \
  --vault-upstream="http://127.0.0.1:$vault_port" \
  --gate-upstream="http://127.0.0.1:$gate_port" \
  --fence="$tmp/fence.json" \
  --admission-key-file="$tmp/admission.key" >"$tmp/fence.log" 2>&1 &
pids+=($!)

for _ in $(seq 50); do
  if [[ -S "$sockdir/vault.sock" && -S "$sockdir/gate.sock" ]]; then break; fi
  sleep 0.1
done
[[ -S "$sockdir/vault.sock" && -S "$sockdir/gate.sock" ]] || { cat "$tmp/fence.log" >&2; exit 1; }

# Extract the real non-tailnet r21_caddy_config() global block from scro-host.
render_caddyfile() {
  local mode=$1 out=$2
  python3 - "$scro_host" "$caddyfile_host" "$mode" "$http_port" "$https_port" "$sockdir" >"$out" <<'PY'
import re, sys
scro_host_path, caddy_host_path, mode, http_port, https_port, sockdir = sys.argv[1:7]
kit = open(scro_host_path).read()
m = re.search(r"r21_caddy_config\(\) \{(.*?)\n  cat \"\$DEPLOY/admission-fence/Caddyfile\.host\"\n\}", kit, re.S)
if not m:
    raise SystemExit("FAIL: could not extract r21_caddy_config() from scro-host")
fn_body = m.group(1)
if "0rtt off" not in fn_body:
    raise SystemExit("FAIL: r21_caddy_config() missing '0rtt off'")

extra = (
    f"\tdefault_bind 127.0.0.1\n"
    f"\thttp_port {http_port}\n"
    f"\thttps_port {https_port}\n"
    f"\tlocal_certs\n"
    f"\tskip_install_trust\n"
)
if mode == "0rtt-off":
    global_block = "{\n\tadmin off\n" + extra + "\tservers {\n\t\t0rtt off\n\t}\n}\n\n"
elif mode == "no-early-data":
    global_block = "{\n\tadmin off\n" + extra + "}\n\n"
else:
    raise SystemExit(f"unknown mode {mode}")

site_blocks = open(caddy_host_path).read()
site_blocks = site_blocks.replace("/run/scro-ingress-fence/", sockdir + "/")
sys.stdout.write(global_block + site_blocks)
PY
}

read_hits() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d["gate"], d["vault"])' "$tmp/hits.json"
}

run_case() {
  local mode=$1 expect_early=$2 want_delta=$3
  local cname="scro-h3-probe-${mode}-$$"
  local cfg="$tmp/Caddyfile.$mode"
  local xdg_data="$tmp/caddy-data-$mode"
  local xdg_cfg="$tmp/caddy-cfg-$mode"
  mkdir -p "$xdg_data" "$xdg_cfg"
  render_caddyfile "$mode" "$cfg"

  read -r g_before v_before < <(read_hits)
  echo "=== mode=$mode (expect early data=$expect_early) ==="
  local user_args=()
  if ! docker info --format '{{json .SecurityOptions}}' 2>/dev/null | grep -q 'name=rootless'; then
    user_args=(--user "$(id -u):$(id -g)")
  fi

  docker run -d --name "$cname" --network host \
    "${user_args[@]}" \
    -e SCRO_GATE_HOST=gate.example.test \
    -e SCRO_VAULT_HOST=vault.example.test \
    -e XDG_DATA_HOME=/data \
    -e XDG_CONFIG_HOME=/config \
    -v "$cfg:/etc/caddy/Caddyfile:ro" \
    -v "$sockdir:$sockdir" \
    -v "$xdg_data:/data" \
    -v "$xdg_cfg:/config" \
    "$caddy_image" caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
  containers+=("$cname")

  for _ in $(seq 80); do
    if curl --noproxy '*' -ksf --max-time 1 \
      --resolve "gate.example.test:$https_port:127.0.0.1" \
      "https://gate.example.test:$https_port/api/probe" >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
  read -r g_ready v_ready < <(read_hits)
  local ready_delta_g=$((g_ready - g_before))
  local ready_delta_v=$((v_ready - v_before))
  if (( ready_delta_g == 0 )); then
    docker logs "$cname" >&2 || true
    cat "$tmp/fence.log" >&2 || true
    echo "FAIL: Caddy ($mode) never became ready" >&2
    exit 1
  fi

  "$tmp/http3-probe" \
    --gate-url "https://gate.example.test:$https_port/api/probe" \
    --vault-url "https://vault.example.test:$https_port/v1/probe" \
    --resolve "gate.example.test=127.0.0.1:$https_port" \
    --resolve "vault.example.test=127.0.0.1:$https_port" \
    --insecure \
    --expect-early-data-status "$expect_early" \
    --xff-echo-header X-Echo-XFF \
    --expect-xff 127.0.0.1

  read -r g_after v_after < <(read_hits)
  local dg=$((g_after - g_ready))
  local dv=$((v_after - v_ready))
  if [[ $dg -ne $want_delta || $dv -ne $want_delta ]]; then
    echo "FAIL ($mode): expected delta ($want_delta, $want_delta) backend hits, got ($dg, $dv)" >&2
    docker logs "$cname" >&2 || true
    exit 1
  fi
  echo "ok  mode=$mode backend hit deltas: gate=$dg vault=$dv (expected $want_delta)"

  docker rm -f -v "$cname" >/dev/null
  # Remove stopped container from tracking array.
  local next=()
  for c in "${containers[@]}"; do [[ $c == "$cname" ]] || next+=("$c"); done
  containers=("${next[@]}")
}

run_case "0rtt-off" 200 7
run_case "no-early-data" 425 6
echo "PASS: live Caddy 2.11 + scro-ingress-fence + http3-probe (both 0rtt-off and no-early-data)"
