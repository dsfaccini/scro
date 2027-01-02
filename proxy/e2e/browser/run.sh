#!/usr/bin/env bash
# The vault page's browser check: the real proxy process and relay, the fake
# gate process and Caddy (fakes.mjs), and headless Chromium with a CDP virtual
# authenticator holding the testkit's passkey (browser.mjs).
#
#   e2e/browser/run.sh OUT    from proxy/, after make build build-testkit
#
# OUT holds the logs, result.json and shots/. gate/scripts/headless-chromium.sh
# installs Chromium and, on a host without libnspr4 and libnss3, unpacks them
# under SCRO_GATE_CHROMIUM_LIBS.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
proxy=$(cd "$here/../.." && pwd)
chromium="$proxy/../gate/scripts/headless-chromium.sh"
vectors="$proxy/docs/testdata/render-model.json"
work=$1
secret=0123456789abcdef0123456789abcdef-browser-check

rm -rf "$work/data" "$work/testkit" "$work/tls" "$work/shots" "$work/agent-home" "$work/fakes.jsonl"
mkdir -p -m 700 "$work/data" "$work/testkit" "$work/tls"
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

# Caddy's certificate for https://broker.test and fake upstreams for key checks; the browser ignores HTTPS errors.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=broker.test -addext subjectAltName=DNS:broker.test,DNS:api.github.com,DNS:api.cloudflare.com,DNS:api.elevenlabs.io,DNS:openrouter.ai,DNS:api.deepseek.com,DNS:api.openai.com,DNS:api.anthropic.com,DNS:sts.amazonaws.com \
  -keyout "$work/tls/tls.key" -out "$work/tls/tls.crt" 2>/dev/null

serve() {
  env -i PATH=/usr/bin:/bin \
    SCRO_PROXY_DATA_DIR="$work/data" \
    SCRO_PROXY_PROXY_ADDR=127.0.0.1:62080 \
    SCRO_PROXY_VAULT_ADDR=127.0.0.1:62081 \
    SCRO_PROXY_FETCH_ADDR=127.0.0.1:62082 \
    SCRO_PROXY_VAULT_ORIGIN=https://broker.test \
    SCRO_PROXY_UI_ORIGIN=https://scro.example \
    SCRO_PROXY_VAULT_TRUSTED_PROXY=127.0.0.1 \
    SCRO_PROXY_GATE_URL=http://127.0.0.1:62787 \
    SCRO_PROXY_SEAM_SECRET=$secret \
    SCRO_PROXY_AGENT_HOST=scro.agent \
    SCRO_PROXY_PASSKEY_OFFERS=on \
    SCRO_EGRESS_IPS=8.8.4.4,2001:4860:4860::8844 \
    SCRO_PROXY_TEST_UPSTREAM="api.github.com=127.0.0.1:62444,api.cloudflare.com=127.0.0.1:62444,api.elevenlabs.io=127.0.0.1:62444,openrouter.ai=127.0.0.1:62444,api.deepseek.com=127.0.0.1:62444,api.openai.com=127.0.0.1:62444,api.anthropic.com=127.0.0.1:62444,sts.amazonaws.com=127.0.0.1:62444" \
    SCRO_PROXY_TEST_UPSTREAM_CA="$work/tls/tls.crt" \
    "$proxy/bin/scro-proxy-test" serve >>"$work/proxy.log" 2>&1 &
  pids+=($!)
}
: >"$work/proxy.log"
serve
"$proxy/bin/scro-proxy-testkit" bootstrap --admin http://127.0.0.1:62081 --origin https://broker.test \
  --log "$work/proxy.log" --state "$work/testkit/state.json" --github-token ghp_fake_browser_check --credential-id github-octo \
  --agent-id laptop-claude --gate github --cidr 127.0.0.1/32 --proxy 127.0.0.1:62080 --window 1h --ttl 24h >"$work/bootstrap.json"

# Two Cloudflare tokens as stored before the preset named the gate cloudflare
# (C315): no gate, and deny rules that hold two of C99's beside the preset's,
# every method on /memberships/** and on the Pages upload token, which the
# gate decides now. credential.put refuses such a credential, so the testkit
# writes them while the proxy process is stopped.
presets=$(curl -fsS http://127.0.0.1:62081/v1/presets)
kill "${pids[0]}"
wait "${pids[0]}" 2>/dev/null || true
for id in cloudflare-b4g8t2kq cloudflare-r7m3w9xz; do
  node -e '
const [presets, id] = process.argv.slice(1);
const p = JSON.parse(presets).presets.find((x) => x.name === "cloudflare");
const old = ["/client/v4/memberships/**", "/client/v4/accounts/*/pages/projects/*/upload-token"].map((path) => ({ host: "api.cloudflare.com", methods: ["*"], path }));
process.stdout.write(JSON.stringify({ id, secret: `cf-before-gate-${id}`, allow: p.allow, deny: [...p.deny, ...old], inject: p.inject, env: p.env, placeholder: `scro-${id}` }));
' "$presets" "$id" >"$work/testkit/$id.json"
  "$proxy/bin/scro-proxy-testkit" store-before-gate --state "$work/testkit/state.json" --data "$work/data" --credential "$work/testkit/$id.json"
done
serve
for _ in $(seq 50); do curl -fsS http://127.0.0.1:62081/v1/status >/dev/null 2>&1 && break; sleep 0.1; done
"$proxy/bin/scro-proxy-testkit" unlock --state "$work/testkit/state.json" --window 1h
SCRO_GATE_SEAM_SECRET=$secret node "$here/fakes.mjs" "$vectors" "$work/testkit/state.json" "$work/fakes.jsonl" "$work/tls" >"$work/fakes.log" 2>&1 &
pids+=($!)
for _ in $(seq 50); do grep -q "fakes ready" "$work/fakes.log" 2>/dev/null && break; sleep 0.1; done
grep -q "fakes ready" "$work/fakes.log" || { cat "$work/fakes.log" >&2; exit 1; }

set +e
(cd "$here" && timeout 600 "$chromium" node browser.mjs "$work" "$vectors") >"$work/result.json" 2>"$work/browser.err"
status=$?
set -e
node -e '
const r = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
for (const f of r.fail) console.log(`FAIL ${f}`);
for (const c of r.checks.flowCoverage || []) {
  console.log(`ui flow ${c.flow}: ${c.driven} of ${c.of} moves driven`);
  for (const m of c.missing) console.log(`  not driven: ${m}`);
}
' "$work/result.json" 2>/dev/null || tail -n 30 "$work/browser.err" >&2
echo "browser check: $([ $status = 0 ] && echo pass || echo "fail (exit $status)")"
echo "screenshots: $work/shots"
exit $status
