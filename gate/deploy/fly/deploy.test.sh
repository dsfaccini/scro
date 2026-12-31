#!/usr/bin/env bash
# deploy.sh against stand-in curl and flyctl that keep the apps, volumes, addresses and secrets in files:
# a first run creates everything and deploys the three apps, a second run creates nothing, keeps
# the seam secret and deploys again, and bad values stop it before any fly call.
#
#   gate/deploy/fly/deploy.test.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
fail() { echo "FAIL: $*" >&2; exit 1; }

t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir -p "$t/scro/gate/deploy/fly" "$t/scro/proxy" "$t/bin" "$t/state"
cp "$here/deploy.sh" "$t/scro/gate/deploy/fly/"
cp "$here/../proxy-gate.env.example" "$t/scro/gate/deploy/"
touch "$t/state/apps" "$t/state/volumes" "$t/state/ips"

# The stand-in: every call's arguments go to calls, a secret's value only to secrets-<app>.
cat >"$t/bin/fly" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
s=$STATE
echo "$*" >>"$s/calls"
arg() { local want=$1; shift; while (($#)); do [[ $1 == "$want" ]] && { echo "$2"; return; }; shift; done; }
app=$(arg -a "$@")
case "$1 $2" in
  "apps create") echo "$3" >>"$s/apps" ;;
  "volumes list")
    echo "["
    awk -v a="$app" '$1 == a { print "    {\n        \"id\": \"vol_" NR "\",\n        \"name\": \"" $2 "\"\n    }" }' "$s/volumes"
    echo "]" ;;
  "volumes create") echo "$app $3" >>"$s/volumes" ;;
  "ips list")
    echo "["
    awk -v a="$app" '$1 == a { print "    {\n        \"ID\": \"ip_" NR "\",\n        \"Address\": \"" $3 "\",\n        \"Type\": \"" $2 "\",\n        \"Region\": \"global\"\n    }," }' "$s/ips"
    echo "]" ;;
  "ips allocate-v4") n=$(($(wc -l <"$s/ips") + 1)); echo "$app v4 203.0.113.$n" >>"$s/ips" ;;
  "ips allocate-v6") n=$(($(wc -l <"$s/ips") + 1)); echo "$app v6 2001:db8::$n" >>"$s/ips" ;;
  "secrets list") [[ ! -e $s/secrets-$app ]] || cut -d= -f1 "$s/secrets-$app" ;;
  "secrets import") cat >>"$s/secrets-$app" ;;
  "deploy "*)
    c=$(arg -c "$@")
    [[ -f $c ]] || { echo "no $c in $PWD" >&2; exit 1; }
    echo "$(basename "$PWD") ${*:2}" >>"$s/deploys" ;;
  *) echo "unexpected: fly $*" >&2; exit 1 ;;
esac
EOF
cat >"$t/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
s=$STATE
echo "curl $*" >>"$s/calls"
header=$(cat)
[[ $header == 'header = "Authorization: Bearer stub-fly-placeholder"' ]] || {
  echo "unexpected curl config header" >&2; exit 1
}
[[ $* == '-q --silent --show-error --max-time 120 --config - --write-out \n%{http_code} https://api.machines.dev/v1/apps/'* ||
   $* == '-q --silent --show-error --max-time 120 --config - --write-out \n%{http_code} https://api.fly.io/api/v1/organizations' ]] || {
  echo "unexpected curl args: $*" >&2; exit 1
}
url=${*: -1}
if [[ $url == 'https://api.fly.io/api/v1/organizations' ]]; then
  printf '{"organizations":[{"slug":"personal","raw_slug":"%s"}]}
200' "${APP_ORG_SLUG:-personal}"
  exit 0
fi
app=${url##*/}
if grep -qx "$app" "$s/apps"; then
  printf '{"id":"app_%s","name":"%s","organization":{"slug":"%s"}}
200' "$app" "$app" "${APP_ORG_SLUG:-personal}"
else
  printf '{"error":"app not found"}
404'
fi
EOF
chmod +x "$t/bin/fly" "$t/bin/curl"
export PATH=$t/bin:$PATH STATE=$t/state FLY_API_TOKEN=stub-fly-placeholder

run() { "$t/scro/gate/deploy/fly/deploy.sh" "$@"; }
good=(--prefix you --region fra --gate-host scro.example.com --vault-host vault.example.com)

for bad in "--prefix you --region fra --gate-host scro.example.com" \
  "--prefix you --region fra --gate-host vault.example.com --vault-host vault.example.com" \
  "--prefix you --region fra --gate-host a.vault.example.com --vault-host vault.example.com" \
  "--prefix you --region fra --gate-host scro.example.com --vault-host vault.example.com --telemetry yes" \
  "--prefix You --region fra --gate-host scro.example.com --vault-host vault.example.com"; do
  # shellcheck disable=SC2086 # the flags split on purpose
  if run $bad 2>/dev/null; then fail "accepted: $bad"; fi
done
[[ ! -e $t/state/calls ]] || fail "bad values reached fly or curl"
if FLY_API_TOKEN='' run "${good[@]}" 2>/dev/null; then fail "accepted empty FLY_API_TOKEN"; fi
[[ ! -e $t/state/calls ]] || fail "empty FLY_API_TOKEN reached fly or curl"

out=$(run "${good[@]}" -- --buildkit-addr tcp://127.0.0.1:1234)

[[ $(cat "$t/state/apps") == $'you-gate\nyou-proxy\nyou-caddy' ]] || fail "apps: $(cat "$t/state/apps")"
! grep -q 'stub-fly-placeholder' "$t/state/calls" || fail "the Fly token is in a command line"
! grep -q '^apps list' "$t/state/calls" || fail "called org-wide apps list"
[[ $(head -n 3 "$t/state/calls" | grep -c '^curl ') -eq 3 ]] || fail "app lookups did not precede creates"
[[ $(cat "$t/state/volumes") == $'you-gate gate_data\nyou-proxy proxy_data\nyou-caddy caddy_data' ]] ||
  fail "volumes: $(cat "$t/state/volumes")"
[[ $(cat "$t/state/ips") == $'you-proxy v4 203.0.113.1\nyou-proxy v6 2001:db8::2\nyou-caddy v4 203.0.113.3\nyou-caddy v6 2001:db8::4' ]] ||
  fail "addresses: $(cat "$t/state/ips")"
grep -q 'ips allocate-v4 -a you-proxy --yes' "$t/state/calls" || fail "the paid IPv4 was not confirmed"

gate_secret=$(sed -n 's/^SCRO_GATE_SEAM_SECRET=//p' "$t/state/secrets-you-gate")
proxy_secret=$(sed -n 's/^SCRO_PROXY_SEAM_SECRET=//p' "$t/state/secrets-you-proxy")
[[ $gate_secret =~ ^[0-9a-f]{64}$ && $gate_secret == "$proxy_secret" ]] || fail "seam secrets differ"
! grep -q "$gate_secret" "$t/state/calls" || fail "the seam secret is in a command line"
! grep -q "$gate_secret" <<<"$out" || fail "the seam secret was printed"
want_lists=$(grep -cE '^SCRO_' "$t/scro/gate/deploy/proxy-gate.env.example")
[[ $(grep -c '^SCRO_PROXY_GATE_' "$t/state/secrets-you-proxy") == "$want_lists" ]] || fail "fetch lists not imported"

deploys=$'gate -c fly.gate.toml --ha=false --no-public-ips --yes --buildkit-addr tcp://127.0.0.1:1234
proxy -c fly.proxy.toml --ha=false --no-public-ips --yes --buildkit-addr tcp://127.0.0.1:1234
gate -c fly.caddy.toml --ha=false --no-public-ips --yes --buildkit-addr tcp://127.0.0.1:1234'
[[ $(cat "$t/state/deploys") == "$deploys" ]] || fail "deploys: $(cat "$t/state/deploys")"

grep -qx '  SCRO_GATE_ORIGIN = "https://scro.example.com"' "$t/scro/gate/fly.gate.toml" || fail "gate config"
grep -qx '  SCRO_GATE_PROXY_FETCH_URL = "http://you-proxy.internal:8082"' "$t/scro/gate/fly.gate.toml" || fail "gate fetch URL"
grep -qx '  SCRO_GATE_TELEMETRY = "off"' "$t/scro/gate/fly.gate.toml" || fail "telemetry is not off by default"
grep -qx '  SCRO_GATE_DEPLOYMENT = "fly"' "$t/scro/gate/fly.gate.toml" || fail "gate deployment"
grep -qx '  SCRO_PROXY_SELF_ADDRS = "203.0.113.1,2001:db8::2"' "$t/scro/proxy/fly.proxy.toml" || fail "proxy self addresses"
grep -qx '  SCRO_PROXY_VAULT_ORIGIN = "https://vault.example.com"' "$t/scro/proxy/fly.proxy.toml" || fail "vault origin"
[[ $(grep -c '^\[\[services\]\]' "$t/scro/gate/fly.caddy.toml") == 2 ]] || fail "Caddy services"
grep -qx '  local_path = "deploy/Caddyfile"' "$t/scro/gate/fly.caddy.toml" || fail "Caddyfile path"
grep -qx '  scro.example.com A 203.0.113.3' <<<"$out" || fail "DNS records: $out"
grep -qx '  vault.example.com AAAA 2001:db8::4' <<<"$out" || fail "DNS records: $out"

cp "$t/state/apps" "$t/apps.1"
run "${good[@]}" --telemetry local >/dev/null
grep -qx '  SCRO_GATE_TELEMETRY = "local"' "$t/scro/gate/fly.gate.toml" || fail "--telemetry was not written"
[[ $(cat "$t/state/apps") == $(cat "$t/apps.1") && $(wc -l <"$t/state/volumes") -eq 3 && $(wc -l <"$t/state/ips") -eq 4 ]] ||
  fail "the second run created again"
[[ $(grep -c '^SCRO_GATE_SEAM_SECRET=' "$t/state/secrets-you-gate") == 1 ]] || fail "the second run set a new seam secret"
[[ $(grep -c '^SCRO_PROXY_GATE_' "$t/state/secrets-you-proxy") == $((2 * want_lists)) ]] || fail "the second run kept old fetch lists"
[[ $(wc -l <"$t/state/deploys") -eq 6 ]] || fail "the second run did not deploy every app"

# Rerun when /v1/apps returns the personal org's raw_slug instead of "personal".
: >"$t/state/calls"
APP_ORG_SLUG=you-personal-42 run "${good[@]}" >/dev/null
[[ $(grep -c 'api.fly.io/api/v1/organizations' "$t/state/calls") -eq 1 ]] ||
  fail "expected one cached organizations lookup: $(cat "$t/state/calls")"
[[ $(wc -l <"$t/state/deploys") -eq 9 ]] || fail "the raw_slug rerun did not deploy every app"
! grep -q '^apps create' "$t/state/calls" || fail "the raw_slug rerun created an app"

# A mismatched --org must still fail before any fly call.
: >"$t/state/calls"
if APP_ORG_SLUG=you-personal-42 run "${good[@]}" --org other-org 2>/dev/null; then
  fail "accepted mismatched --org"
fi
! grep -vq '^curl ' "$t/state/calls" || fail "mismatched --org reached fly: $(cat "$t/state/calls")"

# A checkout builds both images; a deploy bundle, which holds no proxy source, deploys the release's.
grep -qx '  dockerfile = "apps/web/Dockerfile"' "$t/scro/gate/fly.gate.toml" || fail "a checkout does not build the gate"
! grep -q '^\[build\]' "$t/scro/proxy/fly.proxy.toml" || fail "a checkout names a proxy image"
rm -rf "$t/scro/proxy"
gate_digest=sha256:$(printf 'a%.0s' {1..64}) proxy_digest=sha256:$(printf 'b%.0s' {1..64})
cat >"$t/scro/gate/deploy/release.json" <<EOF
{"images": {"proxy": "ghcr.io/dsfaccini/scro-proxy:9.9.9@$proxy_digest", "gate": "ghcr.io/dsfaccini/scro-gate:9.9.9@$gate_digest"}}
EOF
run "${good[@]}" >/dev/null
[[ $(grep -A1 -x '\[build\]' "$t/scro/gate/fly.gate.toml") == "[build]"$'\n'"  image = \"ghcr.io/dsfaccini/scro-gate@$gate_digest\"" ]] ||
  fail "the bundle's gate image: $(cat "$t/scro/gate/fly.gate.toml")"
[[ $(grep -A1 -x '\[build\]' "$t/scro/proxy/fly.proxy.toml") == "[build]"$'\n'"  image = \"ghcr.io/dsfaccini/scro-proxy@$proxy_digest\"" ]] ||
  fail "the bundle's proxy image: $(cat "$t/scro/proxy/fly.proxy.toml")"
! grep -q dockerfile "$t/scro/gate/fly.gate.toml" || fail "the bundle builds the gate"
: >"$t/state/calls"
echo '{"images": {"proxy": "ghcr.io/dsfaccini/scro-proxy:latest", "gate": "ghcr.io/dsfaccini/scro-gate:latest"}}' >"$t/scro/gate/deploy/release.json"
if run "${good[@]}" 2>/dev/null; then fail "accepted an image without a digest"; fi
[[ ! -s $t/state/calls ]] || fail "an unpinned image reached fly or curl"
printf '{"images": {"proxy": "ghcr.io/dsfaccini/scro-proxy:9.9.9@%s", "gate": "ghcr.io/dsfaccini/scro-gate\\"\\n[env]:9.9.9@%s"}}\n' \
  "$proxy_digest" "$gate_digest" >"$t/scro/gate/deploy/release.json"
if run "${good[@]}" 2>/dev/null; then fail "accepted an image name with TOML metacharacters"; fi
[[ ! -s $t/state/calls ]] || fail "a malformed image name reached fly or curl"

echo "deploy.sh: ok"
