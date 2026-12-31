#!/usr/bin/env bash
# Deploys scro on Fly.io as three apps (gate/docs/deploy/fly.md): <prefix>-gate, <prefix>-proxy and
# <prefix>-caddy, each with a volume, the proxy and Caddy apps with a dedicated IPv4 and an IPv6.
# It writes the three Fly configurations, gate/fly.gate.toml, gate/fly.caddy.toml and
# proxy/fly.proxy.toml, on every run. A run skips the apps, volumes, addresses and seam secret that
# exist, imports the fetch lists again and deploys every app, so running it again with the same values
# finishes a run that stopped or upgrades scro. From a deploy bundle it deploys the release's published
# images; from a checkout it builds both.
#
#   gate/deploy/fly/deploy.sh --prefix you --region fra --gate-host scro.example.com \
#     --vault-host vault.example.com [--org personal] [--telemetry off|local|ask|on] [-- <more fly deploy flags>]
#
# Needs bash, curl, openssl, jq, flyctl and FLY_API_TOKEN for the organization. Flags after -- go to each fly
# deploy, such as --buildkit-addr.
set -euo pipefail

usage() {
  sed -n '/^#   gate\/deploy\/fly\/deploy\.sh/,+1p' "${BASH_SOURCE[0]}" | sed 's/^#   //; s/^# //' >&2
  exit 2
}

org=personal prefix='' region='' gate_host='' vault_host='' telemetry=off
while (($#)); do
  case $1 in
    --prefix) prefix=${2-}; shift 2 ;;
    --region) region=${2-}; shift 2 ;;
    --org) org=${2-}; shift 2 ;;
    --gate-host) gate_host=${2-}; shift 2 ;;
    --vault-host) vault_host=${2-}; shift 2 ;;
    --telemetry) telemetry=${2-}; shift 2 ;;
    --) shift; break ;;
    *) usage ;;
  esac
done
host='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
[[ $prefix =~ ^[a-z0-9][a-z0-9-]*$ && $region =~ ^[a-z]{3}$ && -n $org &&
  $gate_host =~ $host && $vault_host =~ $host && $telemetry =~ ^(off|local|ask|on)$ ]] || usage
[[ $gate_host != "$vault_host" && $gate_host != *".$vault_host" ]] ||
  { echo "The gate host must differ from the vault host and not be below it." >&2; exit 2; }

gate=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
mkdir -p "$gate/../proxy"
proxy=$(cd "$gate/../proxy" && pwd)
g=$prefix-gate p=$prefix-proxy c=$prefix-caddy

# Under scro run, the scoped Fly placeholder goes to curl over stdin.
[[ -n ${FLY_API_TOKEN:-} ]] || { echo "Fly placeholder required; run through scro" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 1; }

# image SERVICE: the release's published image of proxy or gate, by digest.
image() {
  jq -er --arg s "$1" '.images[$s] | capture("^(?<name>[a-z0-9.-]+/[a-z0-9._/-]+):[A-Za-z0-9._-]+@(?<digest>sha256:[0-9a-f]{64})$") | .name + "@" + .digest' \
    "$gate/deploy/release.json"
}
gate_build='  dockerfile = "apps/web/Dockerfile"' proxy_build=''
if [[ -f $gate/deploy/release.json ]]; then
  if ! gate_image=$(image gate) || ! proxy_image=$(image proxy); then
    echo "deploy/release.json names no image by digest" >&2
    exit 1
  fi
  gate_build="  image = \"$gate_image\""
  proxy_build=$'\n[build]\n'"  image = \"$proxy_image\""$'\n'
fi

fly_get() {
  local url=$1
  set +x
  printf 'header = "Authorization: Bearer %s"\n' "$FLY_API_TOKEN" |
    curl -q --silent --show-error --max-time 120 --config - --write-out '\n%{http_code}' "$url"
}

raw_slug=''
lookup_raw_slug() {
  local reply code body
  [[ -z $raw_slug ]] || return 0
  reply=$(fly_get "https://api.fly.io/api/v1/organizations") ||
    { echo "Fly organization lookup transport failed" >&2; exit 1; }
  code=${reply##*$'\n'}
  body=${reply%$'\n'*}
  if [[ $code != 200 ]]; then
    printf 'Fly organization lookup returned HTTP %s\n' "$code" >&2
    if [[ $body =~ apr_[A-Za-z0-9_-]+ ]]; then
      printf 'scro approval %s\n' "${BASH_REMATCH[0]}" >&2
    fi
    exit 1
  fi
  raw_slug=$(jq -r --arg org "$org" '
    [.organizations[]? | select(.slug==$org or .raw_slug==$org) | .raw_slug]
    | map(select(type=="string" and length>0))
    | if length==1 then .[0] else "" end
  ' <<<"$body") || { echo "Fly organization lookup returned invalid JSON" >&2; exit 1; }
}

missing=()
for app in "$g" "$p" "$c"; do
  reply=$(fly_get "https://api.machines.dev/v1/apps/$app") ||
    { printf 'Fly app lookup transport failed for %s\n' "$app" >&2; exit 1; }
  code=${reply##*$'\n'}
  body=${reply%$'\n'*}
  case "$code" in
    200)
      if ! jq -e --arg name "$app" --arg org "$org" \
        '.name==$name and .organization.slug==$org and (.id|type=="string" and length>0)' \
        <<<"$body" >/dev/null; then
        lookup_raw_slug
        if ! { [[ -n $raw_slug ]] &&
          jq -e --arg name "$app" --arg org "$org" --arg raw "$raw_slug" \
            '.name==$name and (.organization.slug==$org or .organization.slug==$raw) and (.id|type=="string" and length>0)' \
            <<<"$body" >/dev/null; }; then
          printf 'Fly app identity or organization mismatch for %s\n' "$app" >&2
          exit 1
        fi
      fi
      ;;
    404)
      jq -e '.error=="app not found"' <<<"$body" >/dev/null ||
        { printf 'Unrecognized Fly 404 response for %s\n' "$app" >&2; exit 1; }
      missing+=("$app")
      ;;
    *)
      printf 'Fly app lookup for %s returned HTTP %s\n' "$app" "$code" >&2
      if [[ $body =~ apr_[A-Za-z0-9_-]+ ]]; then
        printf 'scro approval %s\n' "${BASH_REMATCH[0]}" >&2
      fi
      exit 1
      ;;
  esac
done
if ((${#missing[@]})); then
  for app in "${missing[@]}"; do
    fly apps create "$app" -o "$org"
  done
fi

for pair in "$g gate_data" "$p proxy_data" "$c caddy_data"; do
  read -r app volume <<<"$pair"
  volumes=$(fly volumes list -a "$app" --json)
  grep -Eq "\"name\": *\"$volume\"" <<<"$volumes" ||
    fly volumes create "$volume" -a "$app" -r "$region" -s 1 -y
done

# addrs APP TYPE: the app's addresses of that type (v4 or v6), one per line.
addrs() {
  fly ips list -a "$1" --json |
    awk -v t="$2" -F'"' '$2 == "Address" { a = $4 } $2 == "Type" && $4 == t { print a }'
}
for app in "$p" "$c"; do
  [[ -n $(addrs "$app" v4) ]] || fly ips allocate-v4 -a "$app" --yes
  [[ -n $(addrs "$app" v6) ]] || fly ips allocate-v6 -a "$app"
done

secrets=$(fly secrets list -a "$g"; fly secrets list -a "$p")
if ! grep -q SCRO_GATE_SEAM_SECRET <<<"$secrets" || ! grep -q SCRO_PROXY_SEAM_SECRET <<<"$secrets"; then
  secret=$(openssl rand -hex 32)
  printf 'SCRO_GATE_SEAM_SECRET=%s\n' "$secret" | fly secrets import --stage -a "$g"
  printf 'SCRO_PROXY_SEAM_SECRET=%s\n' "$secret" | fly secrets import --stage -a "$p"
  unset secret
fi
grep -E '^SCRO_' "$gate/deploy/proxy-gate.env.example" | fly secrets import --stage -a "$p"

self_addrs=$( (addrs "$p" v4; addrs "$p" v6) | paste -sd, -)

cat >"$gate/fly.gate.toml" <<EOF
app = "$g"
primary_region = "$region"

[build]
$gate_build

[env]
  SCRO_GATE_ORIGIN = "https://$gate_host"
  SCRO_GATE_VAULT_URL = "https://$vault_host"
  SCRO_GATE_PROXY_FETCH_URL = "http://$p.internal:8082"
  SCRO_GATE_TELEMETRY = "$telemetry"
  SCRO_GATE_DEPLOYMENT = "fly"

[[mounts]]
  source = "gate_data"
  destination = "/data"

[[vm]]
  memory = "512mb"
EOF

cat >"$proxy/fly.proxy.toml" <<EOF
app = "$p"
primary_region = "$region"
$proxy_build
[env]
  SCRO_PROXY_VAULT_ORIGIN = "https://$vault_host"
  SCRO_PROXY_PROXY_HOSTS = "$p.fly.dev"
  SCRO_PROXY_VAULT_PLAINTEXT = "private-network"
  SCRO_PROXY_FETCH_ADDR = ":8082"
  SCRO_PROXY_SELF_ADDRS = "$self_addrs"
  SCRO_PROXY_GATE_URL = "http://$g.internal:3000"
  SCRO_PROXY_AGENT_HOST = "scro.agent"
  SCRO_PROXY_UI_ORIGIN = "https://$gate_host"

[[mounts]]
  source = "proxy_data"
  destination = "/data"

[[services]]
  protocol = "tcp"
  internal_port = 8080
  auto_stop_machines = "off"
  auto_start_machines = false
  min_machines_running = 1
  [[services.ports]]
    port = 8080
EOF

cat >"$gate/fly.caddy.toml" <<EOF
app = "$c"
primary_region = "$region"

[build]
  image = "caddy@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7"

[env]
  SCRO_GATE_HOST = "$gate_host"
  SCRO_VAULT_HOST = "$vault_host"
  SCRO_GATE_UPSTREAM = "$g.internal:3000"
  SCRO_VAULT_UPSTREAM = "$p.internal:8081"

[[files]]
  guest_path = "/etc/caddy/Caddyfile"
  local_path = "deploy/Caddyfile"

[[mounts]]
  source = "caddy_data"
  destination = "/data"
EOF
for port in 80 443; do
  cat >>"$gate/fly.caddy.toml" <<EOF

[[services]]
  protocol = "tcp"
  internal_port = $port
  auto_stop_machines = "off"
  auto_start_machines = false
  min_machines_running = 1
  [[services.ports]]
    port = $port
EOF
done

(cd "$gate" && fly deploy -c fly.gate.toml --ha=false --no-public-ips --yes "$@")
(cd "$proxy" && fly deploy -c fly.proxy.toml --ha=false --no-public-ips --yes "$@")
(cd "$gate" && fly deploy -c fly.caddy.toml --ha=false --no-public-ips --yes "$@")

records=$(for h in "$gate_host" "$vault_host"; do
  addrs "$c" v4 | sed "s/^/  $h A /"
  addrs "$c" v6 | sed "s/^/  $h AAAA /"
done)
cat <<EOF

scro is deployed. Point these records at the Caddy app (at Cloudflare, DNS only):
$records
Caddy gets both certificates once they resolve. Then read the proxy process's setup code:
  fly logs -a $p --no-tail | grep setup_code
and go on with "Set up the proxy process and the gate process" in
https://github.com/dsfaccini/scro/blob/main/gate/docs/deploy/fly.md
EOF
