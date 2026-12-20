#!/usr/bin/env bash
# check-release-build.sh RELEASE [SCRODEMO]
#
# Proves that RELEASE, a scro-proxy binary, is a release build
# (docs/design/native-app.md §8.3): its build info names no scrodemo tag, it
# holds none of the review demo's code, which only a build with that tag
# compiles, and its serve refuses each SCRO_PROXY_DEMO_ variable, naming it,
# before it reads anything else.
# SCRODEMO, the same source built with -tags scrodemo, is the control: each
# marker must be in it, so the check cannot pass by looking for a name the
# demo code no longer has. make check-release runs both; CI runs it on the
# binary of the proxy image too.
set -euo pipefail

# Strings only the scrodemo files hold: the switches' names, the audit record
# kind, and two function names of the demo code.
markers=(
  SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS
  SCRO_PROXY_DEMO_HOST
  review_demo.passkey_add
  SealAppVaultKeyForReviewDemo
  AcceptAppOffersForReviewDemo
)

release=${1:?usage: check-release-build.sh RELEASE [SCRODEMO]}
demo=${2:-}
fail() {
  echo "check-release-build: $*" >&2
  exit 1
}
# The build info go build writes into every binary, stripped or not, names
# the tags it built with.
names_tag() { grep -aqE -- '-tags=[^[:space:]]*scrodemo' "$1"; }

if [ -n "$demo" ]; then
  names_tag "$demo" || fail "the build info of the scrodemo build $demo does not name the tag"
  for m in "${markers[@]}"; do
    grep -qaF -- "$m" "$demo" || fail "the scrodemo build $demo lacks $m: update the markers to the demo code"
  done
  out=$(env -i SCRO_PROXY_DEMO_HOST=demo.example.com "$demo" serve 2>&1) && fail "the scrodemo build $demo started with only SCRO_PROXY_DEMO_HOST set"
  grep -qF 'SCRO_PROXY_DEMO_HOST is set without SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS' <<<"$out" ||
    fail "the scrodemo build $demo did not refuse SCRO_PROXY_DEMO_HOST alone: $out"
fi

! names_tag "$release" || fail "$release was built with the scrodemo tag, as its build info says"
for m in "${markers[@]}"; do
  ! grep -qaF -- "$m" "$release" || fail "$release holds $m: the release build compiles review demo code"
done

for var in SCRO_PROXY_DEMO_ACCEPT_APP_OFFERS=on SCRO_PROXY_DEMO_HOST=demo.example.com; do
  name=${var%%=*}
  out=$(env -i "$var" "$release" serve 2>&1) && fail "$release serve started with $name set"
  grep -qF "$name: this build of scro-proxy has no demo switches" <<<"$out" ||
    fail "$release serve did not refuse $name by name: $out"
done

echo "check-release-build: $release holds no review demo code, and its serve refuses each demo switch by name"
