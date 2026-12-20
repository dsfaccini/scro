#!/bin/bash
# The fly e2e's plain registry client (fly.test.ts): pushes an image of one
# random layer of $3 MiB, a config and a manifest to registry.fly.io/$1:$2
# with curl, through HTTPS_PROXY, as user x with the placeholder
# FLY_API_TOKEN. The proxy process and the registry take the CA in
# SSL_CERT_FILE. Prints each step's status; a refusal's body goes to stderr.
set -euo pipefail
app=$1 tag=$2 mib=$3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
registry=https://registry.fly.io
curlx=(curl -sS --fail-with-body --cacert "$SSL_CERT_FILE" --proxy-cacert "$SSL_CERT_FILE" -u "x:$FLY_API_TOKEN")
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
size() { wc -c < "$1" | tr -d ' '; }

# A blob: start an upload, PATCH the whole body in one chunk, PUT with its digest. Prints the digest.
upload() {
  local file=$1 digest location
  digest="sha256:$(sha256 "$file")"
  location=$("${curlx[@]}" -X POST -D - -o /dev/null "$registry/v2/$app/blobs/uploads/" | tr -d '\r' | awk -F': ' 'tolower($1)=="location"{print $2}')
  [ -n "$location" ] || { echo "the upload start named no location" >&2; return 1; }
  case $location in http*) ;; *) location="$registry$location" ;; esac
  # Each answer's Location carries the upload's _state, which the next call sends back.
  location=$("${curlx[@]}" -X PATCH -H "content-type: application/octet-stream" -H "content-range: 0-$(( $(size "$file") - 1 ))" \
    --data-binary "@$file" -D - -o /dev/null "$location" | tr -d '\r' | awk -F': ' 'tolower($1)=="location"{print $2}')
  [ -n "$location" ] || { echo "the blob patch named no location" >&2; return 1; }
  case $location in http*) ;; *) location="$registry$location" ;; esac
  echo "blob patch done" >&2
  case $location in *\?*) location="$location&digest=$digest" ;; *) location="$location?digest=$digest" ;; esac
  "${curlx[@]}" -X PUT -o /dev/null -w "blob put %{http_code}\n" "$location" >&2
  echo "$digest"
}

head -c $(( mib * 1024 * 1024 )) /dev/urandom > "$work/layer"
printf '{"architecture":"amd64","os":"linux","config":{"Cmd":["/scro-e2e"]},"rootfs":{"type":"layers","diff_ids":[]}}' > "$work/config.json"
layer=$(upload "$work/layer")
config=$(upload "$work/config.json")
printf '{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"mediaType":"application/vnd.docker.container.image.v1+json","size":%s,"digest":"%s"},"layers":[{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","size":%s,"digest":"%s"}]}' \
  "$(size "$work/config.json")" "$config" "$(size "$work/layer")" "$layer" > "$work/manifest.json"
if ! "${curlx[@]}" -X PUT -H "content-type: application/vnd.docker.distribution.manifest.v2+json" --data-binary "@$work/manifest.json" \
  -o "$work/answer" -w "manifest put %{http_code}\n" "$registry/v2/$app/manifests/$tag"; then
  cat "$work/answer" >&2
  exit 1
fi
