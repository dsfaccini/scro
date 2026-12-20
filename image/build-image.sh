#!/usr/bin/env bash
# Builds the scro VM image from one commit of this repo:
#
#   image/build-image.sh <commit> <out dir>
#
# The proxy and gate come from the repo's own Dockerfiles at that commit (proxy/Dockerfile,
# gate/apps/web/Dockerfile); the builder (image/Dockerfile, image/build.sh) turns them into a raw disk image with a
# dm-verity root. Writes <out dir>/scro-vm.raw, manifest.json and the verification files. Removes every container
# and image it made.
set -euo pipefail

COMMIT=$(git rev-parse "${1:?usage: build-image.sh <commit> <out dir>}^{commit}")
OUT=$(mkdir -p "${2:?usage: build-image.sh <commit> <out dir>}" && cd "$2" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
SHORT=${COMMIT:0:12}
RELEASE=$(git describe --tags --always --abbrev=12 "$COMMIT")
WORK=$(mktemp -d "${TMPDIR:-/tmp}/scro-image-build.XXXXXX")
TAG=scro-vm-build-$SHORT-$$
cleanup() {
  docker rm -f "$TAG-proxy" "$TAG-gate" >/dev/null 2>&1 || true
  docker image rm -f "$TAG-proxy:x" "$TAG-gate:x" "$TAG-builder:x" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

git archive --format=tar "$COMMIT" proxy gate | tar -x -C "$WORK"
mkdir -p "$WORK/in"

docker build -q --build-arg VERSION="$RELEASE" -t "$TAG-proxy:x" "$WORK/proxy" >/dev/null
docker create --name "$TAG-proxy" "$TAG-proxy:x" >/dev/null
docker cp "$TAG-proxy:/scro-proxy" "$WORK/in/scro-proxy"

docker build -q -f "$WORK/gate/apps/web/Dockerfile" -t "$TAG-gate:x" "$WORK/gate" >/dev/null
docker create --name "$TAG-gate" "$TAG-gate:x" >/dev/null
docker export -o "$WORK/in/rootfs.tar" "$TAG-gate"

cp "$WORK/gate/deploy/proxy-gate.env.example" "$WORK/in/proxy-gate.env"
printf '%s\n' "$RELEASE" > "$WORK/in/release"
printf '%s\n' "$COMMIT" > "$WORK/in/commit"

docker build -q -t "$TAG-builder:x" "$HERE" >/dev/null
docker run --rm -v "$WORK/in:/in:ro" -v "$OUT:/out" "$TAG-builder:x"
