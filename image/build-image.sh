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
CADDY_IMAGE=caddy@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
# The digests name multi-arch indexes, proxy/Dockerfile's Go among them. The VM image is amd64 only.
PLATFORM=linux/amd64
GO_IMAGE=golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5
cleanup() {
  docker rm -f -v "$TAG-proxy" "$TAG-gate" "$TAG-tools" "$TAG-caddy" >/dev/null 2>&1 || true
  docker image rm -f "$TAG-proxy:x" "$TAG-gate:x" "$TAG-tools:x" "$TAG-builder:x" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

git -c core.abbrev=12 archive --format=tar "$COMMIT" proxy gate | tar -x -C "$WORK"
cp -a "$HERE" "$WORK/image"
mkdir -p "$WORK/in"

docker build -q --platform "$PLATFORM" --build-arg VERSION="$RELEASE" -t "$TAG-proxy:x" "$WORK/proxy" >/dev/null
docker create --platform "$PLATFORM" --name "$TAG-proxy" "$TAG-proxy:x" >/dev/null
docker cp "$TAG-proxy:/scro-proxy" "$WORK/in/scro-proxy"

# Build static scro-config and claim-relay from this image/ tree.
cat > "$WORK/image/Dockerfile.tools" <<EOF
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod ./
COPY internal ./internal
COPY cmd ./cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/scro-config ./cmd/scro-config \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/claim-relay ./cmd/claim-relay
EOF
docker build -q --platform "$PLATFORM" -f "$WORK/image/Dockerfile.tools" -t "$TAG-tools:x" "$WORK/image" >/dev/null
docker create --platform "$PLATFORM" --name "$TAG-tools" "$TAG-tools:x" >/dev/null
docker cp "$TAG-tools:/out/scro-config" "$WORK/in/scro-config"
docker cp "$TAG-tools:/out/claim-relay" "$WORK/in/claim-relay"

# Copy pinned Caddy 2.11 binary.
docker create --platform "$PLATFORM" --name "$TAG-caddy" "$CADDY_IMAGE" >/dev/null
docker cp "$TAG-caddy:/usr/bin/caddy" "$WORK/in/caddy"

docker build -q --platform "$PLATFORM" -f "$WORK/gate/apps/web/Dockerfile" --build-arg VERSION="$RELEASE" -t "$TAG-gate:x" "$WORK/gate" >/dev/null
docker create --platform "$PLATFORM" --name "$TAG-gate" "$TAG-gate:x" >/dev/null
docker export -o "$WORK/in/rootfs.tar" "$TAG-gate"

cp "$WORK/gate/deploy/proxy-gate.env.example" "$WORK/in/proxy-gate.env"
printf '%s\n' "$RELEASE" > "$WORK/in/release"
printf '%s\n' "$COMMIT" > "$WORK/in/commit"

docker build -q --platform "$PLATFORM" -t "$TAG-builder:x" "$HERE" >/dev/null
sb_mounts=()
if [ -n "${SCRO_SB_KEY:-}" ] || [ -n "${SCRO_SB_CERT:-}" ]; then
  if [ -z "${SCRO_SB_KEY:-}" ] || [ -z "${SCRO_SB_CERT:-}" ]; then
    echo "build-image.sh: set both SCRO_SB_KEY and SCRO_SB_CERT for a Secure Boot UKI build" >&2
    exit 1
  fi
  sb_mounts=(-v "$(cd "$(dirname "$SCRO_SB_KEY")" && pwd)/$(basename "$SCRO_SB_KEY"):/sb/sb.key:ro"
             -v "$(cd "$(dirname "$SCRO_SB_CERT")" && pwd)/$(basename "$SCRO_SB_CERT"):/sb/sb.crt:ro")
fi
docker run --rm --platform "$PLATFORM" -v "$WORK/in:/in:ro" "${sb_mounts[@]}" -v "$OUT:/out" "$TAG-builder:x"
