#!/usr/bin/env bash
# Builds the Azure encfs sidecar image from the pinned upstream tarball and patch.
#
# Usage:
#   image/azure-encfs/build.sh --tag <image:tag> [--platform linux/amd64]
#
# The sidecar reads AMD SEV-SNP reports, so linux/amd64 is the only platform.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=upstream.conf
source "$HERE/upstream.conf"

TAG=""
PLATFORM=linux/amd64
while [ $# -gt 0 ]; do
  case "$1" in
    --tag)
      TAG="${2:?--tag requires an image reference}"
      shift 2
      ;;
    --platform)
      PLATFORM="${2:?--platform requires a platform}"
      shift 2
      ;;
    *)
      echo "usage: $0 --tag <image:tag> [--platform linux/amd64]" >&2
      exit 2
      ;;
  esac
done

if [ -z "$TAG" ]; then
  echo "usage: $0 --tag <image:tag> [--platform linux/amd64]" >&2
  exit 2
fi

echo "${PATCH_SHA256}  ${HERE}/encfs-v2.16.patch" | sha256sum -c -

if [ "$PLATFORM" != linux/amd64 ]; then
  echo "$0: the sidecar builds for linux/amd64 only, not $PLATFORM" >&2
  exit 2
fi

exec docker build \
  --platform "$PLATFORM" \
  --build-arg "BUILDER_IMAGE=${BUILDER_IMAGE}" \
  --build-arg "RUNTIME_IMAGE=${RUNTIME_IMAGE}" \
  --build-arg "CSC_TARBALL_URL=${CSC_TARBALL_URL}" \
  --build-arg "CSC_TARBALL_SHA256=${CSC_TARBALL_SHA256}" \
  --build-arg "PATCH_SHA256=${PATCH_SHA256}" \
  --tag "$TAG" \
  --file "$HERE/Dockerfile" \
  "$HERE/.."
