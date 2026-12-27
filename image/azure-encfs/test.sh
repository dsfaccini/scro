#!/usr/bin/env bash
# Applies encfs-v2.16.patch to the pinned upstream v2.16 source and runs
# gofmt, go vet, and race-enabled unit tests for the patched packages.
#
# Set SCRO_CSC_SRC to an existing checkout at CSC_COMMIT to skip downloading.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=upstream.conf
source "$HERE/upstream.conf"

echo "${PATCH_SHA256}  ${HERE}/encfs-v2.16.patch" | sha256sum -c -

WORK=$(mktemp -d "${TMPDIR:-/tmp}/azure-encfs-test.XXXXXX")
cleanup() {
  rm -rf "$WORK"
}
trap cleanup EXIT

SRC="$WORK/src"
mkdir -p "$SRC"

if [ -n "${SCRO_CSC_SRC:-}" ]; then
  if command -v git >/dev/null 2>&1 && git -C "$SCRO_CSC_SRC" rev-parse HEAD >/dev/null 2>&1; then
    actual=$(git -C "$SCRO_CSC_SRC" rev-parse HEAD)
    if [ "$actual" != "$CSC_COMMIT" ]; then
      echo "azure-encfs/test.sh: SCRO_CSC_SRC is at $actual, want $CSC_COMMIT" >&2
      exit 1
    fi
    git -C "$SCRO_CSC_SRC" archive --format=tar "$CSC_COMMIT" | tar -x -C "$SRC"
  else
    cp -a "$SCRO_CSC_SRC/." "$SRC/"
  fi
else
  curl -fsSL -o "$WORK/csc.tar.gz" "$CSC_TARBALL_URL"
  echo "${CSC_TARBALL_SHA256}  ${WORK}/csc.tar.gz" | sha256sum -c -
  tar -xzf "$WORK/csc.tar.gz" --strip-components=1 -C "$SRC"
fi

patch -d "$SRC" -p1 --batch --forward --fuzz=0 < "$HERE/encfs-v2.16.patch"

GO_CMD='
set -euo pipefail
files="cmd/azmount/filemanager/cache.go cmd/azmount/filemanager/cache_test.go cmd/remotefs/azurefs.go cmd/remotefs/format.go cmd/remotefs/format_test.go"
unformatted=$(gofmt -l $files)
if [ -n "$unformatted" ]; then
  echo "unformatted files:" >&2
  echo "$unformatted" >&2
  exit 1
fi
go vet -mod=vendor ./cmd/azmount/... ./cmd/remotefs/...
go test -v -race -mod=vendor ./cmd/azmount/filemanager ./cmd/remotefs
'

if [ "${SCRO_USE_HOST_GO:-0}" = "1" ]; then
  (cd "$SRC" && bash -c "$GO_CMD")
else
  docker run --rm -v "$SRC:/src:ro" -w /src "$BUILDER_IMAGE" bash -c "$GO_CMD"
fi
