# Azure encfs sidecar

Build recipe and tests for the Azure encrypted filesystem sidecar
used on confidential containers.

It builds `get-snp-report`, `azmount`, and `remotefs` from
`microsoft/confidential-sidecar-containers` pinned at `v2.16`
(`13512be5f66d631887a06a64d2940d75687b18c5`), with `encfs-v2.16.patch` verified
by SHA-256 and applied cleanly before compiling. Upstream source tarball, patch,
and container base image digests are pinned in `upstream.conf`; Azure Linux
runtime RPMs are updated with `tdnf` at image build time.

## What `encfs-v2.16.patch` changes

1. **Dirty-block eviction safety (`cmd/azmount/filemanager/cache.go`):**
   - Tracks modified blocks explicitly in a dirty map instead of relying on
     `golang-lru`'s eviction callback, which removes an entry before calling the
     callback and panics on upload failure.
   - Evicts clean blocks without uploading.
   - Downloads a missing block before evicting, and retains dirty blocks in
     cache (still marked dirty) whenever an upload fails on eviction or
     `ClearCache`, so writes are never silently dropped or corrupted.
   - Checks block bounds before mutating or evicting, rejects writes on
     read-only caches, and copies read ranges under the cache mutex.
2. **Spanning-block I/O (`cmd/azmount/filemanager/cache.go`):**
   - Supports reads (`GetBytes`) and writes (`SetBytes`) that cross cache block
     boundaries, matching requests sent by the Linux loop device.
3. **In-TEE blank-blob formatting (`cmd/remotefs/azurefs.go`, `cmd/remotefs/format.go`):**
   - Probes the first MiB of the mounted image (failing closed if shorter),
     attaches a loop device for `cryptsetup`, formats all-zero images as
     LUKS2 + ext4 inside the TEE with the released key, and detaches the loop
     device if formatting or opening fails.

## Entrypoint

`encfs-init.sh` validates `EncfsSideCarArgs`, runs `remotefs`, verifies that
`/mnt/remote/.filesystem-0` is an active mountpoint and `/mnt/remote/share`
resolves to it, and on first boot creates the data directories (`proxy`, `gate`,
`caddy/data`, `caddy/config`, `seam`) and writes a matching 32-byte hex seam
secret atomically to `seam/proxy` (mode `0600`, UID `65532`) and `seam/gate`
(mode `0600`, UID `1000`) before atomically creating `.scro-init`. Empty seam
files are regenerated before `.scro-init` is written. Its keepalive loop exits
non-zero if the mount disappears or `azmount` stops running. On
`SIGTERM`/`SIGINT` it disarms signal traps, syncs, retries unmounting
`/mnt/remote/.filesystem-0` in a bounded loop until it succeeds, and then closes
`remote-crypt-0`.

## Build and test

```sh
# Validate Dockerfile pins, patch metadata, and encfs-init.sh behavior (no Docker):
cd image && go test -race ./azure-encfs

# Apply patch to pinned upstream v2.16 and run Go vet/race tests in pinned builder:
image/azure-encfs/test.sh

# Build the container image:
image/azure-encfs/build.sh --tag scro-azure-encfs:v2.16
```

`upstream.conf` is the single source of truth for the pinned upstream commit,
tarball SHA-256, patch SHA-256, and container base image digests.
`recipe_test.go` verifies that `Dockerfile` matches `upstream.conf` and the
actual SHA-256 of `encfs-v2.16.patch`.
