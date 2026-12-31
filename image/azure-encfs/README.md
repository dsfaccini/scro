# Azure encfs sidecar

Build recipe and tests for the Azure encrypted filesystem sidecar
used on confidential containers.

It builds `get-snp-report`, `azmount`, and `remotefs` from
`microsoft/confidential-sidecar-containers` pinned at `v2.16`
(`13512be5f66d631887a06a64d2940d75687b18c5`), with `encfs-v2.16.patch` verified
by SHA-256 and applied cleanly before compiling. Upstream source tarball, patch,
and container base image digests are pinned in `upstream.conf`. The Dockerfile pins
the version of each Azure Linux RPM it adds, and `tdnf` updates the base's own RPMs
at build time. When an update moves a library past a pinned RPM, the build fails:
move the pin. The image is `linux/amd64` only, as SEV-SNP is an AMD feature. The image also carries
`scro-config`, built from this repo's `image/` module.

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

### Public files for the proxy

`caddy` is `65533:65533 0700`, Caddy's own user, because Caddy keeps each TLS private
key beside its certificate: `scro-proxy` cannot read them, and Caddy cannot read
`proxy`, `gate` or the seam secret. Run the Caddy container as `65533:65533` in the same container-group revision as this sidecar image. A disk
whose `caddy` still belongs to root is handed over at the next start. The entrypoint publishes what `scro-proxy` (UID and GID `65532`)
attests to in two directories of mode `0750`, owner `root:65532`:

- `tls-public/vault.crt` and `tls-public/ui.crt`, on the sealed disk: Caddy's current public leaf
  certificates. `scro-config export-public-certs` writes them and never opens a
  `.key` file. Set `ENCFS_VAULT_HOST` and `ENCFS_UI_HOST` to turn the export on;
  the entrypoint refuses to start when only one is set. It retries every 5 seconds
  until Caddy has both certificates, then exports every 30 seconds.
- `/mnt/remote/attest-public/security-policy-base64`, on the volume the
  containers share: the container group's CCE policy, published before the disk
  is mounted, because the proxy reads it once, when the disk appears. The
  utility VM writes it to `$UVM_SECURITY_CONTEXT_DIR/security-policy-base64`, in
  a directory whose random name changes on each container start, so no template
  can name that path. Point `SCRO_PROXY_ATTESTATION_AZURE_CCE_POLICY_FILE` at
  the published copy. The proxy checks its digest against the report's
  `HOST_DATA`.

| Variable | Default | Use |
|---|---|---|
| `ENCFS_VAULT_HOST`, `ENCFS_UI_HOST` | unset | hosts whose certificates are exported |
| `ENCFS_SCRO_CONFIG_BIN` | `/usr/local/bin/scro-config` | exporter binary |
| `ENCFS_CERT_SYNC_INTERVAL` | `30` | seconds between exports |
| `ENCFS_CERT_RETRY_INTERVAL` | `5` | seconds between tries while a certificate is missing |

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
