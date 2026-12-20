- C-forwarder-ca-refresh [setup] `sudo scro setup forwarder --user NAME --refresh-ca SHA256 [--agent ID]` re-pins a forwarded record's proxy CA and refreshes the user's shared home CA without minting or rotating tokens — replacing the proxy CA must not force re-minting machine tokens on forwarded hosts.

The command runs as a separate mode from `--stdin`, `--new-secret`, `--upgrade`
and `--remove`. Before privileged reads it checks the root-owned installed
helper binary and protected token store. Under the forwarder setup lock it
opens private records without following links, verifies each opened file's
type, owner and mode (`0600` or `0400`), refuses unsupported JSON fields so a
rewrite never drops unknown keys, binds filename, `agent_id` and OS user
without echoing unvalidated JSON values in errors, requires `--agent` when
selection is ambiguous, and rejects conflicts where the user's shared home CA
serves another configured proxy endpoint across both forwarded records and
direct profiles in `~/.config/scro/env*` (inspected in the dropped-privilege
helper across both `HTTPS_PROXY` and `https_proxy`, failing closed when a
profile's effective endpoint cannot be determined, and returning endpoint
metadata only). Existing installs whose root-owned
helper predates `inspect-home-endpoints` must run
`sudo scro setup forwarder --user NAME --upgrade` first; otherwise
`--refresh-ca` refuses before writes with that exact instruction.

It reuses `pinnedProxyCA` against the record's stored host and port (sending no
machine token), rechecks the selected record, mode and conflicts before
publication, rewrites only `ca_pem` atomically while preserving the accepted
mode (`0600` or `0400`), and then updates `~/.config/scro/ca.pem` and
`~/.config/scro/certs` through the dropped-privilege helper under
`~/.config/scro/.env-lock` (the same lock `scro setup env --connect`, the
vault's **Without the scro CLI** shell setup command, and the vault's
standalone CA command hold for direct profile and trust publication),
rechecking direct profiles inside the lock before writing so a concurrent
direct setup cannot have its home CA overwritten. Home-writing helpers
(`write-ca-certs`, `write-setup-home`, `write-env`, `rotate-env`) acquire
`.env-lock` in a single atomic `symlink` encoding a per-invocation owner token
(zero window between lock creation and owner marking, colliding atomically with
`mkdir` locks); initial forwarder setup fetches setup lines first, then
rechecks its selected env file, preflight content digest, and shared direct
endpoints under `.env-lock` and publishes the matched CA, certs, and env file
in one serialized `write-setup-home` helper call (distinguishing pre-write
refusals, known partial writes, and unconfirmed outcomes in its error message,
and recovering on retry).
Cancellation is deferred through the bounded helper publication (and the helper
defers `SIGTERM` across lock-holding operations) so `.env-lock` is released
cleanly on normal completion, while the parent enforces an explicit deadline
(`SIGTERM` escalating to `SIGKILL` and reaping `close` before settling) and
invokes dropped-privilege `release-env-lock` to recover only its own dead
helper's symlink lock without touching env files or foreign locks. Read-only
inspection stays cancelable and stops/reaps a held helper before the setup lock
releases. If the home update fails, the validated private
pin stays in place, the error names the conflict, lock, or failing
CA/certificate path while instructing the owner to preserve env files and
forwarder secrets, and retrying the same command completes the home update even
when the private pin already matches. Env files, forwarder config, service units
and the installed binary remain untouched.

The vault page shows the forwarder refresh command alongside the direct CA
command in **Proxy CA replaced**, **CA command**, and **Show setup lines** →
**After the proxy CA changed** (including `--agent` for the selected machine,
and withholding the command if a supplied agent ID fails validation), and
reuses the same verified CA fetch in the minted-token screen. `/v1/status`
captures `ca_hash`, `ca_curve`, and `ca_sha256` from one CA generation under a
single lock (`(*CA).Info()`). The vault page rejects redirected `/v1/ca.pem`
and `/v1/status` fetches, requires both `ca_sha256` and `ca_hash` from that
fresh authenticated `/v1/status` response matched against the fetched DER
SHA-256, withholds CA-bearing output and any raw `/v1/ca.pem` download —
leaving only a retry button — while loading or when verified evidence is
unavailable, and emits fail-stop shell commands that halt and surface partial
state if CA, certs, or env publication fails.
