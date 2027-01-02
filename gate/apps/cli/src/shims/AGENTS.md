# Managed CLI shims (`gate/apps/cli/src/shims/`)

Shared installer, per-CLI shim configurations, and focused tests for managed
commands installed by `scro setup <cli>`. Keep `gate/apps/cli/src/cli.ts`
setup entry points as thin callers of this folder.

## Layout

- `managed-shim.ts` — shared POSIX shim renderer, whole-file shipped-variant
  ownership classification, no-clobber install, capture-verify-restore upgrade
  and removal, `PATH` shadowing scan, consent/decline UX, and `$HOME`-safe
  shell hints.
- `<cli>.ts` — CLI-specific shim configuration (`e2b.ts`, `gh.ts`, `aws.ts`,
  `gcloud.ts`, `cloudflare.ts` for `wrangler` (withholding `cf`), `hcloud.ts`,
  `railway.ts`, `fly.ts` for paired `fly` and `flyctl`; subsequent preset CLIs
  follow the same pattern) declaring command name, invocation body, runtime
  checks, shipped shim bytes, and manual command copy.
- `refresh.ts` — runs the upgraded binary's `scro setup <cli> --shim` after
  `scro self upgrade` for every unmodified shim in `~/.local/bin`; add each new
  CLI's shim to its `shimSetups` table.
- `<cli>.test.ts` — focused tests using synthetic executables, deterministic
  concurrent-replacement hooks, and local synthetic TLS proxies.

## Shim contract

- Every managed shim is a POSIX `/bin/sh` script (`set -eu`, `set -f`) whose
  line 2 starts with `# scro-managed-shim: <command>`.
- **Recursion guard:** check `SCRO_<UPPER>_SHIM_ACTIVE=1` (exit `126`) before
  running anything. Shims whose real CLI can invoke nested commands on the same
  `PATH` (such as `gh` shell aliases or `aws` plugins) use `renderNestedFrameGuard` to compute a
  bounded SHA-256 fingerprint (`s256:<64-hex>`) of `(target, argv)` using only
  trusted fixed-path system SHA-256 binaries (`/usr/bin/sha256sum`,
  `/bin/sha256sum`, `/usr/bin/shasum`, or `/usr/bin/openssl`) invoked in a
  clean minimal child environment via fixed-path `/usr/bin/env` or `/bin/env`
  (`-i PATH=/usr/bin:/bin LC_ALL=C`, isolating interpreter and crypto startup
  variables such as `PERL5OPT`, `PERL5LIB`, `PERLLIB`, and `OPENSSL_CONF` while
  preserving the caller's environment for `scro run`). Never falls back to
  `PATH`, `cksum`, or length heuristics, never exports raw arguments into the
  inherited environment, and avoids per-string `execve` size limits.
  The guard checks the helper's exit status and exact 64-hex digest (failing
  closed with exit `127` when no trusted `env` or SHA-256 binary is present and
  exit `126` on helper error or malformed output), and tracks up to 8 active
  frames (`SCRO_<UPPER>_SHIM_DEPTH` and `SCRO_<UPPER>_SHIM_FRAME_1..8`),
  allowing legitimate nested commands through `scro run` while refusing wrapper
  cycles and self-recursive aliases with exit `126`.
- **Saved-login discovery and local logout (`gh`):** `resolveRealGhOnPath`
  skips relative `PATH` entries and managed `gh` shims (`isManagedShimCandidate`)
  so `scro doctor` and `scro key import` still detect saved logins and always
  bind their local-only logout remediation to the resolved absolute real `gh`
  executable with all four gh token variables unset (`-u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN`)
  and `--no-revoke` (or an unresolved fallback with no bare `gh`). Every
  invocation through the managed `gh` shim itself goes through `scro run` with
  no in-shim flag parsing or pass-through exception.
- **Saved-login revocation (`gcloud`):** `scro doctor` detects saved `gcloud`
  CLI logins directly in the config store even when the managed `gcloud` shim
  is installed, and intentionally withholds a copyable automatic direct-revoke
  one-liner (`gcloudRevokeWithheldFix`) because `gcloud` loads proxy settings
  from user and installation-wide properties files (which can override cleared
  environment variables and change before a pasted command executes) and honors
  Python interpreter/startup variables. Its manual guidance instructs verifying
  no `[proxy]` properties remain, running the absolute `gcloud` binary directly
  outside scro in a clean environment with empty
  `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE=` (overriding `auth/access_token_file`) and
  `CLOUDSDK_CONFIG` / `CLOUDSDK_ACTIVE_CONFIG_NAME` bound to the store, and
  notes that `auth revoke --all` revokes every saved CLI user account's tokens
  on Google's servers as well as locally (separate from a vaulted ADC login). Every
  invocation through the managed `gcloud` shim runs through `scro run`.
- **Saved-login logout (`cloudflare`):** `scro doctor` detects saved `cf` and
  Wrangler OAuth profile files directly even when the managed `wrangler` shim
  is installed, and intentionally withholds a copyable automatic direct-logout
  command (`cfLogoutWithheldFix`, `wranglerLogoutWithheldFix`) because `cf` can
  name another program (such as Cloud Foundry), Wrangler honors Node startup
  and Cloudflare OAuth/proxy variables, and logout depends on the config
  directory, profile name, and storage backend. Its manual guidance instructs
  deleting the reported file directly (and revoking the session in Cloudflare
  if needed) or running the verified absolute binary outside scro in a clean
  environment targeting that config directory and profile. Every invocation
  through the managed `wrangler` shim runs through `scro run`.
- **Target resolution:** walk `PATH` safely (skipping empty entries, resolving
  relative entries, skipping `self` via `=` and `-ef`, and skipping any file
  whose line 2 starts with `# scro-managed-shim: <command>`). Resolve an
  absolute path to the real CLI executable so project-local scripts or
  `package.json` entries cannot hijack lookup.
- **Runtime isolation:** keep the caller's working directory, arguments, stdio,
  and exit status intact while isolating runtime config/preload vectors from
  the working checkout (for Bun: `unset BUN_OPTIONS NODE_OPTIONS` and
  `--config=/dev/null --no-env-file`).
- **Fail closed:** when a required runtime is missing (such as Bun for E2B) or
  when the resolved target cannot be verified for the required runtime (such
  as a shell or binary wrapper for E2B), exit non-zero with installation
  guidance and never fall back to running the real CLI directly outside scro.

## Install and decline UX

- Offer the shim during CLI setup. Interactive runs (`KeyInput.isTTY`) prompt
  before installing unless `--shim` or `--no-shim` was passed.
- **Noninteractive runs** of shim-only setup commands (`scro setup e2b`,
  `scro setup gh`, `scro setup cloudflare`, `scro setup hcloud`,
  `scro setup railway`, `scro setup fly`) require an explicit choice (`--shim`
  to install, `--no-shim` to decline) and write nothing when neither is given.
  Setup commands that also maintain provider config (`scro setup aws`,
  `scro setup gcloud`) preserve bare noninteractive config setup (writing no
  shim when neither `--shim` nor `--no-shim` is given), while refusing
  noninteractive `--dir` without `--shim` or `--no-shim` and invalid `--dir`
  values before touching provider config.
- Declining writes no shim (shim-only commands write nothing; provider-config
  commands such as `scro setup aws` and `scro setup gcloud` still update
  provider config without writing a shim), explains that the ordinary command
  can run outside scro unless the environment is already set up for it, and
  prints the manual command that runs through scro. Provider-config commands
  preflight the shim destination (syntax and directory type) before writing
  provider files, keep the printed config record, and scope any late shim
  refusal to the shim (never claiming "Nothing written" after updating provider
  config).
- `--remove` removes an unmodified managed shim (taking the same `--dir` when
  installed outside `~/.local/bin`). For `scro setup gcloud`, `--remove` works
  without a `gcp` credential or env file, rejects `--project`, and leaves
  gcloud's config, ADC file, and access token file untouched.
- **Fly.io setup (`scro setup fly`):** preflights `--dir` and inspects both
  `fly` and `flyctl` destinations before prompting or mutating either file, so
  a pre-existing wrapper (such as Concourse CI `fly`), symlink, or user edit
  fails closed without half-installing or half-removing the sibling shim. The
  `fly` shim prefers a non-shim `flyctl` on `PATH` and falls back to `fly`
  (skipping both `# scro-managed-shim: fly` and `# scro-managed-shim: flyctl`
  headers); the `flyctl` shim resolves only `flyctl`. Both share the
  `SCRO_FLY_SHIM_*` nested-frame guard and check both `SCRO_FLY_SHIM_ACTIVE`
  and `SCRO_FLYCTL_SHIM_ACTIVE`, catching cross-command `fly <-> flyctl` cycles
  with exit `126`. `scro doctor` checks `FLY_CONFIG_DIR/config.yml` (default
  `~/.fly/config.yml`) logins and WireGuard keys directly on disk; because
  shimmed `fly`/`flyctl` calls run through `scro run` (where `logOut` is denied
  and `FLY_ACCESS_TOKEN` / `FLY_API_TOKEN` are set to placeholders), the person
  runs the real `flyctl` binary outside scro with proxy and `FLY_*` token
  variables unset for `fly auth logout`.
- **Railway setup (`scro setup railway`):** preflights `--dir` and wraps the
  real `railway` binary through `scro run` with `renderNestedFrameGuard("railway")`.
  The shim does not route `railway ssh` (`ssh.railway.com`) or remote
  `railway mcp` (`mcp.railway.com`) through scro; `scro doctor` checks
  `~/.railway/config.json` (which `railway logout` clears locally with no
  network call), `~/.ssh/config` Railway hosts, and Railway MCP entries
  directly on disk.
- **Cloudflare setup (`scro setup cloudflare`):** validates output flags
  (`validateOutputFlags` rejecting `--table` and `--json --table`) and
  preflights `--dir` (`preflightCloudflareShimDir`) before modifying
  `wrangler`. Intentionally withholds a managed `cf` shim (`cfShimWithheldNote`,
  `cfShim: "withheld"` in `--json`) because `cf` collides with non-Cloudflare
  CLIs (such as Cloud Foundry `cf`) and Cloudflare's `cf` launcher delegates
  from the working directory to project-local `node_modules/cf` with the
  inherited environment; existing `cf` binaries on `PATH` are left untouched
  and users are guided to run verified Cloudflare `cf` manually via
  `scro run -- /path/to/cloudflare-cf`.

## Ownership and mutation rules

- **Exact-byte ownership:** classify files strictly by exact complete bytes
  against the current shipped script (`Current`, requiring execute permission;
  a byte-identical non-executable file refuses install with a `chmod 755` fix
  instead of reporting up to date) and any explicitly listed prior shipped
  variants (`ManagedOther`). Never trust a self-attested checksum or header
  prefix alone. A change to any line — shebang, header, comment, or body —
  classifies as `Modified` (or `Unrelated` if the marker prefix itself is
  altered) and is preserved.
- **No symlink following:** inspect with `lstat` and open with `O_NOFOLLOW`.
  Refuse symlinks, non-regular files, unrelated executables, binaries, and
  user-modified shims on both install and `--remove`.
- **No-clobber install (`Absent`):** write and `fsync` a unique temp file in
  the target directory (`O_CREAT|O_EXCL`, `0600` -> `chmod 0755`), then
  publish via POSIX `link(temp, dest)` (`EEXIST` fails closed without
  overwriting any concurrent file or symlink), unlink temp, and `fsync` the
  directory. Refuse if the filesystem does not support no-clobber `link`.
- **Capture-verify-retain upgrade and removal:** atomically move `dest` into a
  fresh `0700` same-directory backup folder (`mkdtemp` + `rename`), re-verify
  the captured file's exact raw bytes via `lstat` + `O_NOFOLLOW`, and **retain
  the captured inode with its mode unchanged** inside that private folder
  rather than unlinking or `chmod`ing it, so late edits through an open
  writable descriptor survive and any pre-existing or concurrent hard link
  sharing the inode keeps its exact permissions. Measure the retained file's
  mode via `lstat` and report it truthfully (or `unknown` if `lstat` fails).
  If a concurrent regular file or symlink replaced `dest` before capture,
  restore it without clobbering (`symlink(readlink(...), dest)` for symlinks,
  `link(capture, dest)` for regular files; on `EEXIST`, keep the captured file
  and report its path). Upgrades publish the new file via no-clobber `link`
  after verifying the captured old shim.

## Verification commands

Run from the repository root:

```sh
# Focused shim tests
cd gate/apps/cli && ../../node_modules/.bin/vitest run src/shims/ src/cli.test.ts src/command-names.test.ts src/skill.test.ts

# Full gate check (typecheck, oxlint, static UI check, full vitest suite)
cd gate && bun run check
```
