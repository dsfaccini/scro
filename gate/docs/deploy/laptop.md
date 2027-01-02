# Laptop deployment

Run the scro proxy and gate processes on your own machine under a dedicated
OS user (`scro` on Linux, `_scro` on macOS) instead of on a separate VM.

This setup is only for a machine you sit at and oversee, where agents run as
your assistants. Never run the proxy or gate process on an unconfined agent
machine or on an agent factory.

## Security boundary and prerequisites

Two layers keep agents away from your credentials and approval session:

1. **Dedicated OS user and private seams.** `scro-proxy` and `scro-gate` run
   as system services under `scro` (Linux) or `_scro` (macOS) with `0700` data
   and runtime directories, `0600` secret files, and separate `0600` Unix
   domain sockets for the proxy-to-gate and gate-to-proxy seams. The gate UI
   listener rejects `/v1` and `/v1/*`. Core dumps are disabled, and the proxy
   CA never enters the OS keychain or system trust store.
2. **Whole-agent confinement.** Agents run inside
   `scro run --confinement=whole-agent -- <command>`, isolating the harness
   process, its tools, hooks, and MCP servers.
   - **Linux:** supported via root-owned `bubblewrap` (`bwrap --unshare-net`),
     isolated `$HOME`, `/tmp`, `/dev/shm`, and `/run`, workspace persistence
     overlays (`.envrc`, `.vscode/`, `.claude/`, `.gemini/`), a strict env
     allowlist, and a read-only UDS-to-TCP proxy bridge at
     `/run/scro-bridge/proxy.sock`.
   - **macOS:** supported via deny-default `system.sb` Seatbelt with a single
     leased loopback port and closed Keychain, hardware-key, GUI, and
     cross-process access. Service setup works on loopback with unprivileged
     ports (`>= 1024`), and `scro setup laptop` excludes the data directories
     from Time Machine via `tmutil`. Port `443` and `--tailnet-ip` are
     currently refused on macOS until launchd multi-socket activation is
     added.

Both the proxy vault unlock window and the gate's approval and hold deadlines
use suspend-aware clocks so time asleep counts toward every deadline. On wake,
overdue vault windows lock before forwarding, overdue approvals expire before
use, and elapsed holds end without a fresh budget. The proxy checks unlock
windows against both wall time and the OS continuous clock (`CLOCK_BOOTTIME`
on Linux, `wall - kern.boottime` on macOS). The gate checks approval and hold
deadlines against wall time (`Date.now()` / `Clock.currentTimeMillis`), whose
decisive instant is the sample taken inside the consume SQLite transaction
immediately after final policy, authority, idempotency, and intent validation,
right before the `Consume` `UPDATE`.

**What neither layer stops:**

- **Root on this machine.** Your admin account, any `sudo` prompt you approve
  outside confinement, or a kernel exploit can read the vault key during an
  open unlock window.
- **Unconfined agents.** An agent started outside
  `scro run --confinement=whole-agent` runs with your full user privileges.
- **Workspace files you later run unconfined.** A git hook, `.envrc`, or
  `.vscode/tasks.json` written inside the workspace runs unconfined if you
  invoke it outside the sandbox.
- **Unstarted passkey prompts.** Approve only passkey prompts you started.

Both approval surfaces (the gate app and the vault page) keep the amber
same-address notice when the approval browser and the agent appear on the same
address.

## Prerequisites

- The `scro` CLI installed on macOS or Linux (`npm install -g @scro/cli` or
  `uv tool install scro`; `scro --version` prints yours).
- A release bundle tarball downloaded from the
  [GitHub release](https://github.com/dsfaccini/scro/releases/tag/v0.15.0)
  (`scro-laptop-v0.15.0-<platform>.tar.gz` and `SHA256SUMS`; releases from
  `v0.15.1` onward also publish `SHA256SUMS.sigstore.json` to verify
  `SHA256SUMS` with `cosign`) and staged in a
  root-owned protected path (for example
  `/usr/local/lib/scro-releases/v0.15.0`, owned by `root`, mode `0755`,
  verified against `SHA256SUMS`) containing `scro-proxy`,
  `release-manifest.json`, and either `scro-gate` or a self-contained `gate/`
  tree (`gate/dist/server/server.js`, `gate/node_modules/`, and
  `gate/package.json`). User-owned directories are refused because an unconfined
  or agent-run process sharing the developer UID could swap files before
  installation.
- A root-owned Node 24+ binary for the `gate/` JavaScript bundle (for example
  `/usr/local/bin/node` or `/usr/bin/node`, with every ancestor directory owned
  by `root` and not writable by the developer user). When `--gate-runtime` is
  omitted, `scro setup laptop` auto-detects a safe root-owned Node 24+ binary
  (and on `--upgrade`, reuses the stored `gate_runtime` from `laptop.json`). If
  your Node binary is user-owned (such as a Homebrew, `nvm`, `fnm`, or `mise`
  install under your user), create the root-owned parent directory and copy the
  resolved binary first (`command -v node` prints the active path; resolve any
  shim symlink to the real binary when using `nvm`/`fnm`/`mise`):
  `sudo install -d -o root -g wheel -m 0755 /usr/local/lib/scro-runtime && sudo install -o root -g wheel -m 0755 "$(command -v node)" /usr/local/lib/scro-runtime/node`
  (macOS) or
  `sudo install -d -o root -g root -m 0755 /usr/local/lib/scro-runtime && sudo install -o root -g root -m 0755 "$(command -v node)" /usr/local/lib/scro-runtime/node`
  (Linux), then pass `--gate-runtime /usr/local/lib/scro-runtime/node`. Stage any
  `--vault-tls-*` / `--ui-tls-*` input files in a root-owned directory with
  root-owned ancestors (for example `/usr/local/lib/scro-tls`, mode `0700`) so
  their paths pass source ownership checks before installation.
- On Linux: root-owned `bubblewrap` installed at `/usr/bin/bwrap` or
  `/bin/bwrap` (for example `sudo apt-get install -y bubblewrap`).
- A non-root developer OS user (`--user NAME`). Never run `scro setup laptop`
  from inside an agent session (`SCRO_CONFINEMENT_ACTIVE=1` is refused).

Download, verify, and stage the release tarball as root before installing:

```sh
SCRO_VERSION=v0.15.0
PLATFORM=<darwin-arm64|darwin-x64|linux-x64|linux-arm64>
TAR="scro-laptop-$SCRO_VERSION-$PLATFORM.tar.gz"
BASE="https://github.com/dsfaccini/scro/releases/download/$SCRO_VERSION"
curl -fL --remote-name-all "$BASE/$TAR" "$BASE/SHA256SUMS"
grep -F "  $TAR" SHA256SUMS | shasum -a 256 -c -
sudo install -d -o 0 -g 0 -m 0755 "/usr/local/lib/scro-releases/$SCRO_VERSION"
sudo tar -xzf "$TAR" -C "/usr/local/lib/scro-releases/$SCRO_VERSION"
```

Releases from `v0.15.1` onward also publish `SHA256SUMS.sigstore.json` beside
`SHA256SUMS`. On those releases, download it alongside `SHA256SUMS` and verify
before running `shasum -c`:

```sh
curl -fL --remote-name "$BASE/SHA256SUMS.sigstore.json"
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/dsfaccini/scro/.github/workflows/cli-release.yml@refs/tags/$SCRO_VERSION" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS
```

## Option A (Recommended): Two owned HTTPS names

Use two separate DNS names where the UI host is not the vault host or a
subdomain of it, for example `https://vault.example.com` and
`https://gate.example.com`. Issue certificates with ACME DNS-01, stage them in
a root-owned directory (for example `/usr/local/lib/scro-tls`, mode `0700`),
and resolve both names to loopback on your laptop.

```sh
sudo scro setup laptop \
  --user alice \
  --bundle /usr/local/lib/scro-releases/v0.15.0 \
  --gate-runtime /usr/local/bin/node \
  --vault-origin https://vault.example.com:8443 \
  --ui-origin https://gate.example.com:8444 \
  --vault-tls-cert /usr/local/lib/scro-tls/vault.crt \
  --vault-tls-key /usr/local/lib/scro-tls/vault.key \
  --ui-tls-cert /usr/local/lib/scro-tls/ui.crt \
  --ui-tls-key /usr/local/lib/scro-tls/ui.key
```

Default listener ports are `--proxy-port 8080`, `--vault-port 8443`, and
`--ui-port 8444`. All three ports must be distinct. On Linux, at most one of
`--vault-port` or `--ui-port` may bind port `443` (for example
`--vault-port 443 --ui-port 8444`); systemd socket activation binds it before
dropping privileges.

For phone approvals on Linux, add `--tailnet-ip <TAILNET_IP>` to bind the
vault and UI listeners to your tailnet address as well as loopback, restrict
tailnet policy access to your approver device, and resolve both names to that
tailnet address on your phone. The proxy listener (`--proxy-port`) stays on
loopback.

## Option B (No custom domain): Tailscale MagicDNS

If you do not own a domain, join the laptop to a tailnet with MagicDNS and
HTTPS certificates enabled, then run with `--magicdns`:

```sh
sudo scro setup laptop \
  --user alice \
  --bundle /usr/local/lib/scro-releases/v0.15.0 \
  --gate-runtime /usr/local/bin/node \
  --magicdns \
  --vault-origin https://laptop.example-tailnet.ts.net:8443 \
  --tailnet-ip 100.64.0.42
```

(Omit `--tailnet-ip` on macOS, where listeners remain loopback-only. Because
MagicDNS resolves `laptop.example-tailnet.ts.net` to your tailnet address
rather than `127.0.0.1`, also add
`127.0.0.1 laptop.example-tailnet.ts.net` alongside
`127.0.0.1 scro-gate.localhost` in `/etc/hosts` or local DNS on macOS so your
browser reaches the loopback vault listener.)

In MagicDNS mode:

- The vault origin uses your machine's MagicDNS name (never literal
  `localhost`, which shares an RP ID across ports) with a certificate issued
  by `tailscale cert`.
- The gate UI serves plain HTTP strictly on loopback at
  `http://scro-gate.localhost:8444` (never on `--tailnet-ip`). If
  `scro-gate.localhost` does not resolve to loopback on your host, add
  `127.0.0.1 scro-gate.localhost` to `/etc/hosts`.
- Because cookies do not isolate localhost ports, the gate uses enforced
  cookie-free browser sessions: `X-Scro-Session` / `X-Scro-SignIn` headers
  paired with an IndexedDB-held device proof key (`X-Scro-Device-Proof`),
  emitting zero `Set-Cookie` headers.
- Approvals happen in the laptop browser, not on a phone.

## Upgrade and remove

Replace staged binaries while keeping the seam secret, vault data, gate
database, and existing TLS material (in `--magicdns` mode, `--upgrade` also
renews the Tailscale vault certificate atomically; pass `--renew-cert` to
force renewal on any MagicDNS run without replacing certificates on failure):

```sh
sudo scro setup laptop --upgrade --bundle /usr/local/lib/scro-releases/v0.15.0 --gate-runtime /usr/local/bin/node
```

(`--gate-runtime` may be omitted on `--upgrade` once `laptop.json` records the
previous runtime path or when a root-owned Node 24+ binary is auto-detected.)

To force a Tailscale certificate renewal in `--magicdns` mode:

```sh
sudo scro setup laptop --upgrade --renew-cert --bundle /usr/local/lib/scro-releases/v0.15.0
```

Before replacing binaries, `scro setup laptop` reads `release-manifest.json`
and checks existing `state.json` against `max_state_version` both up front and
again inside `.system-lock` after stopping `scro-proxy` (when `state.json` is
quiescent), refusing downgrades and restarting the previous working services
without activating an older binary. Each TLS certificate and private key pair
is written into an immutable versioned directory (`tls/<surface>-v<id>/`) and
activated via one atomic directory symlink rename (`tls/<surface>-current`).
After restarting services, `scro setup laptop` waits for service liveness and
cold-start seam readiness (`GET /v1/status` over the gate seam socket and
`GET /api/session` reporting vault state). If readiness fails on `--upgrade`,
`scro setup laptop` stops and quiesces the incoming services and activation
sockets, verifies the archived `scro-proxy` binary's SHA-256 against the
`proxy_sha256` recorded in `laptop.json` and `backup-meta.json`, and re-checks
`state.json` against the previous proxy's verified `max_proxy_state_version`
(capping an unverified or legacy binary at version `5`). If `state.json` has
already advanced past that version, or if any file, gate-tree, or TLS rollback
step fails, it refuses to restore or restart the previous services and leaves
the backup snapshots retained on disk. When `state.json` remains compatible and
all files, gate assets, TLS symlink targets, and unit files restore cleanly,
the previous services are restarted and backup snapshots are removed only after
the restored services pass readiness.

Stop and remove the services while keeping vault data, the gate database, and
the dedicated OS user:

```sh
sudo scro setup laptop --remove
```

To also delete the vault data directory and gate database, pass
`--purge-data`. The dedicated OS user (`scro` or `_scro`) is deleted only
when `--purge-data` is set and the token forwarder is no longer installed.

On macOS, `scro setup laptop` runs `tmutil addexclusion` on the proxy and gate
data directories so Time Machine skips CA keys and ciphertext. If that step
warns during install, run `sudo tmutil addexclusion` on both directories
yourself.

## Set up the vault and initial policy

Before enrolling your user with the forwarder, initialize the vault and sign
the first policy from your own browser (never share `setup_code` with an
agent):

1. Read the one-time `setup_code` from the proxy log:
   - **macOS:** `sudo grep setup_code /Library/Logs/scro/proxy.log`
   - **Linux:** `sudo journalctl -u scro-proxy.service | grep setup_code`
2. Open your vault origin (`https://vault.example.com:8443` for Option A, or
   `https://laptop.example-tailnet.ts.net:8443` for Option B), enter
   `setup_code`, and register your first passkey (**Unlock and approve**).
3. Unlock the vault and store your first credential on the **Credentials** tab.
4. Open the gate UI (`https://gate.example.com:8444` for Option A, or
   `http://scro-gate.localhost:8444` for Option B), sign in on the vault page,
   and sign your initial policy.

## Enroll and run agents

1. Enroll your developer user with the local token forwarder:

   - **Option A (two owned HTTPS names):**

     ```sh
     sudo scro setup forwarder --enroll --user alice --vault https://vault.example.com:8443
     ```

   - **Option B (Tailscale MagicDNS):**

     ```sh
     sudo scro setup forwarder --enroll --user alice --vault https://laptop.example-tailnet.ts.net:8443
     ```

2. Run every agent harness under whole-agent confinement (Linux or macOS):

   ```sh
   scro run --confinement=whole-agent -- claude
   ```

   For SSH inside the sandbox, run `scro setup ssh` first
   (`gate/docs/agent-machine.md`, "SSH logins"). The sandbox hides your
   `~/.ssh`, and its `ssh` connects through `scro ssh dial`.

3. Diagnose why a path, host, or port is allowed or denied under the
   whole-agent profile:

   ```sh
   scro forwarder confinement why ~/.ssh/id_ed25519 --profile whole-agent
   scro forwarder confinement why 127.0.0.1:8444 --kind host --profile whole-agent
   # On Linux whole-agent, inspect in-namespace loopback dev-server ports:
   scro forwarder confinement why 127.0.0.1:3000 --kind host --profile whole-agent --namespace sandbox
   ```

   Outside an active sandbox session, `why` defaults to `--profile command` and
   prints `Context: prospective` because ephemeral sandbox `HOME`/`TMPDIR`,
   runtime launcher binds, and leased ports are assigned at launch. Inside an
   active whole-agent session, omitting `--profile` or `--agent` automatically
   evaluates the active profile and `SCRO_CONFINEMENT_AGENT_ID`, reads
   `SCRO_CONFINEMENT_RO_BINDS` and (on macOS) `SCRO_SANDBOX_TEMP_DIR`, and
   reports `Context: active-session` whenever both the selected profile and
   selected agent match the active session; passing a different `--agent` or
   `--profile` omits active-only runtime endpoints and binds and reports
   `Context: prospective`. Under Linux whole-agent confinement (`--unshare-net`),
   host-namespace loopback queries report `Allowed: no` (even on the inner
   bridge port number); pass `--namespace sandbox` to inspect in-namespace
   loopback and the active in-sandbox proxy bridge listener.

4. Run passive host checks:

   ```sh
   scro doctor
   ```

   `scro doctor` checks data and runtime directory permissions, service unit
   presence and writability, macOS Time Machine exclusions, and confinement
   binary readiness without reading secret files. When run without root, it
   notes which private `_scro`/`scro` key and socket paths could not be
   inspected and suggests `sudo scro doctor` to verify `0600` modes.

## Operate and recovery

- **Lock the vault now:** tap **Lock** on the vault page, or run the proxy
  binary's `lock` command (macOS: `sudo SCRO_PROXY_DATA_DIR="/Library/Application Support/scro/proxy" "/Library/Application Support/scro/laptop/scro-proxy" lock`;
  Linux: `sudo SCRO_PROXY_DATA_DIR=/var/lib/scro/proxy /opt/scro/laptop/scro-proxy lock`).
- **Restart services:** restarting `scro-proxy` locks the vault until you unlock
  it again.
  - **Linux:** `sudo systemctl restart scro-proxy.service scro-gate.service`
  - **macOS:** `sudo launchctl kickstart -k system/dev.scro.proxy && sudo launchctl kickstart -k system/dev.scro.gate`
- **Lost every passkey:** there is no recovery code. Stop both services, move
  `state.json` aside under `/Library/Application Support/scro/proxy` (macOS)
  or `/var/lib/scro/proxy` (Linux), restart the services, read the new
  `setup_code` from the proxy log, and set up the vault and credentials again.
  Starting over ends every grant and every pending or unused approved approval
  from the old vault (see `proxy/docs/deploy.md`, "Lost passkeys").

## Telemetry

`scro setup laptop` sets `SCRO_GATE_DEPLOYMENT=laptop` on the gate service.
Telemetry remains off by default and sends nothing. When enabled for local
logging (`SCRO_GATE_TELEMETRY=local`), the weekly report also records the
boolean flags `gate_uds_seam` (when `SCRO_GATE_SEAM_SOCKET` is set) and
`gate_cookie_free_session` (when cookie-free sessions are active).

<details>
<summary>Platform verification notes</summary>

- **Linux (`bwrap` and Ubuntu 24.04 AppArmor):** Ubuntu 24.04 restricts
  capabilities in unprivileged user namespaces unless an AppArmor profile
  allows `bwrap`. `scro run --confinement=whole-agent` runs a disposable
  `bwrap --unshare-net` probe before starting and fails closed with a
  diagnostic hint when user namespaces or AppArmor block execution. Because
  `bwrap` runs with `--new-session` (and exits on `SIGINT` rather than
  forwarding it into the child session), `scro run` isolates `bwrap` in its own
  process group and relays `SIGINT`, `SIGTERM`, and `SIGHUP` over a control
  pipe (`--signal-fd 3`) to the inner proxy bridge, which forwards them to the
  child process. Bundled `scro` skill files are mounted read-only at
  `~/.agents/skills/scro/` and `~/.claude/skills/scro/` inside the isolated
  `$HOME` without copying host dotfiles.
- **macOS (`system.sb` Seatbelt and `xcrun`):** Whole-agent confinement uses
  `/usr/bin/sandbox-exec` with `(version 1) (deny default) (import "system.sb")`,
  a single leased loopback port, no blanket `mach-lookup`, closed Keychain,
  IOKit HID, Authorization Services, GUI, and cross-process access,
  `XCRUN_CACHE_PATH` and verified root-owned CLT `git` binary path handling,
  `.git` `file-write-unlink` rename protection, linked-worktree `.git`
  protection, bundled `scro` skill files seeded read-only in the ephemeral
  `$HOME`, native PTY `SIGINT` delivery, and kernel-backed nested detection.
  Per-command confinement continues to use per-port forwarder session leases.
  On macOS, `sudo scro setup laptop` refuses port `443` and `--tailnet-ip`
  until launchd multi-socket activation is added; use non-privileged loopback
  ports such as `8443` and `8444`.
- **Automated CI qualification scope vs. host release testing:**
  - `.github/workflows/seam-e2e.yml` (`gate/e2e/src/whole-agent-qualification.test.ts`)
    qualifies Unix-socket gate+proxy (`gate.sock` and `fetch.sock`, mode `0600`),
    `setupLaptop` staging, unit rendering, atomic TLS symlink activation,
    `scro doctor` checks, nested global-npm `scro`, active
    `scro forwarder confinement why`, PTY `SIGINT` (`130`), and Linux
    `bwrap --unshare-net` whole-agent `gh` + MCP + passkey approval plus escape
    probes. This CI test syntax-checks the staged launch paths/entrypoints
    (including `ExecStart` / `ProgramArguments` existence and `node --check`)
    and verifies live socket readiness against the test harness's running gate
    and proxy processes rather than booting the staged `launchd`/`systemd`
    units under a root service manager.
  - `.github/workflows/macos-se-check.yml`
    (`gate/apps/cli/src/confinement/macos-whole-agent.test.ts`) qualifies macOS
    deny-default `system.sb` Seatbelt (`403` lease probe, `.git`/hook write
    denial, Keychain/IOKit HID/Mach/GUI checks, and PTY `SIGINT`).
  - Separate host-qualification steps outside CI cover root `launchd`/`systemd`
    unit activation, live ACME and `tailscale cert` renewal, and interactive
    third-party harness TUI sessions (such as Claude Code or Codex).
  - Resource acquisition uses `Effect.acquireRelease` so fiber interruption
    cleans up leases, temp dirs, skill dirs, and bridge sockets
    (`gate/apps/cli/src/confinement/lifecycle.test.ts`).
- **Suspend deadlines model:** Vault unlock windows, approval deadlines, and
  held request budgets are modeled in `verification/tla/SuspendDeadline.tla`.

</details>
