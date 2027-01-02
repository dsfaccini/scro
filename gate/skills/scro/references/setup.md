# Help the person set up scro

You may run the install and the setup with the person. For this machine,
follow the checklist https://scro.dev/docs/connect/agent-machine.md.
Before you start, ask the person the questions in its first section. The
deploy guides for the scro VM start at
https://scro.dev/docs/deploy.md.
https://scro.dev/docs/llms.txt lists every page.

- **The scro VM.** Run the host kit's commands the deploy guide gives. When a
  step needs the person's admin key, give them the shortest command or script
  to paste. When you held root there with a key or token of your own, tell
  the person to run the custody transfer before the vault is set up
  ("Who runs what" in https://scro.dev/docs/deploy.md). After it,
  log in only as the agent user.
- **The setup code.** It works once, before the vault has a passkey. Read it
  out to the person, or show them the QR code of
  `sudo scro-host setup-code --qr`.
- **This machine.** Install the scro CLI (`npm install -g @scro/cli` or
  `uv tool install scro`), then run `scro setup skill`, which writes this
  skill for the harnesses here. Clear gh's own login with
  `env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN gh auth logout --no-revoke`. Without `--no-revoke`, gh
  also revokes the token at GitHub, a copy in the vault included. Unset all
  four gh token variables: gh refuses the logout while `GH_TOKEN` or
  `GITHUB_TOKEN` is set for github.com, or the enterprise pair
  (`GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`) is set for a GitHub
  Enterprise Server host.
  On a host with several accounts add `--user <account>`; one run removes
  one account. `--no-revoke` leaves gh's refresh token valid at GitHub (6 months
  in gh 2.108); if an agent may have read gh's credentials, revoke
  the GitHub CLI grant at GitHub too.
  Then have an admin enroll the machine with the local token forwarder from a
  terminal that is not the agents':
  `sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com` (or `--proxy HOST:PORT --ca-sha256 SHA256` on tailnet `:8080`-only hosts).
  It binds the machine token to a hardware key (Secure Enclave on macOS, TPM 2.0
  on Linux, or OS-isolated software key), prints an 8-digit code and QR code for
  one passkey tap on the vault page, and writes the forwarder env file.
  Without admin access for the forwarder, have the person run
  `scro setup env --connect` (or with `--every-shell`) and paste the setup line
  from the vault page at the hidden prompt, so the machine token stays out of
  the process list and shell history. The setup
  line is `https://AGENT:TOKEN@HOST:PORT ca-sha256=HEX`, 64 hex digits. The CLI
  checks the proxy CA against the hash itself, and on a mismatch writes nothing.
  Without the CLI, the person runs the setup command under **Other ways to
  set it up**, **Without the scro CLI** instead. Then run `scro whoami`. Run
  `scro setup aws` once an AWS credential is in the vault (offer the `aws` shim
  first, `references/aws.md`), offer the `e2b` shim before `scro setup e2b` (`references/e2b.md`), and run `scro setup gcloud` once a `gcp` credential is (offer the
  `gcloud` shim first, `references/google-cloud.md`). Gmail, Drive and Calendar need
  the person's Google sign-in, which `scro key add google-workspace` runs
  (`references/keys.md`). The loopback gateway requires
  an app that lets you set its API base URL. Run `scro setup gateway [--agent ID]`
  for such an app if it ignores `HTTPS_PROXY` or trusts only system certificates.
  Keep `HTTPS_PROXY` for agents.
  Never print the gateway file (`~/.config/scro/gateway.json` or
  `gateway.<machine name>.json`). For a command-line tool without that setting,
  tell the person that a newer build may read `SSL_CERT_FILE`. Keep the proxy
  CA out of keychains and system trust stores on machines that outlive the
  task. Apps that use system trust would trust certificates the proxy CA
  signs. A CI runner that ends with its job is the exception (the GitHub Actions page).
- **Bypasses left on this machine.** Run `scro doctor`: it lists each
  bypass it finds, such as a real token, a GitHub SSH remote or a remote MCP
  server for GitHub, where each is and what to do, never a value. It exits 2 when it
  finds one. An MCP login that a harness stored for a service scro gates is a
  bypass too, even after the server left the harness's config. It also prints doctor notes, such as a remote MCP server for a
  service scro does not gate, which leave the exit code at 0: tell the
  person about each. Run it in each project folder
  the agents work in: it reads the `.env` files, git config and MCP configs of
  the folder it runs in. Doctor looks for saved proxy passwords, including
  machine tokens and forwarder secrets. It reads only item attributes from a
  keychain. Ask the owner to verify that a candidate item belongs to scro
  before removing it. Doctor also notes possible proxy CA certificates in a
  keychain or a Linux trust store. Follow removal guidance for a certificate
  doctor identifies by fingerprint. For a candidate, compare the fingerprint
  with your proxy CA. Doctor cannot read a credential
  helper's own store, a local gateway, claude.ai connectors or a harness its
  report does not name; look there too. It reads no SSH key:
  `ssh -T -o BatchMode=yes -o StrictHostKeyChecking=accept-new git@github.com` answers `Hi …!` when
  GitHub accepts a key from this machine, one an SSH agent serves included.
  Tell the person where each one is. Never print a value.
- **Links for the person.** `scro github token-url`, `scro cloudflare
  token-url` and `scro token request` print them (`references/commands.md`).

## Laptop deployment and whole-agent confinement

- On the person's own machine (never an agent factory), an admin can install
  `scro-proxy` and `scro-gate` under the dedicated OS user (`scro` on Linux,
  `_scro` on macOS) with `sudo scro setup laptop` (never run it inside a
  confined session). Verify the release tarball with `SHA256SUMS` and extract
  it to a root-owned path (such as `/usr/local/lib/scro-releases/v0.15.0`,
  mode `0755`); user-owned paths are refused. For `gate/` JavaScript bundles,
  `scro setup laptop` auto-detects a root-owned Node 24+ binary (or reuses the
  stored `gate_runtime` on `--upgrade`), or pass `--gate-runtime <root-owned-node24-path>`
  (stage user-owned Node binaries with
  `sudo install -d -o root -g wheel -m 0755 /usr/local/lib/scro-runtime && sudo install -o root -g wheel -m 0755 "$(which node)" /usr/local/lib/scro-runtime/node`
  on macOS or `-g root` on Linux, and stage any `--vault-tls-*`/`--ui-tls-*`
  inputs under root-owned ancestors first). Use two owned HTTPS names (recommended),
  or `--magicdns` for a Tailscale vault name plus loopback-only cookie-free
  `http://scro-gate.localhost:8444`. Upgrade with
  `sudo scro setup laptop --upgrade --bundle /usr/local/lib/scro-releases/v0.15.0`
  (in `--magicdns` mode, `--upgrade` and `--renew-cert` renew the Tailscale
  vault certificate via an atomic directory symlink flip); remove with
  `sudo scro setup laptop --remove` (add `--purge-data` only to delete vault
  and gate data).
- Run agent harnesses under whole-agent confinement with
  `scro run --confinement=whole-agent -- COMMAND`. On Linux this uses
  root-owned `bwrap --unshare-net` and an in-process UDS-to-TCP proxy bridge at
  `/run/scro-bridge/proxy.sock`. On macOS this uses deny-default `system.sb`
  Seatbelt with a single leased loopback port, no blanket `mach-lookup`,
  closed Keychain/IOKit HID/Authorization Services/GUI/cross-process access,
  `XCRUN_CACHE_PATH` and root-owned CLT `git` path handling, `.git`
  `file-write-unlink` and linked-worktree protection, and kernel-backed nested
  detection. On macOS, `sudo scro setup laptop` currently refuses port `443`
  and `--tailnet-ip` (use non-privileged loopback ports such as `8443` and
  `8444`).
- Diagnose confinement rules with
  `scro forwarder confinement why <target>` (omitting `--profile` or `--agent`
  inside an active session automatically evaluates the active profile and
  `SCRO_CONFINEMENT_AGENT_ID`, reads `SCRO_CONFINEMENT_RO_BINDS`, and reports
  `Context: active-session` when both match; passing a different `--agent` or
  `--profile` omits active-only runtime endpoints and binds and reports
  `Context: prospective`; outside a session pass `--profile whole-agent`, add
  `--kind host` for hosts/ports, and pass `--namespace sandbox` on Linux to
  inspect in-namespace loopback and the active in-sandbox proxy bridge listener
  — host-namespace loopback queries return `Allowed: no` under Linux
  `--unshare-net`). `scro doctor` passively checks laptop directory
  permissions, unit files, macOS Time Machine exclusions, and confinement
  binary readiness.

## Managed CLI shims in detail

- `scro setup gh`, `scro setup aws`, `scro setup gcloud`, `scro setup cloudflare`
  (`wrangler`; `cf` shim withheld—use `scro run -- /path/to/cloudflare-cf`),
  `scro setup hcloud`, `scro setup railway`, `scro setup fly` (paired `fly` and
  `flyctl` shims; `fly` resolves `flyctl` before `fly`, `flyctl` resolves
  `flyctl` only) and `scro setup e2b` offer shims in `~/.local/bin` (or
  `--dir DIR`) running each real CLI through `scro run` without shell sourcing
  (`references/e2b.md` for Bun).
- When the person declines a shim, run
  `--no-shim` (explaining plain commands can run outside scro unless configured)
  and use its manual `scro run` command. Bare noninteractive `aws`/`gcloud`
  update only provider files (`--dir` needs `--shim`/`--no-shim` or `--remove`).
- Put the shim dir before the real CLI on `PATH`. `--remove` deletes unmodified
  shims (leaving provider files untouched; works without a `gcp` credential);
  install and `--remove` preserve wrappers, symlinks and edits. Shimmed
  `gh`/`gcloud`/`wrangler`/`fly`/`flyctl` calls go through `scro run`: use
  `scro doctor`'s resolved-path command for `gh` logins, its manual guidance
  for `gcloud` accounts (`auth revoke --all` revokes every CLI user account on
  Google's servers and locally, keeping vaulted ADC intact) and `cf`/`wrangler`
  OAuth files (copyable commands withheld), and the real `flyctl` binary outside
  scro (with proxy and `FLY_*` token vars unset) when the person runs
  `fly auth logout` for a saved `FLY_CONFIG_DIR/config.yml` (default
  `~/.fly/config.yml`) login.
  `railway logout` clears `~/.railway/config.json` locally without a network
  call, while `railway ssh` and remote `railway mcp` still bypass scro.
- Managed shims (v2) parse leading `--scro-note`, `--scro-hold-timeout`,
  `--scro-reply-timeout`, `--scro-label`, `--scro-help`, and `--scro--` strictly
  before the first subcommand or tool flag (downstream args such as
  `gh issue create --body "--scro-note x"` are never touched). Run
  `<shim> --scro-help` for shim flags; `--help` passes through to the real CLI.
  For unshimmed CLIs or SDKs (`curl`, `python`, `node`, `psql`, `terraform`,
  `cf`, `gws`, `gog`), wrap with `scro run --note … --hold-timeout … -- CMD`.
