# Laptop deployment

Status: implemented with automated CI qualification on Linux (`.github/workflows/seam-e2e.yml` running `gate/e2e/src/whole-agent-qualification.test.ts`) and macOS (`.github/workflows/macos-se-check.yml` running `gate/apps/cli/src/confinement/macos-whole-agent.test.ts`); root `launchd`/`systemd` unit activation, live ACME/Tailscale renewal, and interactive third-party harness TUI sessions are separate host-qualification steps outside CI; macOS service setup uses unprivileged loopback ports until launchd multi-socket activation is added.

See [`gate/docs/deploy/laptop.md`](../../gate/docs/deploy/laptop.md) for the
user guide. This document records the design, platform comparison, and
implemented architecture.

The proxy process and gate process run on the person's machine under a
dedicated OS user. Confined agents reach scro through the proxy listener.
This design compares macOS and Linux confinement, explains the browser
approval flow and identifies what the deployment trades for local setup.
Terms are in [the glossary](../../GLOSSARY.md). Section 10 distinguishes
local command confinement from full laptop deployment. Paths are repo-relative.

## Summary

- Both processes run as system services under a dedicated OS user. The
  service manager holds the ports. Private Unix sockets carry the seam.
  The gate database and launch inputs stay outside the agent's write
  boundary (section 2).
- Confine the whole agent, including its tools, hooks and MCP servers.
  Seatbelt and bubblewrap are candidates. Docker Sandboxes adds a separate
  kernel and needs a profile that closes host execution and credential
  forwarding (section 3).
- Give the agent a TLS proxy on loopback. CLI and MCP poll through the
  agent host. Use separate HTTPS names for the gate app and vault page
  (recommended), or the Tailscale MagicDNS route with a loopback-only
  cookie-free `http://scro-gate.localhost:<uiPort>` gate UI (section 4).
- The laptop replaces the VM, firewall and custody transfer. Root can read
  credentials during an unlock window, a proxy restart locks the vault,
  and proposed deadlines run through sleep (sections 5 and 6).
- Support it after launch on the person's own machine. Each OS needs a
  whole-agent profile that passes section 3.1. Ship Linux first if it
  passes and macOS remains unverified ([C-laptop-deployment](../../decisions/laptop-deployment.md),
  section 8).

## 1. What a laptop deployment is

```
the person's machine
┌─ confinement ────────────────────┐
│ agent, gh, git, curl, SDKs       │──HTTPS_PROXY (TLS)──▶ proxy listener (loopback) ──▶ api.github.com …
│ machine token, CA, placeholders │                          │
└──────────────────────────────────┘          dedicated OS user _scro (macOS) or scro (Linux):
                                               proxy process ◀─Unix sockets─▶ gate process,
browser: gate app and vault page ◀──────  data directory, gate database, seam secret,
  (on the machine, or a phone over a tailnet)  browser endpoints' TLS keys
```

- **Who it is for.** The person's own machine, where agents work as their
  assistants while they watch (C153). One scro per machine, used by that
  machine's agents.
- **What stays the same.** The policy, the gates, the vault and the passkey
  ceremonies. The agent uses `HTTPS_PROXY` and trusts the proxy CA.
- **Current deployment rules.** These describe the deployments available
  today. C-laptop-deployment records the future exception for verified
  laptop deployments, as C127 does for the agent user. Section 9 lists the
  docs to revisit when it ships:
  - `gate/docs/deploy/unsupported.md`, "Either process on a machine agents
    work on": "Run both on a host the agent cannot log into."
  - `proxy/PRODUCT.md`: "A remote proxy"; "The proxy runs on a VM where no
    agent holds root or the admin account"; "The machine runs no service
    that holds a credential"; out of scope, "A local MITM, a local service
    that holds or watches for credentials".
  - C499: "an agent machine never stores a real credential".
  - `gate/docs/ARCHITECTURE.md`, "Tamper resistance": "All gate process state
    lives on the scro VM. The agent cannot log into the VM."

## 2. What keeps the agent away

### 2.1 What scro holds on the machine

| What | Where | What a reader gets |
|---|---|---|
| The vault key | The proxy process's memory, during a window (`proxy/docs/ARCHITECTURE.md`, "Vault") | Every credential |
| The PRF output of an unlock | The vault page's JavaScript, during the ceremony. "The PRF output is, in effect, the vault key" (`gate/docs/design/scro.md` §8) | Every credential, with `state.json` |
| `state.json`, `audit.jsonl` | The data directory | Ciphertext and wrapped vault keys: "Nothing in it decrypts a credential without the vault key" (`proxy/docs/ARCHITECTURE.md`, "Topology") |
| `ca.key` | The data directory | A leaf for any host, trusted by every process that trusts the proxy CA: the confined agents |
| The seam secret | Both processes' environment (`proxy/docs/seam.md` §6) | Calls to the gate process as the proxy process, which sign any machine name onto an agent call (`proxy/docs/ARCHITECTURE.md`, "Agent identity"), and the fetch listener's read-through `GET` with the vaulted GitHub token (proxy D99) |
| The seam's ports | The gate process's port and the fetch listener | The authorize answer carries no key: its `request_hash` is a plain SHA-256 of the request (`proxy/docs/seam.md` §1), and the passkey list carries no MAC (§4). A process that holds the gate's port while the gate restarts answers `allow` to every call; one on the fetch port receives the seam secret |
| The gate database | The gate process's SQLite file and journal | The gate verifies the signed policy version. At use it reads active grants and consumes approved rows after checking the request and scope, without re-verifying the passkey assertion (`spendGrants` and `consumeApproved` in `gate/apps/web/src/server/authorize/flow.ts`). Write access can subvert authorization |
| The vault host's TLS key | Beside the vault listener | A page on the vault host's RP ID, which gets assertions and PRF output from the person's next tap there (proxy D41) |
| The proxy and vault listeners | Loopback; the vault listener also on the tailnet address when a phone approves (section 4.3) | The proxy listener is the agent's. Vault changes that grant access require a passkey tap. A block narrows access and can start under the vault's read cookie without a passkey assertion (`blockStart` in `proxy/internal/admin/blocks.go`, C-machine-block) |
| The passkey | The person's keychain or security key, or their phone | Nothing without the person's tap or touch; a prompt an agent raises and the person taps gets what that tap signs (C153) |
| Root | Whoever holds it on the laptop | Can read laptop-held material, including every vaulted credential while the vault is unlocked (`proxy/PRODUCT.md`, "Custodian"). An external authenticator can retain its passkey private key ([WebAuthn L3](https://www.w3.org/TR/webauthn-3/#credential-private-key)) |

The machine token is not on this list: the confined agent holds it, as an
agent on any machine does, or holds a forwarder secret with the token
forwarder (`docs/design/token-forwarder.md`).

### 2.2 Two layers

**Layer 1: scro under a dedicated OS user.** Both processes run as system
services under `_scro` on macOS or `scro` on Linux, the OS user the token
forwarder makes (`docs/design/token-forwarder.md` §4.1).

- Protect the data directory, gate database and its journal files, seam
  secret and browser endpoints' TLS keys under the dedicated user, with
  directories mode 0700 and files mode 0600. The OS user also isolates the
  processes' memory from the person's user (token forwarder §4.1). Keep
  core dumps off as in the host kit (`gate/docs/deploy/README.md`).
- The system service manager holds the proxy, vault and gate UI TCP
  listeners and passes each descriptor to its designated service. Keep
  units, binaries and listener configuration root-owned. Use launchd
  sockets or systemd socket units as in the token forwarder (§4.1, §6.1).
- The two internal listeners serve HTTP over separate filesystem Unix
  sockets. The service manager provisions a runtime directory owned by
  the dedicated user (0700), with sockets owned by that user (0600). The
  protected path identifies the receiving service. A missing socket,
  unexpected type or owner, or failed dial fails closed. Keep the seam
  authentication and request checks with no TCP fallback.
  - **Proxy to gate.** The gate owns the socket for `POST /v1/authorize`,
    `/v1/agent/*`, `/v1/vault/*` and internal reads such as
    `GET /v1/status`. The proxy dials it for authorization, signed agent
    calls and vault relays.
  - **Gate to proxy.** The proxy owns the socket for `POST /v1/fetch`
    and seam reads of passkeys, vault state, credentials, token expiries,
    notices and request records. The gate dials it with the existing
    bearer and fetch checks. See `proxy/docs/seam.md` and
    `gate/apps/web/src/server/fetch-listener.ts` for today's contracts.
  - **Browser to gate.** The separate gate UI listener serves UI and
    browser session routes and rejects `/v1` and `/v1/*`, as
    `gate/deploy/Caddyfile` does today. The vault listener still serves
    the vault page and its vault-facing relay routes.

This layer protects service files, memory and socket bindings from
processes of the person's OS user. It leaves three ways in:

1. **Root.** The person's account on a laptop is usually an admin. A
   command an agent runs with `sudo`, or a polkit or Authorization Services
   prompt it raises, makes the person type their password; the token
   forwarder's setup warns of the first (`docs/design/token-forwarder.md`
   §5). Root reads the vault key during a window.
2. **The person's session.** An agent that drives the browser, sends Apple
   Events, opens a URL or talks to a security key can raise a passkey prompt
   or a touch and hope the person answers it.
3. **The kernel.** A local root exploit reads every credential during a
   window, the cost C127 accepts for the agent user on the scro VM.

**Layer 2: the agent's confinement.** It closes what it can of those three:
no route to an admin prompt, no GUI session, no security key, no loopback
port but the proxy listener's, no keychain, and a smaller kernel surface.
Section 3 says what each option closes.

### 2.3 What neither layer stops

- **Root,** however it is reached: a `sudo` the person types for a command
  outside the confinement, an installer, a kernel exploit.
- **A file the agent wrote that the person later runs.** The workspace is
  shared. A git hook, `.git/config`'s `core.fsmonitor` or `core.hooksPath`,
  an `.envrc` or a `.vscode/tasks.json` runs unconfined at the person's next
  `git status` or editor start. Claude Code's sandbox warns of git data
  written inside it
  ([sandbox reference](https://code.claude.com/docs/en/sandbox-reference)),
  and its sandbox-runtime denies writes to `.git/hooks` and `.git/config`
  (`macGetMandatoryDenyEntries`,
  [`macos-sandbox-utils.ts`](https://github.com/anthropics/sandbox-runtime/blob/0bbebed0aa9a8e628dc4df8bc30293550a1988eb/src/sandbox/macos-sandbox-utils.ts)).
  A confinement can deny the known ones; a script the person runs later
  stays.
- **An agent that runs unconfined.** The deployment protects the credentials
  only from agents inside the confinement. One the person starts outside it
  can do what their user can: run `sudo`, drive the browser, read the env
  file.
- **A prompt the person taps without having started it.** As on any approver
  device (C153).
- **The agent's use of the policy.** As on any machine, a confined agent does
  everything the policy and the person's approvals allow
  (`proxy/PRODUCT.md`, "Machine token").

## 3. Confinement options

### 3.1 What a confinement must close

1. **No route to an admin prompt:** no setuid exec, so no `sudo`; no polkit
   request over the system D-Bus on Linux; no Authorization Services
   request on macOS, such as `osascript`'s `with administrator privileges`.
2. **One route to the host network.** Reach only the proxy listener's
   transport (section 4.1). Cover IPv4, IPv6 and Unix sockets, including
   host service and container control sockets.
3. **No GUI session:** no Apple Events, pasteboard, screen capture or `open`
   on macOS; no X11 socket, abstract or on a path, no `~/.Xauthority`, no
   Wayland socket and no D-Bus session bus on Linux.
4. **No security key.** Raw access to a FIDO key, `/dev/hidraw*` on Linux or
   IOKit HID on macOS, lets an agent ask it for an assertion with
   `hmac-secret` on the vault's RP ID: one touch by the person gives the PRF
   output.
5. **No keychain.** scro keeps nothing there, but other CLIs keep real
   tokens there, which bypass scro, and `scro doctor` "cannot read a
   keychain" (`gate/docs/agent-machine.md`, step 10).
6. **No other process:** signals, ptrace, `/proc`.
7. **The whole agent:** the harness process, its own file and fetch tools,
   its MCP servers and hooks, not only the shell commands it runs.
8. **No way out the agent takes alone:** an escape that skips the person's
   approval, a settings file the agent can edit to widen it, or a workspace
   file the person's tools run unconfined (section 2.3).

A supported profile must pass end-to-end checks with the harness, tools,
hooks and MCP servers. Verify that the agent cannot execute a command
through a host broker, reach a second host port or privileged socket, use
a forwarded host credential, or bypass scro for a managed service. Verify
TLS and machine authentication on the actual proxy chain, including a
refusal and an approval round trip. Keep a profile outside the supported
set while any check fails or remains unverified.

### 3.2 macOS

**Seatbelt (`sandbox-exec` with an SBPL profile).** Checked 2026-12-12 on
macOS 27.2.1 with a deny-default profile that imports Apple's `bsd.sb`:

- Ships and needs no install and no admin. Its man page has said
  "The sandbox-exec command is DEPRECATED" since 2017 (sandbox-exec(1)); the
  binary is still in the OS.
- "New processes inherit the sandbox of their parent" (sandbox(7)), so a
  wrapper confines the whole harness and everything it starts; a nested
  `bash -c 'bash -c curl …'` stayed confined.
- `(allow network-outbound (remote ip "localhost:PORT"))` let curl reach
  that loopback port, and refused a second loopback listener, every external
  host and every name lookup. A filter's host can only be `*` or
  `localhost`. `localhost` matches `127.0.0.1` and `::1`, not
  `::ffff:127.0.0.1`, so a Java client on dual-stack sockets is refused
  (`macos-sandbox-utils.ts`, above).
- `(deny file-read* (subpath …))` refused both reading and listing the
  directory.
- With `signal` and `process-info*` allowed only for `same-sandbox`, as
  Codex's base policy does
  ([`seatbelt_base_policy.sbpl`](https://github.com/openai/codex/blob/main/codex-rs/sandboxing/src/seatbelt_base_policy.sbpl)),
  `kill -0` on an outside process was refused. `task_for_pid` is unverified.
- Exec of a setuid binary failed, `sudo` and `ps` alike, even under
  `(allow default)`. No Apple document found says so.
- The keychain was closed: `security list-keychains` and
  `find-generic-password` failed. Apple's `system.sb` does not allow
  `com.apple.SecurityServer`; Claude Code's sandbox-runtime does
  (`macos-sandbox-utils.ts`).
- Apple Events (error -1728), `pbpaste`, `screencapture` and `open` of a URL
  all failed. Synthetic keyboard and mouse events, Authorization Services
  prompts and IOKit HID access are unverified.
- Trust: Go programs built before Go 1.27 verify through `trustd` on macOS
  ([`root_darwin.go`](https://github.com/golang/go/blob/master/src/crypto/x509/root_darwin.go)),
  which `system.sb` allows; since Go 1.27, `SSL_CERT_FILE` and
  `SSL_CERT_DIR` override the platform verifier
  ([Go 1.27](https://go.dev/doc/go1.27)).

**Apple's `container`.** A lightweight VM per container, with "isolation
properties of a full VM". Apple silicon and macOS 26; its installer asks for
an admin password
([README](https://github.com/apple/container), release 1.7.1,
[technical overview](https://github.com/apple/container/blob/main/docs/technical-overview.md)).
Only mounted paths are shared. The host's loopback is reachable only after
`sudo container system dns create … --localhost …`, which writes a pf rule
that sends every port to `127.0.0.1` and is removed on a restart
([host integration](https://github.com/apple/container/blob/main/docs/host-integration.md),
[`PacketFilter.swift`](https://github.com/apple/container/blob/3d82fea/Sources/Services/ContainerAPIService/Client/PacketFilter.swift)).
A proxy listener bound to the vmnet gateway address instead of loopback is
untested.

**Docker Desktop.** A Linux VM. `host.docker.internal` "resolves to the
internal IP address of your host"
([how-tos](https://docs.docker.com/desktop/features/networking/networking-how-tos/));
vpnkit's `Localhost` module proxies such connections to the host's loopback
on any port ([`slirp.ml`](https://github.com/moby/vpnkit/blob/master/src/hostnet/slirp.ml));
whether every current backend does the same is unverified. Per-port egress
control needs Docker Business
([air-gapped containers](https://docs.docker.com/desktop/enterprise/hardened-desktop/air-gapped-containers/)).

**Docker Sandboxes (`sbx`).** A microVM per sandbox, with its own kernel,
that "cannot access host processes, files, or resources outside its defined
boundaries"; the agent has sudo inside it
([isolation](https://docs.docker.com/ai/sandboxes/security/isolation/)).
Outbound TCP is blocked unless a rule allows it
([defaults](https://docs.docker.com/ai/sandboxes/security/defaults/)). A
host service is reached at `host.docker.internal`, which its proxy
"translates … to localhost", after a rule such as
`sbx policy allow network localhost:PORT`
([host services](https://docs.docker.com/ai/sandboxes/workflows/development/#accessing-host-services-from-a-sandbox)).
An extra CA goes in with `update-ca-certificates`, not `SSL_CERT_FILE`, and
on its forward path it ends TLS with its own CA
([troubleshooting](https://docs.docker.com/ai/sandboxes/troubleshooting/#api-calls-fail-with-a-certificate-error)).
The MCP gateway can run command servers with the person's host privileges.
Docker also documents host-side credential injection, SSH agent forwarding
enabled by default subject to kit permissions, and host browser opening
enabled by default. A candidate profile must block host-command MCP, SSH
forwarding, host browser and clipboard integration, host control sockets,
and credential injection for managed services. Run any local MCP command
inside the guest. Verify which agent and bootstrap traffic can leave and
whether the chain preserves scro's TLS and machine authentication. That
profile is unverified.
([Environment files](https://docs.docker.com/ai/sandboxes/configuration/environment-files/),
[credentials](https://docs.docker.com/ai/sandboxes/configuration/credentials/),
[host-access settings](https://docs.docker.com/ai/sandboxes/configuration/settings/#agents-and-host-access),
[upstream proxy](https://docs.docker.com/ai/sandboxes/configuration/upstream-proxy/).)
macOS 14 on Apple silicon, and `sbx login` with a Docker account
([install](https://docs.docker.com/ai/sandboxes/install/)).

**A full VM.** Lima's guest reaches the host's loopback at
`host.lima.internal`, "including services that listen only on the host's
127.0.0.1", or none of it with `hostLoopback: false`; no per-port option
([network](https://lima-vm.io/docs/config/network/user/)). Its default
template mounts the home directory read-only
([`default.yaml`](https://github.com/lima-vm/lima/blob/master/templates/default.yaml)).
Tart reaches only host services bound to `0.0.0.0` ([FAQ](https://tart.run/faq/)).

### 3.3 Linux

**bubblewrap (`bwrap`).**

- `--unshare-net` gives "its own network namespace with only a loopback
  device" ([README](https://github.com/containers/bubblewrap)), so no host
  loopback port is reachable. The proxy listener reaches the sandbox as a
  Unix socket bind-mounted in, with a bridge inside, as Claude Code's
  sandbox-runtime does with socat
  ([README](https://github.com/anthropics/sandbox-runtime/tree/0bbebed0aa9a8e628dc4df8bc30293550a1988eb))
  and Codex with a "TCP->UDS->TCP routing bridge"
  ([`linux-sandbox`](https://github.com/openai/codex/tree/main/codex-rs/linux-sandbox)).
  Each network namespace has its own abstract sockets
  ([network_namespaces(7)](https://man7.org/linux/man-pages/man7/network_namespaces.7.html)),
  which cuts the abstract X11 socket.
- It mounts only what it is given; `--tmpfs` hides a directory inside a
  bound tree ([bwrap(1)](https://manpages.debian.org/unstable/bubblewrap/bwrap.1.en.html)).
  A tmpfs over `/run/user/$UID` hides the session bus and the Wayland
  socket; a private `/tmp` and no `~/.Xauthority` hide X11's path socket and
  its cookie; leaving out `/run/dbus` hides the system bus, polkit's road. A
  bound D-Bus socket "can be used to execute commands via systemd" (README).
  A minimal `/dev` leaves out `/dev/hidraw*` (bwrap(1), `--dev`).
- `--unshare-pid` hides host processes (README). `--new-session` stops
  `TIOCSTI` keystroke injection (bwrap(1)).
- It "uses PR_SET_NO_NEW_PRIVS to turn off setuid binaries" (README), and
  the flag cannot be unset
  ([no_new_privs](https://docs.kernel.org/userspace-api/no_new_privs.html)).
- Setup: the `bubblewrap` package and unprivileged user namespaces. Ubuntu
  24.04 denies capabilities in an unprivileged user namespace unless an
  AppArmor profile allows it
  ([24.04 notes](https://discourse.ubuntu.com/t/ubuntu-24-04-lts-noble-numbat-release-notes/39890)),
  so it takes a root step to install bwrap's profile.

**Landlock.** Unprivileged
([kernel docs](https://docs.kernel.org/userspace-api/landlock.html)), but
its network rules match TCP ports, not addresses: allowing the proxy port
allows any host on it. It cannot confine Unix sockets on paths, the D-Bus
buses, Wayland and X11 among them, before Linux 7.1 (ABI 9), while Ubuntu
24.04 ships 6.8
([landlock(7)](https://man7.org/linux/man-pages/man7/landlock.7.html),
[Ubuntu kernels](https://ubuntu.com/kernel/lifecycle)). Codex rejects it for
that reason (`linux-sandbox` README).

**Containers.** "The docker group grants root-level privileges"
([post-install](https://docs.docker.com/engine/install/linux-postinstall/)),
so an agent in it is root. Rootless Docker turns host loopback off by
default ([`dockerd-rootless.sh`](https://github.com/moby/moby/blob/master/contrib/dockerd-rootless.sh));
`host-gateway` names "the internal IP address of the host", where a
listener bound to `127.0.0.1` does not answer (unverified). Podman's
`--network=host` gives "full access to abstract Unix domain sockets and to
TCP/UDP sockets bound to localhost"
([podman-run](https://docs.podman.io/en/latest/markdown/podman-run.1.html)).

**A dedicated OS user for the agents,** as C127 gives the scro VM one. The
session bus takes only its owner
([dbus-daemon(1)](https://dbus.freedesktop.org/doc/dbus-daemon.1.html)),
and ptrace and `environ` need the same uid
([ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)). It
shares the host's network, so every loopback port, unless an `owner` match
in `iptables` limits it
([iptables-extensions](https://ipset.netfilter.org/iptables-extensions.man.html)),
and abstract sockets, where "socket permissions have no meaning"
([unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)). Nothing
sets `no_new_privs`, so setuid binaries still run.

**A full VM.** QEMU's user network sends the host address to the host's
loopback on every port unless `restrict=on`, with `guestfwd` for one port
([invocation](https://www.qemu.org/docs/master/system/invocation.html)).

### 3.4 Coding agents' own sandboxes

| Harness | Mechanism | What it confines | Its proxy | Way out |
|---|---|---|---|---|
| Claude Code | Seatbelt; bubblewrap, socat, seccomp | The shell tools and what they start; not Read, Edit, WebFetch, hooks or MCP servers ([sandboxing](https://code.claude.com/docs/en/sandboxing), [reference](https://code.claude.com/docs/en/sandbox-reference)). `srt claude` wraps the whole process ([environments](https://code.claude.com/docs/en/sandbox-environments)) | Sets `HTTP(S)_PROXY` to its own; chains to the `HTTPS_PROXY` Claude Code started with, sending its user name and password (`parent-proxy.ts`, sandbox-runtime above) | `dangerouslyDisableSandbox`, on by default; `sandbox.allowUnsandboxedCommands: false` turns it off ([settings](https://code.claude.com/docs/en/settings-reference)) |
| Codex CLI | Seatbelt; bubblewrap, seccomp, `no_new_privs` | Commands and `apply_patch`; not the agent process or MCP servers ([permissions](https://learn.chatgpt.com/codex/permissions)) | Its managed proxy overwrites `HTTP(S)_PROXY` ([`proxy.rs`](https://github.com/openai/codex/blob/rust-v0.177.3/codex-rs/network-proxy/src/proxy.rs)); it reads an upstream from its environment ([`upstream.rs`](https://github.com/openai/codex/blob/rust-v0.177.3/codex-rs/network-proxy/src/upstream.rs)); credentials upstream unverified | `require_escalated` asks the person under `on-request` ([sandboxing](https://learn.chatgpt.com/codex/sandboxing)) |
| Gemini CLI | `--sandbox`: Seatbelt or a container | The whole CLI ([sandbox.md](https://github.com/google-gemini/gemini-cli/blob/v0.73.0/docs/cli/sandbox.md)) | Leaves the environment alone; `-proxied` profiles allow only `localhost:8877` ([profile](https://github.com/google-gemini/gemini-cli/blob/v0.73.0/packages/cli/src/utils/sandbox-macos-permissive-proxied.sb)) | None found in whole-process mode; the project's `.gemini/` profiles stay writable (inference from the profile) |
| GitHub Copilot CLI | Seatbelt; bubblewrap, slirp4netns | Shell commands, search, local MCP and LSP servers; not the CLI itself ([local sandboxing](https://docs.github.com/en/copilot/concepts/agents/copilot-cli/understanding-local-sandboxing)) | Its own proxy, on by default; a remote proxy setting takes a URL, user name, password and extra CA ([settings](https://docs.github.com/en/copilot/how-tos/cloud-and-local-sandboxes/configuring-local-sandbox-settings)) | Sandbox bypass on by default, the person approves; settings turn it off (same page) |

Each confines less than section 3.1 asks, or confines it only in one mode of
its own:

- **Scope.** Claude Code, Codex and Copilot leave the agent's own file tools
  and MCP servers outside; permission rules alone govern them. Claude Code's
  docs say its sandbox "isn't a security boundary" (sandboxing, above).
- **The proxy.** Three of four put their own proxy in `HTTPS_PROXY`. Chaining
  to scro works only where the harness passes the proxy URL's user name and
  password upstream, which is checked only for Claude Code.
- **The keychain.** Claude Code's profile allows `com.apple.SecurityServer`
  (sandbox-runtime above).
- **The way out** is on by default in Claude Code and Copilot, and a project
  file can widen Gemini's.

### 3.5 Summary

| | Files | Admin prompt | One port | GUI | Keychain | Processes | Whole agent | Install |
|---|---|---|---|---|---|---|---|---|
| Seatbelt | What the person's user reads, minus denied paths (checked) | setuid exec refused (checked); Authorization Services unverified | Yes (checked) | Closed (checked); synthetic input unverified | Closed (checked) | Same sandbox (checked); `task_for_pid` unverified | Yes, by inheritance | None |
| bubblewrap | Bound paths only | `no_new_privs`; system bus left out | Through a bridged socket | Closed by the tmpfs, private `/tmp` and `--unshare-net` | Closed by the tmpfs | `--unshare-pid` | Yes | Package; root on Ubuntu 24.04 |
| Docker Sandboxes | The workspace ([defaults](https://docs.docker.com/ai/sandboxes/security/defaults/)) | Guest root, with host-command MCP blocked | `localhost:PORT` rule, full chain unverified | Clipboard read off | Host forwarding must be off | VM boundary with host helpers closed | Candidate (section 3.2) | `sbx`, a Docker account and a locked profile |
| Apple `container`, Docker Desktop, Lima | Mounted paths; Lima mounts the home directory read-only by default | Root inside the VM only | Every host loopback port, or none | Not exposed (inferred) | Not exposed (inferred) | VM boundary | Yes | An installer, admin for `container` |
| A dedicated OS user | By file mode | Setuid runs; no sudoers entry | Every port without a firewall rule | Closed on Linux; macOS unverified | Its own | Same uid only | Yes | Root once |
| Harness sandboxes | Most of the disk readable in Claude Code's and Codex's ([reference](https://code.claude.com/docs/en/sandbox-reference), `linux-sandbox` README) | Varies | Their own proxy | Varies | Open in Claude Code's | Same sandbox | No, except Gemini and `srt claude` | Ships with the harness |

## 4. The agent's path to scro

### 4.1 Reaching the proxy listener

Keep the agent-facing listener on TLS over TCP loopback. Today
`handleConnect` in `proxy/internal/proxy/proxy.go` needs a valid IP peer
for token authentication, source CIDRs and the agent address forwarded to
the gate. Without SNI, `GetCertificate` in `proxy/internal/ca/ca.go`
needs a TCP local address for its fallback leaf. Serving CONNECT directly
on a Unix socket would change both contracts.

- **Seatbelt.** Setup gives the agent
  `HTTPS_PROXY=https://AGENT:TOKEN@localhost:PORT`. Use a proxy-CA leaf
  for `localhost` and include it in `SCRO_PROXY_PROXY_HOSTS` for clients
  without SNI. The fallback leaf also names the listener's local IP.
- **bubblewrap.** Setup gives the same URL. A trusted host bridge accepts on
  a separate Unix socket and copies bytes to the proxy's TCP listener at
  `127.0.0.1`. The launcher makes just that socket available to a bridge
  bound to loopback inside the sandbox. The host bridge owns its socket
  and parent. The sandbox can connect but cannot replace the path, select
  the host destination or access either seam socket. TLS and CONNECT
  authentication run end to end. The proxy sees the bridge's loopback
  peer. Its capability token carries the machine identity.
- **Docker Sandboxes.** A candidate setup uses
  `https://AGENT:TOKEN@host.docker.internal:PORT` with a proxy-CA leaf for
  `host.docker.internal`. The per-port rule is a starting point. Verify
  the effective profile and full chain before offering it (section 3.2).
- **Other VMs and containers.** An isolated VM network listener and a
  guest egress rule limiting access to that endpoint are unverified
  (section 3.2). Host-wide loopback access fails section 3.1.

A supported profile blocks direct connections to other host, LAN and
internet endpoints. The proxy still performs its normal egress checks.
Blind tunnels reject private and self addresses. A host in a passkey-signed
credential allowlist can resolve to a private address, such as a private
GitHub Enterprise server (`proxy/docs/ARCHITECTURE.md`, "Network guard").
That traffic still goes through scro and its policy. The laptop deployment
must block access to its own service endpoints even through credentialed
routes. Verify both behaviors on the laptop topology.

**Source CIDRs.** Specify `127.0.0.1/32` and `::1/128` at mint for the
native transports above. First use binds one family (`FirstUsePrefix` in
`proxy/internal/store/token.go`). These CIDRs limit which TCP peers the
listener accepts. A copy of the token could still work through another
process with access to the laptop's listener. An optional token forwarder
must fit the same profile (`docs/design/token-forwarder.md` §6.1).

### 4.2 Launching the agent and trusting the proxy CA

Today `scro run` sources the selected env file in a shell before
executing the command (`loadAndExec` and `loadAndExecWithLabel` in
`gate/apps/cli/src/run.ts`). For a confined run, setup instead writes
structured configuration for the proxy endpoint, machine token or
forwarder secret, CA paths, placeholders and the paths the person
selected. The launcher reads these as data with an allowlist of fields
and uses protected launcher, profile, CA and executable paths. Protect
those inputs and their parent directories against agent writes. Ignore
project env and shell startup files and inherited proxy and loader
overrides before confinement. Enter confinement before executing any
harness code, including its startup hooks and tools.

The child gets the configured proxy variables, CA and placeholders, and
only the runtime environment and file descriptors it needs. Keep desktop,
credential-agent and admin sockets, real provider credentials and the
service environment out of the child. The agent can write the workspace
and designated sandbox-only home, cache and temp paths. Keep service files,
launch inputs, CA files, `.git/config` and `.git/hooks` read-only or
inaccessible. Read writable agent settings and hooks only inside
confinement. Section 2.3 covers files the person later runs outside it.

Seatbelt and bubblewrap use the existing process-level trust variables
with a read-only CA bundle in the sandbox (`gate/docs/agent-machine.md`,
step 6). The macOS Go verifier caveat remains (section 3.2). In a guest,
use the guest trust store subject to the chain check in section 3.2.
The browser separately trusts the HTTPS certificates for the gate and
vault names.

### 4.3 Approvals

GitHub, Google Cloud, Google Workspace, Azure, Fly.io, Hetzner Cloud, Polar and the generic
gate hold a request up to 90 seconds. Cloudflare and Railway hold up to 50 seconds,
and Slack up to 25.
AWS returns a pending approval immediately. The gate modules set
`holdMillis` in `gate/apps/web/src/server/*/gate.ts` and
`gate/packages/core/src/route/index.ts`. Approval records have separate
deadlines (section 5).

Setup sets `SCRO_GATE_ORIGIN` and `SCRO_PROXY_UI_ORIGIN` to the gate URL,
and `SCRO_GATE_VAULT_URL` and `SCRO_PROXY_VAULT_ORIGIN` to the vault URL.
Gate and vault each accept only their configured browser host. Setup
prints both URLs for the person and writes the proxy URL, CA settings
and placeholders for the agent. Keep `SCRO_PROXY_AGENT_HOST`
at `scro.agent`. The proxy forwards signed agent calls over the gate
socket. The CLI and MCP server keep using their shared HTTP client
(`gate/apps/cli/src/client.ts`) through the TCP proxy.
`scro approval wait ID` and MCP `wait_for_approval` keep the machine
identity and approval ID, with no Unix-socket transport in either client.
The launcher must keep `scro.agent` out of `NO_PROXY` and discard
inherited `SCRO_GATE_URL` overrides. Verify both polling paths after
a hold breaks and during a service restart. The agent gives the person
the approval URL on the gate app and polls the agent host.

Web Push needs outbound HTTPS to the push service
([RFC 8030](https://www.rfc-editor.org/rfc/rfc8030.html) §5).
A phone opening the notification needs both browser endpoints over HTTPS
and a route through the tailnet (section 4.4). iOS needs the gate app on the
Home Screen for Web Push ([WebKit](https://webkit.org/blog/13878/web-push-for-web-apps-on-ios-and-ipados/)).
An asleep laptop serves neither endpoint. Its local agents sleep with it.

### 4.4 Passkey taps on the same machine

**The vault host stays a dedicated HTTPS name.** An RP ID excludes the
port. Pages on literal `localhost` can request credentials for the
`localhost` RP ID across ports. A different `.localhost` hostname has
its own default RP ID. Browser support for WebAuthn on such a hostname
does not make it share the literal `localhost` RP ID
([WebAuthn L3](https://www.w3.org/TR/webauthn-3/#rp-id),
[Chromium origin rules](https://chromium.googlesource.com/chromium/src/+/main/content/browser/webauth/origins.md)).
D41 and `parseOrigin` in `proxy/internal/config/config.go` reject
`localhost`, its subdomains and IP literals for the vault. Reserve the
vault's hostname for its own app, with the gate name outside the vault
host's subtree (`gate/apps/web/src/server/config.ts`).

- **Two owned DNS names (recommended).** Serve HTTPS for both even when
  only the laptop browser connects. Obtain certificates with ACME DNS-01
  ([challenge types](https://letsencrypt.org/docs/challenge-types/)).
  Keep the private keys and any DNS automation credentials in the trusted
  boundary. Resolve both names to loopback on the laptop. For phone
  approvals, also bind both listeners to the tailnet IP, restrict access
  to the approver device, and resolve the same names to that IP on the
  phone. The split DNS configuration on the phone is unverified. Never
  expose the agent proxy on the tailnet. The vault name can follow a later
  move to a VM (section 5).
- **One tailnet DNS name (no owned domain).** Join the laptop to a tailnet
  and enable MagicDNS and HTTPS certificates. Use the laptop's full tailnet
  name as the vault host with a `tailscale cert` certificate. This route
  needs the tailnet even for laptop-only approvals. The proposal serves
  the vault on the laptop's tailnet address, with policy scoped to that
  laptop's approver. Verify self-access, listener binding and certificate
  renewal before offering it. Tailscale publishes the certificate name in
  transparency logs ([Tailscale HTTPS](https://tailscale.com/docs/how-to/set-up-https-certificates)).
  With only one name, the gate app runs on
  `http://scro-gate.localhost:<uiPort>` on the laptop, so the phone cannot
  use both endpoints. `WebConfig` (`gate/apps/web/src/server/config.ts`)
  permits HTTP on literal `localhost` and on `http://scro-gate.localhost[:PORT]`
  when `SCRO_GATE_COOKIE_FREE_SESSION=true` (enforcing R21
  `enforcementGeneration >= 1` and cookie-free `X-Scro-Session` /
  `X-Scro-SignIn` plus IndexedDB `K_ui` `X-Scro-Device-Proof`, zero
  `Set-Cookie` headers), while continuing to reject other HTTP origins and
  all `localhost` / `*.localhost` vault origins (D41).

  A localhost gate uses a non-Secure, host-only session cookie. Cookies
  do not isolate ports ([RFC 6265](https://www.rfc-editor.org/rfc/rfc6265)
  §8.5). Other localhost servers can receive the cookie if the approver
  visits them in the same browser profile. The gate's same-origin check
  protects browser JSON POSTs (`readJson` in
  `gate/apps/web/src/server/http.ts`), but does not prevent that disclosure.
  Blocking agent access to the gate port also leaves the browser's cookie
  scope intact. **Implemented solution (`--magicdns`):** the gate uses
  `http://scro-gate.localhost:<uiPort>` (strictly loopback, never on
  `--tailnet-ip`) with enforced cookie-free sessions as described above. See
  section 11.

**The unlock.** The browser unwraps the vault key with the PRF output and
sends it over TLS to the vault listener
(`proxy/docs/ARCHITECTURE.md`, "Vault"). On the laptop the connection
uses the address selected above.

**PRF on the machine.**

- macOS, Safari 18 and later with iCloud Keychain
  ([WebKit](https://webkit.org/blog/15865/webkit-features-in-safari-18-0/));
  Chrome with iCloud Keychain on macOS 15
  ([Chromium commit](https://chromium.googlesource.com/chromium/src/+/7fe5155fed538b1d2317c516ddc633ee7fa206ef)).
- Chrome on Linux keeps passkeys only in Google Password Manager
  ([supported environments](https://developers.google.com/identity/passkeys/supported-environments)),
  whose service implements PRF
  ([`passkeys.rs`](https://chromium.googlesource.com/chromium/src/+/main/third_party/cloud_authenticator/processor/src/passkeys.rs));
  the Chrome version that ships it is unverified.
- A security key with `hmac-secret`, in Chrome on every platform
  ([intent to ship](https://groups.google.com/a/chromium.org/g/blink-dev/c/iTNOgLwD2bI))
  and Safari 26.4
  ([WebKit](https://webkit.org/blog/17862/webkit-features-for-safari-26-4/)).
  The confinement must keep agents from the key itself (section 3.1, item
  4).
- **Not a phone over hybrid for an unlock.** Safari returned a PRF output
  over hybrid that differed from the one on the device, reported on macOS
  15.3.2 with iOS 18.3.2
  ([Apple forums](https://developer.apple.com/forums/thread/774112)), so a
  vault key wrapped with one output would not unwrap with the other.
  Whether that is fixed is unverified. A passkey that approves only needs no
  PRF (`gate/docs/design/scro.md` §9).

**The prompts the person starts.** The person approves only passkey prompts
they started (C153). The confinement keeps the agent from raising one: no
`open`, no Apple Events, no X11, Wayland or D-Bus, no security key (section
3). An agent outside the confinement can still raise one, as on any
approver device.

## 5. What a laptop deployment loses against a VM

- **Root on the machine reads the credentials.** On the scro VM no agent
  holds root once the custody transfer has run (`gate/docs/deploy/README.md`,
  "Who runs what"). On the person's machine root is their admin account, a
  typed password away, and anything they install as root.
- **The kernel is shared** with the agents, as C127 accepts for the agent
  user, and with everything else the person runs. The host kit's hardening
  (`ptrace_scope=2`, no kexec, no unprivileged BPF, auditd;
  `gate/docs/deploy/README.md`, "What install hardens") is not scro's to
  apply to a laptop.
- **A proxy restart locks the vault.** A reboot or proxy upgrade costs an
  unlock tap (`proxy/docs/ARCHITECTURE.md`, "Vault"). A gate restart drops
  its held calls. The gate checks for pending approvals whose request
  record is gone, at its own start and after a proxy restart, and expires
  those approvals (`docs/design/upgrade-robustness.md`, "restart check").
- **Sleep interrupts service (implemented).** Because standard monotonic
  clocks stop during sleep
  ([Apple Mach time](https://developer.apple.com/documentation/kernel/mach),
  [Linux clock_gettime(2)](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)),
  both processes use suspend-aware clocks:
  - The proxy vault tracks `CLOCK_BOOTTIME` on Linux (`clock_linux.go`),
    wall clock minus `kern.boottime` on Darwin (`clock_darwin.go`), and the
    wall clock (`ContinuousNow` in `proxy/internal/vault/vault.go`) with a
    bounded-slice wake timer so overdue windows lock before forwarding.
  - The gate uses wall-clock epoch deadlines and `awaitUntilWallClock`
    (`gate/apps/web/src/server/wall-clock.ts`) for holds and waits so time
    asleep counts toward every approval, retry, and hold budget without
    granting a fresh budget on wake. Sleep alone does not trigger the gate's
    restart rule. Properties are checked in
    `verification/tla/SuspendDeadline.tla`.

- **One machine.** The proxy listener stays on loopback, so a cloud box, a
  CI job or a second laptop cannot use it. A person with two machines runs
  two vaults and seals each credential twice, or keeps a VM.
- **Phone approvals need the laptop awake, two HTTPS names and tailnet
  reachability.** The no-domain option also uses a tailnet but only offers
  laptop-browser approvals (section 4.4).
- **Same-address notices.** Today the gate and vault show an amber banner
  for an equal single-host address (including loopback), or for an equal
  public address in a desktop-class browser. A shared public IPv4 address
  on a phone gets a quiet line. Different addresses, including different
  loopback families or a tailnet address versus loopback, yield no match.
  See `SameAddressNotice` in `gate/apps/web/src/components/IntentView.tsx`,
  `addressNotice` in `proxy/internal/admin/assets/app.js`, and the Amber
  Warning Rule in `docs/design/design-system.md`. Keep amber initially.
  A quiet line on both surfaces is a product option only when trusted
  deployment and request facts distinguish local laptop approvals from an
  agent factory or a shared public address (Q5).

- **Backups.** A backup of the whole disk, such as Time Machine's, copies
  the data directory with `ca.key`, and C153 says no doc recommends a backup
  that holds it. Whether Time Machine backs up a directory that only a role
  account can read is unverified; `tmutil addexclusion` would keep it out.
- **A later move to a VM.** A passkey is bound to its RP ID, the vault host
  (`gate/docs/design/scro.md` §9, "Migration"). A vault host the person owns
  can later point at a VM and keep the passkeys; moving a vault between
  hosts is not built.

## 6. Setup steps

Against `gate/docs/deploy/vm.md` and `gate/docs/agent-machine.md`:

| Step | VM | Laptop deployment |
|---|---|---|
| The VM and its firewall (`gate/docs/deploy/vm.md` 1) | A provider account, a VM, a firewall | None |
| Install and custody transfer (`gate/docs/deploy/vm.md` 3; `gate/docs/deploy/README.md`, "The custody transfer") | Host kit, Docker, then the person takes root back | One admin step from the person's own terminal: the dedicated OS user and two system services, as the token forwarder's setup makes its own (token forwarder §4.4). No custody transfer, as long as no agent ran the install |
| DNS (`gate/docs/deploy/vm.md` 2) | Two names, the UI origin and the vault host | Two owned names for the recommended setup. The `--magicdns` route uses the laptop's tailnet name for the vault and `http://scro-gate.localhost:<uiPort>` for the gate |
| Certificates | Caddy by ACME | Two HTTPS certificates on the laptop, or one via `tailscale cert` for `--magicdns` (section 4.4) |
| Set up the proxy and gate processes (`gate/docs/deploy/vm.md` 4, 5) | Setup code, first passkey, unlock, sign-in | The same, plus the service and launch configuration |
| Join the tailnet (`gate/docs/agent-machine.md` 1) | Each machine in the tailnet model | None for agents. The laptop joins for the no-domain route or phone approval. The phone joins to approve |
| Source CIDRs | The machine's address, which can change (`gate/docs/deploy/README.md`, model table) | Loopback, which stays |
| Mint, connect, retire old tokens (`gate/docs/agent-machine.md` 4 to 10) | A tap, the setup line, `scro doctor` | The same, plus the confinement for each agent (section 7) |

## 7. Options

Every option needs layer 1 (section 2.2), a real vault host (section 4.4),
and the setup steps of section 6. They differ in the confinement. Every
option needs builds of both processes for each supported OS, with system
services and upgrades. Today they ship as
Docker images (`.github/workflows/gate-docker.yml`, `proxy-docker.yml`),
and `gate/deploy/run-local.sh` builds and runs plain processes for local
runs and end-to-end tests. It uses loopback TCP, a development gate origin
and a plaintext vault listener configured with a test vault origin.
It lacks service ownership, production vault TLS and agent confinement.

**A. The harness's own sandbox, with scro's settings.**

- Builds: a guide per harness with the settings that come closest to
  section 3.1, such as Claude Code's `sandbox.allowUnsandboxedCommands:
  false` and `failIfUnavailable`; a `scro doctor` check of those settings.
- Setup: settings per harness; nothing to install.
- Leaves: the agent's own tools and MCP servers outside, the harness's
  proxy in front of scro's, the keychain open in Claude Code (section 3.4),
  and one guide to keep current per harness.

**B. scro confines the agent with the OS sandbox.** The run wrapper starts
the whole agent with Seatbelt on macOS or bubblewrap on Linux. Setup
supplies the protected launch inputs in section 4.2.

- Builds the launcher, profiles, TCP bridge for bubblewrap and
  `scro doctor` checks. Verify the whole-agent profile before support.
- Install bubblewrap on Linux. Ubuntu 24.04 also needs an admin step for
  its AppArmor profile. Seatbelt ships with macOS.
- Verify Seatbelt synthetic input, `task_for_pid`, Authorization Services
  and IOKit HID. Test each supported harness's startup and login with the
  keychain closed, and its proxy chain when nested (sections 3.2 and 3.4).
  bubblewrap permits dev servers inside its own network namespace.
  A host-based Seatbelt agent needs a separate supported way to test its
  own server while preserving host isolation.
- Supporting the wrapper changes the sandbox runner scope in
  `proxy/PRODUCT.md` (Q2).

**C. A microVM per agent.** Evaluate Docker Sandboxes first, with
the per-port rule and host routes closed as in section 3.2.

- Builds a locked guest profile and verifies the credential and proxy
  chain. Apple `container` and Lima would need an isolated network
  listener and guest egress control before they qualify.
- Install the VM tool and image, provision the guest trust store, and
  keep the harness and its login inside the guest. Docker Sandboxes also
  needs a Docker account.
- Shares the workspace and adds a separate kernel. The integration
  remains unverified, including the host-side setup in section 3.2.

**D. A dedicated OS user for the agents,** as C127 gives the scro VM one.

- Builds: a setup for the user; a firewall rule that limits it to the proxy
  port, an `owner` match on Linux; pf's equivalent on macOS is unverified.
- Setup: root once; the person's repos shared with a second user.
- Leaves: setuid binaries run, every loopback port without the rule, and on
  macOS the GUI session unverified (section 3.3).

**Rejected.**

- **scro in a local VM, the agents unconfined.** It brings back a VM's setup
  while the agents still run as the person, who can become root with one
  typed password, and root on the machine reaches into the VM.
- **`localhost` as the vault host:** section 4.4.
- **Landlock alone:** section 3.3.
- **Rootful Docker:** its group is root (section 3.3).

## 8. Release gate

Support laptop deployment after launch, on the person's own machine
(C-laptop-deployment). An agent factory keeps the scro VM (C153). Laptop
deployment saves the VM, firewall and custody transfer (section 6) and
exposes unlocked credentials to root on the laptop (section 5).

Each OS qualifies independently. Verify a whole-agent profile against all
the requirements in section 3.1, including the end-to-end checks. Both Linux
(`bwrap --unshare-net` with an in-process UDS-to-TCP bridge) and macOS
(deny-default `system.sb` Seatbelt) have implemented and qualified
profiles; section 11 records the current release details. Profiles that fail
or remain unverified stay unsupported.

### Implementation recommendations

1. **Layer 1 always.** One admin step from the person's own terminal makes
   the dedicated OS user and the two system services on the token
   forwarder's machinery: its OS user, its root-owned binary check and its
   socket-activated service units (`docs/design/token-forwarder.md` §4.1).
   The forwarder's `--remove` deletes that OS user once no machine name is
   left (§4.4), so it must keep the user while the deployment's services
   use it. The seam moves to Unix sockets.
2. **Evaluate native profiles and microVMs.** Start with the Seatbelt and
   bubblewrap candidates in option B and evaluate option C separately.
   Options A and D leave required routes open. The release gate applies to
   either mechanism, and the profile for each OS is open (Q3).
3. **Two owned HTTPS names** even for laptop-only approval, or `--magicdns`
   with cookie-free `http://scro-gate.localhost:<uiPort>` sessions.
4. **Use explicit loopback source CIDRs** for the native transports and
   keep the current amber notice on both surfaces. Let displayed deadlines
   elapse through suspend (sections 4.1 and 5).

## 9. What changes where, if built

| Where | Change |
|---|---|
| `proxy/PRODUCT.md` | The intro ("A remote proxy"), "Proxy" ("runs on a VM where no agent holds root"), "Machine" ("runs no service that holds a credential", "sets `HTTPS_PROXY` to the VM", the CA "only through the process environment") and "Out of scope" (a local service that holds credentials, a sandbox runner), as Q2 decides |
| `proxy/AGENTS.md`, `proxy/README.md` | "The machine never holds a credential"; "keeps your credentials off the machine your AI agents run" |
| `GLOSSARY.md` | "scro" ("keeps an agent's credentials off the machine"), "machine" ("never a credential"), "proxy process", "scro VM", "custodian"; section 10's proposed term |
| `gate/docs/deploy/unsupported.md`, `gate/docs/deploy/README.md` | The deviation beside "An agent user on the scro VM"; the README's opening and its "Not supported" list; "Platforms that stop idle instances" for a machine that sleeps; a guide for the deployment |
| `gate/docs/ARCHITECTURE.md`, `gate/docs/design/scro.md` | "Topology" ("holds no GitHub token and no passkey") and "Tamper resistance"; scro.md's opening line |
| `docs/design/token-forwarder.md` | `--remove` keeps the OS user while a laptop deployment uses it |
| Packaging | Native builds of both processes for each supported OS, their service units and upgrades |
| `gate/apps/cli` | The setup of the two services; `scro run --confine`; the profile and the bridge; `scro doctor` checks |
| `proxy/`, `gate/` | TCP proxy listener, two Unix socket seams, UI-only gate endpoint and suspend-aware deadlines |
| Gate app and vault page | Same-address treatment on both surfaces if Q5 changes it |
| `gate/skills/scro/SKILL.md` | What a confined agent sees when a tool ignores `HTTPS_PROXY` |
| `docs/design/telemetry.md` §2 | A counter for laptop deployments and one for confined runs, at the build |

## 10. Local command confinement vs. laptop deployment

Opt-in per-command kernel confinement for enrolled forwarder machines
(`scro run --confinement=sandbox`, C-local-confinement) is implemented
separately from full laptop deployment: it adds Darwin Seatbelt with per-port
data-only forwarder session leases and Linux `bwrap` namespaces in
shared-loopback compatibility mode (`~/.config/scro/confinement.json`,
default `none`), and defines `confinement`, `confinement file`, and
`session lease` in `GLOSSARY.md`. Full laptop deployment (running the proxy
and gate processes under a dedicated local OS user with qualified whole-agent
profiles on Linux and macOS) is implemented and documented in
`gate/docs/deploy/laptop.md` (see section 11).

## 11. Implementation status and resolved choices

Q1 and the OS rollout condition are decided in section 8. Choices resolved in
the implementation:

- **Q2 (`proxy/PRODUCT.md`).** Amended to allow verified laptop deployments
  under a dedicated OS user (`_scro` on macOS, `scro` on Linux) with private
  `0600` Unix-socket seams, `0700` data directories, no proxy CA in OS
  keychains, and whole-agent confinement (`bwrap --unshare-net` on Linux,
  deny-default `system.sb` Seatbelt on macOS). Unconfined machines and agent
  factories remain out of scope.
- **Q3 (Confinement profile per OS).**
  - **Linux:** implemented and qualified with root-owned `bwrap --unshare-net
    --unshare-ipc --unshare-uts --new-session`, isolated
    `$HOME`/`/tmp`/`/dev/shm`/`/run`, workspace persistence overlays, strict
    env allowlist, and an in-process read-only UDS-to-TCP proxy bridge at
    `/run/scro-bridge/proxy.sock` (`scro run --confinement=whole-agent`).
  - **macOS:** implemented and qualified with deny-default Seatbelt
    (`(version 1) (deny default) (import "system.sb")`), a single leased
    loopback port, no blanket `mach-lookup`, closed Keychain/IOKit
    HID/Authorization Services/GUI/cross-process access, `XCRUN_CACHE_PATH` and
    root-owned CLT `git` path handling, `.git` `file-write-unlink` rename
    protection, linked-worktree `.git` protection, and kernel-backed nested
    detection.
- **Q4 (Browser setup).** Both modes are implemented in `sudo scro setup
  laptop`:
  - **Two owned HTTPS names (recommended):** ACME DNS-01 certificates, with
    optional `--tailnet-ip` on Linux for phone approvals (port `443` and
    `--tailnet-ip` are currently refused on macOS until launchd multi-socket
    activation is wired).
  - **Tailscale MagicDNS (`--magicdns`):** vault on
    `https://<machine>.<tailnet>.ts.net` (issued via `tailscale cert`) and
    loopback-only UI on `http://scro-gate.localhost:<uiPort>` using R21
    enforced cookie-free sessions (`X-Scro-Session` / `X-Scro-SignIn` plus
    IndexedDB `K_ui` `X-Scro-Device-Proof`, zero `Set-Cookie` headers).
- **Q5 (Same-address notice).** Kept amber on both the gate app and the vault
  page.
- **Seam transport and suspend deadlines.** Private Unix-socket seams
  (`SCRO_GATE_SEAM_SOCKET`, `SCRO_GATE_PROXY_FETCH_SOCKET`) with
  `SCRO_GATE_UI_ONLY=true` and `SCRO_GATE_TRUST_PROXY=false` are implemented.
  As detailed in section 5, the proxy vault tracks suspend-aware dual clocks
  (wall time plus `CLOCK_BOOTTIME` on Linux or wall minus `kern.boottime` on
  macOS), while the gate enforces approval deadlines and hold budgets against
  wall-clock epoch deadlines (`Date.now()` / `Clock.currentTimeMillis`) with
  `awaitUntilWallClock`; both are modeled in
  `verification/tla/SuspendDeadline.tla`.
- **Automated CI qualification vs. host release testing.**
  `.github/workflows/seam-e2e.yml` (`gate/e2e/src/whole-agent-qualification.test.ts`)
  qualifies Unix-socket gate+proxy, `setupLaptop` staging/unit
  rendering/`doctor`, nested global-npm `scro`, active `confinement why`, PTY
  `SIGINT`, and Linux `bwrap --unshare-net` whole-agent `gh` + MCP + passkey
  approval. `.github/workflows/macos-se-check.yml`
  (`gate/apps/cli/src/confinement/macos-whole-agent.test.ts`) qualifies macOS
  deny-default `system.sb` Seatbelt (`403` lease probe, `.git`/hook write
  denial, HID/Mach checks). Root `launchd`/`systemd` unit activation, live
  ACME/Tailscale renewal, and interactive third-party harness TUI sessions are
  separate host-qualification steps.
- **Telemetry.** `SCRO_GATE_DEPLOYMENT=laptop` is emitted in both Linux
  systemd and macOS LaunchDaemon gate units, and `gate_uds_seam` and
  `gate_cookie_free_session` optional flags are recorded when active
  (`docs/design/telemetry.md` §2.2).
- **Doctor.** Passive `laptopNotes` checks in `scro doctor` inspect
  directory modes, unit presence/writability, macOS `tmutil` exclusions, and
  confinement tool availability without reading `0600` secret files.
