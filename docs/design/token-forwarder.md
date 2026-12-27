# Token forwarder

Status: built (`gate/apps/cli/src/forwarder/`, `scro forwarder`, `scro setup forwarder`,
and the vault page's setup line after a mint — now the default setup path
with hardware-bound machine keys and local session groups,
`docs/design/hardware-machine-identity.md`, C-hardware-machine-identity).
The owner answered Q2 to Q6 on 2026-12-07 (C494) and Q1 (`proxy/PRODUCT.md`
amendment) on 2026-12-09 before the initial build (§12). Terms are in
`GLOSSARY.md`.

How a machine keeps the machine token and machine key from its agents. A
process under an OS user of its own holds the token and its P-256 machine key,
signs each TLS 1.3 `CONNECT` with `Scro-Key-Proof`, and mints narrowed local
session secrets for agent groups. Agents reach it on loopback with a secret
that works only there. An agent can still do everything the policy allows; it
can no longer read, print or copy the token or the machine key. Default at
machine setup; direct env-file setup stays available as a fallback.

## 1. The problem

On a machine every agent can read the machine token.

- **Where it is.** In the env file's `HTTPS_PROXY` line,
  `https://AGENT:TOKEN@HOST:PORT` (`proxyAgentId` in
  `gate/apps/cli/src/keys/env-file.ts`), and in the environment of every
  process the run wrapper starts and every shell that loads the env file
  (`loadAndExec` in `gate/apps/cli/src/run.ts`). A process's environment is
  readable by other processes of its OS user (`/proc/<pid>/environ` on
  Linux).
- **Who runs as that user.** The agents, and everything that needs the
  token: each program that reads `HTTPS_PROXY`, scro's own commands, which
  load the env file themselves (C274), and any downstream proxy that chains
  to `HTTPS_PROXY`. File modes cannot tell them apart. The setup docs say so:
  "Processes of one OS user can read each other's token"
  (`gate/docs/agent-machine.md`, "Ask the person first", item 3).
- **A keychain item behind a password or Touch ID** would prompt on every
  read. An "always allow" for one program would have to name the shell or
  the runtime that reads it, and so every script they run.
- **A read is a leak.** An agent that prints the env file puts the token in
  its transcript, and the transcript goes wherever transcripts go: a backup,
  a sync to another machine, a provider's logs. The remedy is a new mint and
  a new setup with the person.
- **Setup without the forwarder.** `scro setup env --connect` reads the setup
  line at a hidden prompt (keeping the token out of arguments and history, not
  out of the env file). Without the forwarder, any agent running as that user
  still reads the env file.

What limits a copy today (`proxy/docs/ARCHITECTURE.md`, "Machine
tokens"):

- **Source CIDRs.** Required at mint, with `0.0.0.0/0` only when explicit;
  by default the first use binds the token to the machine's address, `/32`,
  or the `/64` of an IPv6 one (C159). An address is not a machine: every
  host behind the same NAT address can use a copy, and any host can when the
  person picked `0.0.0.0/0`.
- **Expiry.** At most `SCRO_PROXY_MAX_TOKEN_TTL`, 30 days by default.
- **The policy and its approvals,** which hold for a copy as for the
  original.

`proxy/PRODUCT.md` states the requirement ("Machine token"): "The token is
bound to a hardware key on the machine when enrolled through the token
forwarder ... A copy of the token does not authenticate from another host."
Hardware binding and local session groups now live on top of the token
forwarder (`docs/design/hardware-machine-identity.md`,
C-hardware-machine-identity).

## 2. What the design keeps

- **Agents keep every request the policy allows.** The forwarder adds the
  token and parses nothing inside the tunnel.
- **The proxy listener verifies `Scro-Key-Proof` on key-bound tokens:**
  `CONNECT`, `Proxy-Authorization: Basic`, TLS 1.3 (HTTP/1.1 or HTTP/2
  multiplexed streams). For a token enrolled with a machine key, the forwarder
  attaches `Scro-Key-Proof` bound to the TLS 1.3 RFC 8446 §7.5 EKM
  (`EXPORTER-scro-connect-v1`) and omits IP source CIDRs. For an older bearer
  token without a machine key, the proxy listener keeps IP-bound `CONNECT`
  behavior unchanged.
- **The env file keeps the CA lines and the placeholders.** Neither is a
  secret, and agents still need the proxy CA: their TLS ends at the proxy
  process's leaf, through the tunnel.
- **Renewing needs nothing on the machine.** `token.renew` keeps the
  token's secret and enrolled machine key ("Machine tokens").
- **Default at setup.** The token forwarder with `--enroll` is the default on
  macOS and Linux when an admin can install the service; direct env-file setup
  (`scro setup env --connect`) stays available as a fallback when no forwarder
  can be installed.

## 3. Summary

```
agent ──HTTPS_PROXY=http://AGENT:scrofw_…@localhost:PORT──▶ token forwarder (OS user _scro)
  env file: forwarder line, CA, placeholders                  │  token store, mode 600
                                                              └──TLS, CONNECT, machine token──▶ proxy listener
```

| Today | With the forwarder |
|---|---|
| env file: `HTTPS_PROXY=https://AGENT:scro_…@HOST:PORT` | env file: `HTTPS_PROXY=http://AGENT:scrofw_…@localhost:PORT` |
| a copy works from the token's source CIDRs | a copy of the forwarder secret works only at this machine's forwarder |
| a leaked token: a new mint, a new setup | a leaked forwarder secret: `--new-secret`, no tap |
| setup: `scro setup env --connect` as the agents' user, the setup line at a hidden prompt | setup: `sudo scro setup forwarder --user NAME`, as root, from a terminal that is not the agents', the setup line at a hidden prompt |

## 4. The forwarder

### 4.1 The OS user, the store and the service

- **The OS user.** `_scro` on macOS, a role account created with a free UID in
  `450..499`, `/usr/bin/false`, and `/var/empty`
  (`sysadminctl -addUser _scro -UID <uid> -shell /usr/bin/false -home /var/empty -roleAccount`);
  `scro` on Linux, a system account (`useradd --system --no-create-home --shell
  /usr/sbin/nologin scro`). No login, no sudo.
- **The token store.** A directory the forwarder user owns, mode 700, with
  one file per machine name, mode 600: the proxy URL without its token, the
  machine token, the proxy CA, the SHA-256 of the forwarder secret, the OS user
  whose env file holds that secret, and for an enrolled key-bound token its
  `key_tier` (`secure_enclave`, `tpm2`, or `forwarder`), `key_file`,
  `public_key`, and `token_id`.
- **The binary.** A copy of the CLI's own binary, run as `scro forwarder`,
  with `libscro_se.dylib` copied root-owned beside it on macOS when present.
  The binary and every directory above it belong to root, and no group or
  other user may write them; setup checks this, and so does the forwarder
  at each start. Otherwise the agents' user replaces the binary and reads
  the token at its next start. A `/usr/local/bin` that a package manager
  gave the person's account fails the check.
- **TPM access on Linux.** When `/dev/tpmrm0` and group `tss` exist at setup,
  the systemd `.service` unit adds `SupplementaryGroups=tss` and
  `DeviceAllow=/dev/tpmrm0 rw` so the forwarder can sign with the TPM without
  broadening device access on hosts without one.
- **Local sessions and peer UID check.** The forwarder keeps an in-memory
  `SessionRegistry` (preserving systemd `ProtectSystem=strict`) exposed only to
  loopback control requests carrying `X-Scro-Forwarder-Control: 1` under
  `/_scro/v1/sessions*` (all other non-`CONNECT` requests still get `405`). On
  Linux, the forwarder also verifies the loopback peer's UID against
  `/proc/net/tcp` and `/proc/net/tcp6` before serving control or session
  requests.
- **The service and socket activation.** On macOS a launch daemon in
  `/Library/LaunchDaemons/dev.scro.forwarder.plist` with `UserName`
  (launchd.plist(5): honoured only in the system domain), `RunAtLoad`,
  `KeepAlive`, `ThrottleInterval=1`, `SCRO_SOCKET_ACTIVATED=1`, and a
  `Sockets` (`Listeners`) entry holding `127.0.0.1:PORT` (and `::1:PORT` when
  IPv6 loopback is available); the forwarder receives its listening fds via
  `launch_activate_socket` (`bun:ffi` against `/usr/lib/libSystem.B.dylib`). On Linux a systemd `.socket` unit
  (`/etc/systemd/system/scro-forwarder.socket`, with
  `ListenStream=127.0.0.1:PORT`, `ListenStream=[::1]:PORT` when IPv6 loopback
  is available, `ReusePort=no`, `Before=systemd-user-sessions.service`,
  `WantedBy=sockets.target`) and matching `.service` unit (`Requires=`,
  `User=`, `Environment=SCRO_SOCKET_ACTIVATED=1`, `Type=notify`,
  `SuccessExitStatus=130 143`, ordered before `systemd-user-sessions.service`).
  When `SCRO_SOCKET_ACTIVATED=1` is set, the forwarder adopts the inherited fds
  through `net.Server.listen({ fd })` and refuses to bind the port itself if
  none were handed over. Both bind the port at boot before user sessions and
  keep it bound in the service manager across restarts and crashes. Before it
  listens, the forwarder reads each handed socket's address (`getsockname`)
  and refuses to start unless each is bound to `127.0.0.1:PORT` or
  `[::1]:PORT`, with `127.0.0.1:PORT` among them and `[::1]:PORT` too when
  IPv6 loopback is available: launchd hands over an unbound socket when
  another process holds the port as it loads the daemon. Then the refusal says
  to stop that process and rotate each forwarded machine's secret with `--new-secret`;
  when only `[::1]:PORT` is missing, it says to run setup again. On macOS,
  when the forwarder's start fails, on a refusal or another cause, it writes
  one line that starts with `scro:` to the log, waits a minute, then exits,
  so launchd's restarts add a line a minute to the log, not one a second. A
  running forwarder writes only lines that start with `scro forwarder:`, so
  the log's last line tells whether its latest start failed. `status.json` records the running binary's SHA-256 (`binary_sha256`) only
  after the service starts on it, so a setup run that fails after replacing the
  binary still triggers a restart on the next run or `--upgrade`.
- **The log.** On macOS the launch daemon's stderr goes to
  `/Library/Logs/scro/forwarder.log`. Setup makes the directory, owned by root,
  and the file, owned by the forwarder's user and group `admin`, mode 640, the
  way group `adm` reads the journal on Linux. The forwarder empties it once it
  passes 4 MiB, checking at its start and each minute; a forwarder that
  listens then says that it still does. When it fails, it stops the minute's
  check, checks once more, then writes the failure's line, so that line stays
  last. On Linux the journal keeps it.
- **Its memory.** A process of another OS user cannot read it without root.
  The forwarder turns core dumps off.

### 4.2 What an agent sends

The env file's proxy line, the forwarder line:

```sh
export HTTPS_PROXY=http://box1-claude:scrofw_Q2x…@localhost:47200
```

- **The machine name as user name.** The forwarder picks the token by it, and
  the CLI keeps finding the env file by it (`agentIdOf`, C426). `scro run
  --label` adds a session label to it in the command's `HTTPS_PROXY`,
  `box1-claude+LABEL` (`docs/design/jwt-trust.md` §4); both read the part
  before the `+`.
- **A password, the forwarder secret.** `scrofw_` and 32 random bytes in
  base64url, one per env file. A user name alone would not do: git asks its
  credential helpers for a password when a proxy URL has a user name and
  none (`git help config`, `http.proxy`).
- **`http`.** The hop is loopback. It also lets in clients that cannot
  reach a TLS proxy, such as Python's `urllib` (`gate/docs/agent-machine.md`,
  "Node, Bun and Python").
- **`localhost`.** The forwarder listens on `127.0.0.1` and `::1`, and the
  line names it by host, as the setup lines name the proxy.

For each connection the forwarder:

1. Takes only `CONNECT`; anything else → `405` and close.
2. Checks `Proxy-Authorization: Basic`: a machine name it holds, and a password
   whose SHA-256 is that agent's. Else `407` with `Proxy-Authenticate:
   Basic realm="scro"` and a `scro:` line that names the forwarder secret.
   The first `407` keeps the connection open for the retry, a second closes
   it, as the proxy listener does (D128).
3. Connects to the proxy host the machine's file names, over TLS checked
   against that file's proxy CA alone, and sends the same `CONNECT` with
   `Proxy-Authorization: Basic` of the machine name, the session label the agent
   sent, if any, and the machine token.
4. Writes the proxy listener's answer back as it came: status, headers and
   body, so a `407` "machine token expired at …" or a network guard's
   `403` reaches the agent unchanged. On `200` it copies bytes both ways
   until either side closes or 10 minutes pass without traffic in either
   direction.

The forwarder also enforces explicit limits so one agent or an idle-socket
flood cannot stall others:

- Connections that have not yet sent a whole request head have a 5-second
  head timeout and a cap of 256. When the cap is full, the oldest of them gets
  `503 Service Unavailable` with a `scro:` line that says to retry in a few
  seconds, and closes, so new `CONNECT` bursts proceed. A connection leaves
  this count once its whole head is read, so a valid `CONNECT` waiting on its
  check is never the one refused.
- Active tunnels are capped at 128 per agent and 1024 total; excess requests
  get `503 Service Unavailable` with a `scro:` line instead of a silent drop.
- Each listening socket takes at most 1536 connections at once: the total
  tunnel cap plus twice the cap of connections still sending a head.
- If the initial read of the token store failed, requests get `503 Service
  Unavailable` with a `scro:` line instead of `407`; a transient read error
  after startup keeps the last valid in-memory map, and one corrupt record is
  skipped without affecting other agents.
- Connections closed after an error response (`400`, `405`, `407`, `502`,
  `503`, or a non-200 upstream answer) are force-destroyed after 150 ms if
  the peer holds its side open, so held sockets cannot fill a listening
  socket's 1536 connections, and shutdown (`close()`) destroys active sockets immediately so restarts do
  not wait on open tunnels.

It logs the machine name, the `CONNECT` host, the status and the byte counts,
never the token or the forwarder secret (`proxy/AGENTS.md`, "Security
invariants", carried over).

### 4.3 Several tokens, several users

One forwarder, on one port, holds every machine name set up on the machine. Each
env file has its own forwarder secret, readable only by its OS user, so the
agents of one user cannot use another user's token: as today, when each env
file is readable only by its owner.

### 4.4 Setup: `scro setup forwarder`

```
sudo scro setup forwarder --enroll --user NAME (--vault URL | --proxy HOST:PORT --ca-sha256 SHA256) [--agent ID] [--replace TOKEN_ID]
sudo scro setup forwarder --user NAME [--agent ID] [--new-secret | --refresh-ca SHA256 | --upgrade | --remove] [--stdin]
```

With `--enroll`, setup runs local preflight checks first (checking `NAME`'s
`~/.config/scro` files, C-enroll-preflight, and staging root-owned
`libscro_se.dylib` on macOS before key creation), generates a P-256 machine key
on the strongest available custody tier (`secure_enclave`, `tpm2`, or
`forwarder`), opens a `machine_offer` on the vault listener (or over the proxy
listener `:8080` via `--proxy HOST:PORT --ca-sha256 SHA256` on hosts that
cannot reach `:443`) with a proof of possession, prints an 8-digit confirmation
code (plus `#machine-offer=<id>` URL and QR code when `--vault` is given),
waits for the person's one-tap `token.mint`/`token.replace` on the vault page,
then writes the store and `NAME`'s env file
(`docs/design/hardware-machine-identity.md` §3).

Without `--enroll`, an admin runs it as root, from a terminal that is not one of the agents' (an
SSH session as the admin, or the person's own terminal):

1. Refuses unless it runs as root. Checks NAME's sudo rights (§5, Q4).
2. Reads the setup line at the hidden prompt `scro setup env --connect` uses,
   the same code (`gate/apps/cli/src/keys/setup-proxy.ts`), or from stdin when
   stdin is no terminal, so an installer can pass it. Never from its arguments.
   It checks the line's shape, reads the proxy CA from the proxy listener and
   keeps it only when its SHA-256 is the line's.
3. Makes the OS user, the token store, the binary's copy and the service,
   when missing; writes the machine's file; starts or restarts the service
   and waits until it starts. On macOS, after a restart, that is until its
   log gains a new `scro forwarder: listening` line, as launchd answers on
   the port before the forwarder takes its sockets. Otherwise it is until the
   port answers: on Linux after systemd reports the forwarder ready, and on
   macOS only for a forwarder its log already shows serving. Only then does
   it check that the service manager reports the service running, because
   launchd does not report that right after it loads the job.
4. Writes NAME's env file, owned by NAME, mode 600: the forwarder line, then
   the setup lines `GET /v1/setup-lines` serves through the forwarder. The
   env file is `~/.config/scro/env`, or `env.<machine name>` when that holds
   another agent's line (C426).
5. Prints the env file's path and how to load it, never the token, and
   `scro whoami` to run as NAME.

`--new-secret` writes a new forwarder secret into NAME's env file and the
store, and keeps the token. It first loads the forwarder again when setup
would, such as when its latest start failed (§4.5), and waits until it
starts, so it fails and writes no secret while another process holds the
port or the forwarder does not start.
`--refresh-ca SHA256` re-pins one forwarded machine record's `ca_pem` to the
proxy CA served by the record's stored host and port, verified via
`pinnedProxyCA` against the 64-character lowercase hex SHA-256 from the vault
page (sending no machine token), and refreshes `NAME`'s `~/.config/scro/ca.pem`
and `~/.config/scro/certs` through the dropped-privilege helper under
`~/.config/scro/.env-lock` (the same lock `scro setup env --connect`, the
vault's **Without the scro CLI** shell setup command, and the vault's
standalone CA command use for direct profile and trust publication). It
requires `--agent ID` when `NAME` has several forwarded machines, rejects
conflicts when another forwarded record or direct profile in `NAME`'s
`~/.config/scro/env*` (inspected via the dropped-privilege helper across both
`HTTPS_PROXY` and `https_proxy`, failing closed on undetermined endpoints and
returning endpoint metadata only, and rechecked inside `~/.config/scro/.env-lock`
before writing the home CA) points to a different proxy endpoint, refuses
records with unsupported JSON fields, preserves the accepted record mode
(`0600` or `0400`), keeps token, forwarder secret, env file, config, service
and binary bytes untouched, defers cancellation through bounded home-writing
helpers (`write-ca-certs`, `write-setup-home`, `write-env`, `rotate-env`) using
an atomic owner-marked symlink lock, an explicit `SIGTERM` → `SIGKILL` reap
deadline, and owner-scoped dropped-privilege lock recovery (`release-env-lock`)
so a stalled helper cannot keep either lock while read-only inspection stays
cancelable, and publishes the
validated private pin first so a failed home update can be finished by retrying
the same command. Existing installs whose root-owned forwarder binary predates
`--refresh-ca` must run `sudo scro setup forwarder --user NAME --upgrade` first
so the helper supports inspecting direct profiles.
`--remove` takes NAME's machine names off the forwarder. When other machine names are
left and the forwarder does not serve them afterwards, the command fails: NAME's are off by
then, and `--upgrade` for one of the others loads the forwarder again. When
none is left, it stops the service and waits until its process ended, removes
the service and its log, deletes the OS user, and last removes the token store
and the binary's copy. On macOS it deletes only the user's record
(`dscl . -delete /Users/_scro`), not its home, `/var/empty`, which other system
accounts share. It fails when the service does not stop or the user is still
there afterwards. The service may be gone by then, but the token store stays,
so the same command can be run again. NAME's env file keeps its dead forwarder line, and
the command says to connect again with `scro setup env --connect` and paste the setup line.

`scro setup env --connect` as NAME refuses a machine name whose env file holds
a forwarder line, and names `sudo scro setup forwarder`, so the token never
lands in the env file by mistake.

### 4.5 Renewal, a new token, upgrades

- **Proxy CA replacement:** `sudo scro setup forwarder --user NAME --refresh-ca SHA256`
  (with `--agent ID` when `NAME` has several forwarded machines at that
  endpoint; on an existing install whose root-owned forwarder binary is older,
  run `sudo scro setup forwarder --user NAME --upgrade` first). Keeps the
  machine token, forwarder secret and env file; the serving forwarder reloads
  the updated record for new tunnels while established tunnels keep their TLS
  state.
- **Renewal:** nothing on the machine.
- **A new mint, or `token.replace`:** the setup again, with the new setup
  line. The forwarder secret stays.
- **An env file that held a direct machine token:** setup refuses the same
  token, which agents could already read. For another one it asks the proxy
  listener, with one `CONNECT` that carries the old token, whether that token
  is still active: neither revoked nor expired. It says to revoke the old token
  only then. That `CONNECT` counts as a use: it binds a token that waits for
  its first use, and one from outside the token's source CIDRs records the same
  anomaly an agent's would. It asks only when the old token's proxy is the new one, whose proxy CA it has pinned. When
  it gets no answer, it says how to tell: **Revoke it with the same tap** on
  the vault page already revoked the token, and **Keep it** left it to revoke
  once forwarding works.
- **Edit source CIDRs:** nothing on the machine; the next use binds.
- **An upgrade of the CLI** does not reach the copy. `scro doctor` says when
  the forwarder's version differs from the CLI's, and the setup with no
  setup line, `sudo scro setup forwarder --user NAME --upgrade`, copies the
  binary again.
- **A forwarder that does not serve.** `scro doctor` says when the forwarder
  is installed but its service does not run, or, on macOS, when its log ends
  with a failed start: while it waits after one, launchd shows it as running, and
  after a refusal another process answers on the port. It reads the last
  4 KiB of the log and adds its last line on macOS, or the command that shows
  the log when the person may not read it. Only an account that may read the
  log, such as one in group `admin`, learns of a failure while launchd shows
  the forwarder running; to any other account `scro doctor` says that it could
  not check, and names `sudo tail -n 5` on the log. When the log ends with
  the line of its emptying, the run has neither listened nor failed yet:
  `scro doctor` says that it could not check, and names the setup that loads
  the forwarder again. Setup boots
  out a forwarder whose log ends with a failed start or its emptying, checks
  that no process listens on the port, loads it again, and waits for its
  `listening` line. On macOS neither takes an answer on the port to mean
  that the forwarder serves: setup asks the port only about a forwarder its
  log already shows serving.

### 4.6 The choice at setup

`gate/docs/agent-machine.md`, "Ask the person first", gains a sixth
question: keep the machine token from the agents? One line of cost: it
needs an admin once, to make an OS user and install a system service.

- On an agent factory: recommend it.
- On the person's own machine: offer it.

After a mint, the vault page shows one setup line and the command to paste it
at, `sudo scro setup forwarder --user NAME`. **Env file only** and **Every
shell**, which take the same line, fold under **Other ways to set it up**
(C-one-setup-line).

## 5. sudo and root

The forwarder protects the token only from processes that cannot become
root or its own OS user.

- **The agents' user is root, has sudo without a password, or belongs to a
  root-equivalent group (`docker`, `lxd`, `incus`, `libvirt`, `disk`):** the
  setup refuses (Q4). The mode would promise what it cannot keep.
- **`NAME` can become root with the person's approval, or is the person's own
  login:** the setup warns, in one sentence, that the forwarder protects little
  there, and goes on (C-forwarder-weak-isolation). It then prints the commands
  that make an OS user for the agents and set up the forwarder for that user.
  An install shows the warning before the hidden prompt or the machine offer.
  The other modes, such as `--upgrade` and `--new-secret`, keep one line, and
  only for sudo with a password.
  Any of these triggers it:
  - `NAME` has sudo with a password. A command an agent runs with `sudo` makes
    the person type the password, and whatever then runs as root reads the
    token store. On macOS the warning adds Touch ID when `/etc/pam.d/sudo` or
    `/etc/pam.d/sudo_local` enables `pam_tid.so`: a touch then replaces the
    password.
  - `NAME` is in an administrator group: `admin` on macOS, `sudo` or `wheel` on
    Linux. A system dialog makes its members root for their password, without a
    sudo rule.
  - `NAME` is the person's own login: the user who ran `sudo` (`SUDO_USER`), the
    console user of macOS (the owner of `/dev/console`), or the owner of a
    graphical session on Linux (`loginctl`). An agent there shares the person's
    login session.
- **`NAME` is an OS user of the agents' own, with no sudo and in none of these
  groups:** the forwarder keeps the token from the agents, and the setup warns
  of nothing.
- The sudo check runs `sudo -l -U NAME` as root (with `LC_ALL=C`), looking for
  `NOPASSWD:` or `!authenticate`, and inspects `NAME`'s group memberships
  (`id -Gn NAME`). It does not check `doas` or polkit rules.

## 6. Threats

### 6.1 Closed

- **An agent reads, prints or copies the token:** from the env file, a
  process's environment, a transcript, or the terminal it was pasted in.
  Agents hold only the forwarder secret.
- **A copy used from another host inside the token's source CIDRs:** a
  shared NAT address, or a token minted for `0.0.0.0/0`. The forwarder secret
  works only at this machine's forwarder, on loopback.
- **A leak no longer costs a mint.** An admin replaces a leaked forwarder secret
  with `--new-secret`, with no tap and no new setup line; the machine
  token never moved.
- **Port capture across restarts and crashes.** Socket activation (systemd
  `scro-forwarder.socket` on Linux and launchd `Sockets` on macOS, started
  before user sessions) keeps the listening loopback port bound in the service
  manager across upgrades, restarts, and crashes, and setup does not restart
  the service merely for a record add, `--new-secret`, `--refresh-ca`, or
  partial `--remove`.
  Another local user attempting to bind the port gets `EADDRINUSE`.

### 6.2 Left

- **An agent on the machine uses the forwarder** as the token allows, which
  `proxy/PRODUCT.md` accepts ("An agent on the machine can still use the
  proxy while the agent is running here"; D126).
- **Root,** and any process that becomes root or the forwarder's user,
  reads the store (§5).
- **The setup line at setup.** It passes through the terminal and the
  clipboard of whoever pastes it. A terminal multiplexer that runs as the
  agents' user sees what is typed into its panes, a hidden prompt included.
  Q2 b, left for the hardware forwarder, closes this.
- **The forwarder secret on loopback** crosses in plain HTTP: root, and any
  user who may capture loopback packets, reads it.
- **A process that holds the port before the service manager binds it** (for
  example after `--remove` or when the unit is manually unloaded) receives any
  forwarder secrets clients still send. Socket activation keeps the listening
  socket bound in systemd or launchd across restarts and crashes once
  installed. On macOS the port is safe only once launchd has bound it: when
  another process holds `127.0.0.1:PORT` as launchd loads the daemon, the
  forwarder refuses to start (§4.1), and `scro doctor` reports it to an
  account that may read the forwarder's log (§4.5). If another
  process ever held the port, rotate every machine name with `--new-secret`.
- **An agent in a container** on the machine reaches the host's loopback
  only with host networking (Q6).

## 7. What changes where

| Where | Change |
|---|---|
| `gate/apps/cli` | `scro forwarder` (the service); `scro setup forwarder`; `proxyAgentId` and `holdsOtherAgent` in `keys/env-file.ts` take the forwarder line; `scro setup env --connect` refuses a machine name the forwarder holds; `scro doctor` names a forwarder whose version differs, one whose service does not run, whose latest start failed or could not be checked, and a machine token left in an env file of a forwarded machine name |
| `gate/apps/cli/src/proxy-refusal.ts` | already sends its `CONNECT` over plain TCP to an `http:` proxy and reads the listener's reason when the forwarder passes the `407` on as it came; adds `machineTokenStatus` and `tokenStatusIn` for §4.5's active-token check over the pinned proxy CA |
| `proxy/internal/admin/assets` | the vault page's setup line and its commands after a mint (§4.6) |
| the proxy listener, the gate process | nothing |
| `gate/skills/scro/references/proxy-messages.md` | "machine token missing, unknown or expired": the row's check prints no `scro_` for a forwarder line, whose password starts with `scrofw_`; then the forwarder holds the token, and the person runs its setup again; a connection to `localhost` on the forwarder's port that is refused or hangs: the forwarder may be down, tell the person; "Never print the env file" stays, for the forwarder secret |
| `gate/docs/agent-machine.md` | §4.6's question; step 6's forwarder variant; "Never print the env file" |
| `proxy/PRODUCT.md` | "Machine" and "Out of scope", as Q1 decides; "Machine token" names the forwarder as the first half of the hardware binding |
| `docs/design/telemetry.md` §2.7 | settled: no marker is added, so forwarded `CONNECT`s are not counted |
| `GLOSSARY.md` | §11 |

Tests: the refusals of §4.2; a `407` from the proxy listener passed on with
its body; the env file's line read by `agentIdOf`, `proxyAgentId` and
`holdsOtherAgent`; the setup refusing an argument, a non-root run, and a
NOPASSWD rule; the binary check against a writable parent; two OS users'
agents kept apart; the forwarder on sockets handed over the systemd way,
serving on loopback ones and refusing an unbound one or one on every
interface (`socket-activation.test.ts`); `scro doctor` on a forwarder whose
latest start failed, whose service does not run, whose log it may not read
or whose log ends with its emptying, and `--new-secret` on one whose start
failed or whose log ends with its emptying while another process holds the
port, or whose start fails; a session label sent on to the proxy listener; a
`--remove` that fails while the service or the OS user stays, and runs again
(`forwarder.test.ts`); a service that does not stop (`service-manager.test.ts`);
waiting for a start in the log (`service-log.test.ts`).

## 8. Downstream proxies and the loopback gateway

- **A downstream proxy that chains to `HTTPS_PROXY`** chains to the forwarder
  line. One that speaks `CONNECT` to an `http:` proxy and sends the URL's
  user name and password as `Proxy-Authorization: Basic` needs no change.
  One that requires an `https:` proxy URL, or a password that starts with
  `scro_`, needs one.
- **The loopback gateway** (`docs/design/loopback-gateway.md`) reads
  `HTTPS_PROXY` directly from the env file and pins the proxy CA file on disk,
  so it sends through the forwarder unchanged.

## 9. Hardware binding

Hardware-bound machine keys, TLS 1.3 EKM `Scro-Key-Proof` verification,
one-tap `machine_offer` enrollment, and forwarder-minted local session groups
are now built on top of the token forwarder: see
`docs/design/hardware-machine-identity.md` (C-hardware-machine-identity,
superseding proxy D126).

Opt-in per-command kernel confinement (`--confinement=sandbox`, C-local-confinement)
builds directly on the forwarder session API with a Darwin loopback lease pool
(`lease_pool_start`..`lease_pool_end`, default `49100..49199`) of data-only
session listeners and Linux `bwrap` namespaces in shared-loopback compatibility
mode. Manage it via `scro forwarder confinement {status,check,set}`,
`sudo scro setup forwarder --confinement none|sandbox`, or
`sudo scro setup forwarder --upgrade --user NAME --lease-pool START-END`.

## 10. Rejected

- **File modes alone:** the token's readers run as the agents' user.
- **A keychain item behind Touch ID:** a prompt per request.
- **A Unix socket in `HTTPS_PROXY`:** Go's `net/http` dials the proxy URL's
  host and port (`httpproxy`, Go 1.27.4), and curl takes a Unix socket only
  for a SOCKS proxy (curl(1), `--proxy`).
- **No forwarder secret:** every local process could use every token,
  other OS users' processes included, which today cannot read a token in
  another user's env file (Q3).
- **A forwarder under the agents' own OS user:** they read its file and its
  memory.
- **A new token over a socket the forwarder takes from the agents' user:**
  the setup line would pass through that user's processes, the hole this
  design closes.

## 11. Terms

New in `GLOSSARY.md` at build:

| Term | Meaning |
|---|---|
| token forwarder | `scro forwarder`: a local proxy on the machine, under an OS user of its own (`_scro`, `scro`), that holds machine tokens and their machine keys, signs each TLS 1.3 `CONNECT` with `Scro-Key-Proof`, and mints local session secrets for agent groups. Agents reach it on loopback with a forwarder secret. Default at machine setup (`docs/design/hardware-machine-identity.md`). |
| forwarder secret | `scrofw_…`: the password of a forwarder line, one per env file. Works only at that machine's token forwarder. |
| forwarder line | An env file's `HTTPS_PROXY` line that names the token forwarder: `http://AGENT:scrofw_…@localhost:PORT`. |
| token store | The token forwarder's directory, readable only by its OS user: per machine name, the proxy host and port, the machine token, the proxy CA, the forwarder secret's SHA-256, and for an enrolled key-bound token its machine key file and metadata (`key_tier`, `key_file`, `public_key`, `token_id`). |

## 12. Questions for the owner

1. **Q1. `proxy/PRODUCT.md` says the machine "runs no credential process and
   listens on no credential port", and lists "a localhost forwarder" as out
   of scope.**
   a) Amend both lines: the machine runs no process that holds a
   credential; a forwarder that holds machine tokens and no credential is
   in scope, as proxy D126 reads the line for the hardware forwarder.
   b) Keep the lines and name the forwarder as an exception in
   `DECISIONS.md` only. c) Keep the lines and drop the forwarder.
   **Recommended: a**, one amendment with the loopback gateway's Q1.
   **The owner chose a** (2026-12-09), with "service" in place of
   "process" so `scro key add` and browser sealing are not contradicted.
2. **Q2. How does a new token reach the forwarder?**
   a) The person pastes the setup line at the hidden prompt of
   `sudo scro setup forwarder`, run from a terminal that is not the agents'.
   b) The forwarder makes the token's secret and prints a mint request with
   its SHA-256 and a code; the vault page shows the same code and mints with
   that hash, so the secret never leaves the forwarder's user. c) The setup
   line as an argument, as `scro setup env --proxy` used to.
   **Recommended: a now, b with the hardware forwarder.** a needs no change
   to `token.mint`. b changes `token.mint` and its signed form, and a mint
   request any agent can write needs the code compare that `scro key add`
   uses; the hardware forwarder's key enrollment needs the same flow.
   **The owner chose a** (2026-12-07, C494).
3. **Q3. Who may connect to the forwarder?**
   a) Whoever sends a machine's forwarder secret, from that agent's env
   file. b) Any local process, no secret. c) a, plus a firewall rule that
   limits the port to the agents' OS users, where the system has one (an
   owner match on Linux).
   **Recommended: a.** b gives every OS user on the machine the tokens of
   the others, which today their file modes keep apart. c adds root-owned
   firewall state for little: the secret already keeps other users out.
   **The owner chose a** (2026-12-07, C494).
4. **Q4. What does the setup do when the agents' user can become root?**
   a) Refuse when NAME is root or has sudo without a password; warn when it
   has sudo with one. b) Warn only. c) No check.
   **Recommended: a.** On such a machine the mode protects nothing, and a
   setup that succeeds would say it does. **The owner chose a**
   (2026-12-07, C494).
5. **Q5. Which binary runs the forwarder?**
   a) The CLI, as `scro forwarder`: already on every machine, released
   on every platform (`cli-release.yml`), and it already opens a `CONNECT`
   of its own (`proxyRefusal`). b) A small Go binary built from `proxy/`,
   shipped beside the CLI.
   **Recommended: a.** One install and one release. b needs a second
   release channel to every machine. **The owner chose a**
   (2026-12-07, C494).
6. **Q6. Containers.** An agent in a container on the machine reaches the
   host's `localhost` only with host networking.
   a) Loopback only: such an agent keeps a token of its own in its
   environment, as today, or runs with host networking. b) The forwarder
   also listens on the container network's host address.
   **Recommended: a.** b opens the port to every container on that network,
   and the secret is then all that keeps them out. **The owner chose a**
   (2026-12-07, C494).
