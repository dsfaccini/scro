# Loopback gateway

Status: built (`gate/apps/cli/src/gateway/`, `scro gateway`, `scro setup gateway`).
The owner answered Q2 to Q5 on 2026-12-07 (C494) and Q1 (`proxy/PRODUCT.md`
amendment) on 2026-12-09 before the build (§10). Terms are in `GLOSSARY.md`.
The product owner's constraints
(2026-12-06): a secret per user, only the hosts the token's credentials
cover, no redirects followed.

How a GUI or launchd app on a machine uses a vaulted key. The app
sends plain HTTP to a process on loopback, `scro gateway`, with a secret
in its base URL and the credential's placeholder in its usual header. The
gateway sends the request through the proxy listener with the env file's
machine token and returns the answer as it came. The app needs no proxy
setting, no proxy CA and no machine token: only a base URL.

## 1. The problem

A GUI or launchd app cannot reach a vaulted key today.

- **It never loads an env file.** Only a shell that loads one uses scro
  (glossary, "env file"): a shell the person loads it in, a command the run
  wrapper starts, or every new shell with **Every shell**. launchd starts an
  app with none of them.
- **On macOS, `URLSession` ignores `HTTPS_PROXY`.** Checked 2026-12-06 on
  macOS 27.2.1: a Swift script run with `HTTPS_PROXY` and `https_proxy` set
  to `http://127.0.0.1:9` fetched `https://example.com/` with
  `URLSession.shared` and got `200`; `curl` with the same environment failed
  to connect to `127.0.0.1:9`. `URLSessionConfiguration.default`'s
  `connectionProxyDictionary` is `nil`, the system's proxy settings.
- **The proxy listener needs three things an app does not have**
  (`proxy/docs/ARCHITECTURE.md`, "Request path" steps 1 and 2, "Proxy
  listener transport"):
  - the machine token, as the password of `Proxy-Authorization: Basic`;
  - TLS to the proxy listener, whose certificate the proxy CA signs;
  - trust in the proxy CA for the leaf of each credentialed host.
- **The proxy CA stays out of the system keychain** (`proxy/PRODUCT.md`,
  "Machine"). An app that trusts only the keychain, as `URLSession` does
  unless the app checks certificates itself, cannot reach a credentialed
  host through the proxy listener at all.

So such an app holds the real key: a real token on the machine, which
bypasses scro (glossary, "real token"). Moving each app onto the proxy
listener would give every app a machine token to look after and a CA to
pin in code.

An example: a menu-bar app that polls a provider's usage with a Mistral key.
The `mistral` preset allows `api.mistral.ai` `/v1/**` with no gate, and its
deny rules under `/v1/` cover only the admin, service account and share
routes (`Mistral` in `proxy/internal/presets/llm.go`). Through the
gateway such a poll goes out with the vaulted key and asks no one.

## 2. What the design keeps

- **The proxy process decides.** Every request takes the proxy listener's
  request path: the token check, the allowlist, the credential's gate, the
  scrub. The gateway adds no rule and attaches nothing.
- **The machine holds no credential.** The app sends the credential's
  placeholder, as a CLI does.
- **The proxy CA stays out of the keychain.** `scro doctor` notes possible
  proxy CA certificates in a keychain or Linux trust store. It suggests removal
  for a fingerprint match to the current proxy CA and prints other fingerprints
  for comparison. The gateway reads `~/.config/scro/ca.pem` (or
  `NODE_EXTRA_CA_CERTS`) directly and pins upstream TLS against that CA alone.
- **No redirect is followed** (`proxy/PRODUCT.md`, "Allowlist"; step 8 of
  the request path). The gateway follows none either.
- **Processes of one OS user can read each other's token**
  (`gate/docs/agent-machine.md`, "Ask the person first", item 3). The
  gateway gives a process of that user nothing it could not take from the
  env file.

## 3. Summary

```
GUI app ──http://localhost:PORT/<gateway secret>/<host>/<path>──▶ scro gateway (the app's OS user)
  placeholder in its usual header                                  │  only the token's hosts
                                                                   │  env file: HTTPS_PROXY, proxy CA
                                                                   └──CONNECT, TLS──▶ proxy listener ──▶ <host>
```

| Step | Who | What |
|---|---|---|
| Set up once | the person, or their agent | `scro setup gateway [--agent ID]`: the gateway file, the launch agent, the gateway started |
| Configure the app | the person | the base URL from the gateway file, and the placeholder as the app's key |
| Each request | the app | plain HTTP to the gateway; the answer comes back as the upstream or the proxy process sent it |

## 4. The gateway

### 4.1 The command

```
scro gateway [--agent ID] [--watch-mcp]
scro setup gateway [--agent ID] [--new-secret] [--remove] [--watch-mcp]
```

- `scro gateway` serves one env file: ID's (`~/.config/scro/env.<ID>`), or
  without `--agent` the default `~/.config/scro/env` (`resolveGatewayEnvFile`
  ignores `HTTPS_PROXY` when picking the file, unlike the run wrapper,
  C426/C427; `runGatewayInProcess` refuses to start if an ambient `HTTPS_PROXY`
  names a different machine name than `gateway.json`). `gatewayCommand` runs
  `runGatewayInProcess` directly in-process (no shell re-exec) so the PID stays
  intact for systemd `LISTEN_PID` and macOS `launch_activate_socket`, reading
  `HTTPS_PROXY` from the env file and the proxy CA directly from disk.
- When started by the service manager (`SCRO_SOCKET_ACTIVATED=1`), it adopts
  the listening loopback sockets handed over by systemd (`LISTEN_FDS` /
  `LISTEN_PID`) or launchd (`launch_activate_socket("Listeners")` via
  `bun:ffi`) through `net.Server.listen({ fd })` feeding `http.Server`, and
  refuses to bind the port on its own if no fds were handed over. When started
  manually outside a service manager, it listens on `127.0.0.1` and `::1` on
  the port its gateway file names, and nowhere else.
- `scro setup gateway` writes the gateway file, installs the service and
  starts it (§4.5).

### 4.2 One request

The app sends `METHOD /<gateway secret>/<host>[:<port>]/<path>[?<query>]`, or
for remote HTTP/OAuth MCP servers
`METHOD /<gateway secret>/mcp/<host>[:<port>]/<path>[?<query>]` (plus
`/.well-known/oauth-protected-resource/<gateway secret>/mcp/...` and
`/.well-known/oauth-authorization-server/<gateway secret>/mcp/...`).

1. **Host header.** `localhost:PORT`, `127.0.0.1:PORT` or `[::1]:PORT`,
   else `403`. A web page that rebinds its own name to `127.0.0.1` sends its
   own name.
2. **Gateway secret.** The first path segment equals the gateway file's
   secret (or the segment after `/.well-known/oauth-*/` on well-known MCP
   routes), compared in constant time, else `403`.
3. **The token's hosts.** `<host>[:<port>]`, port 443 when absent, is one of
   the token's hosts (§4.3), else `403` that names the host and the machine name.
   On `/mcp/` and `/.well-known/oauth-*/` MCP routes, an unenrolled host
   triggers an automatic `POST /v1/mcp/enroll-intent` before relaying, and
   same-host Leg 1 OAuth metadata, `WWW-Authenticate`, and RFC 9207 `iss`
   redirects are rewritten onto the loopback gateway origin.
4. **Form.** An absolute-form target or a `CONNECT` → `400`. Any other
   method goes on; the proxy listener refuses one outside its seven (step 3).
5. **The upstream request.** `https://<host>[:<port>]/<path>[?<query>]`,
   with the request's own headers and body, minus the hop-by-hop headers
   (`Connection` and the names it lists, `Keep-Alive`, `Proxy-*`, `TE`,
   `Trailer`, `Transfer-Encoding`, `Upgrade`) and `Host`, which the
   gateway sets to `<host>`: the proxy listener answers `421` to a `Host`
   that differs from the `CONNECT` host. The gateway adds no header. The
   proxy process keeps only the headers it forwards, reads the placeholder,
   and drops `Authorization` before it injects the secret ("Forwarded
   headers", step 7).
6. **Through the proxy listener.** A `CONNECT` with the env file's token,
   then TLS to the proxy process's leaf for `<host>`, trusted against the
   proxy CA alone. A host the proxy process tunnels blind presents its real
   certificate, which fails that check: a backstop for step 3.
7. **The answer.** Status, headers but hop-by-hop ones, and body, streamed
   as they arrive, so a server-sent event leaves whole (proxy D141). A `scro:`
   refusal inside the tunnel, such as `503` "vault locked" or `403` "no
   credential allows", is an answer like any other.
8. **A redirect** (Q4). The gateway follows none. A `3xx` whose `Location`,
   resolved against the upstream URL, is `https` with no user name and names
   one of the token's hosts goes back with `Location` rewritten onto the
   gateway: `http://localhost:PORT/<gateway secret>/<host>[:<port>]/<path>[?<query>]`.
   The app's next hop then comes back through the gateway, and the proxy
   listener checks it on its own. Any other `Location` goes back as it
   came.
9. **A refused `CONNECT`.** A `407` for the token, or a `403` from the
   network guard, is no answer from upstream. The gateway answers `502`,
   `text/plain`, with the listener's `scro:` line, read directly from the
   refused `CONNECT` response (`openProxyTunnel` and `extractScroLine` in
   `gate/apps/cli/src/gateway/server.ts`).

The gateway's own refusals are `text/plain` lines that start with `scro:`.
It sends no CORS header (and strips any `access-control-*` response headers),
so a web page reads no answer.

The built gateway uses its own `CONNECT` + TLS client (`openProxyTunnel`) so
step 6 trusts the proxy CA alone (no system roots) and step 9 reads `CONNECT`
refusals directly without a second round trip.

### 4.3 The token's hosts

- `GET /v1/token` on the agent host (C480) lists the credentials the token
  may use, each `stored` one with `hosts`: the hosts of its allow rules,
  sorted, unique (`tokenReply` in `proxy/internal/proxy/keys.go`). The
  token's hosts are the union of those lists. The proxy process needs no
  change.
- A stored rule's host is an exact name (`CanonicalHost` in
  `proxy/internal/allowlist/allowlist.go`: letters, digits, `-` and `.`; no
  wildcard), and a preset's host templates are filled when the credential is
  stored. So the list is finite and exact. Each is a credentialed host,
  which the proxy process terminates, never tunnels blind.
- The agent host is on no credential's allow rules, so it is never on the
  list: the agent API is for agents.
- The gateway reads the list at its start, waiting up to 5 seconds for it
  before it listens, and again when a request names a
  host outside it, at most once in 10 s, so a credential the person ticks
  later works without a restart.
- The route needs an unlocked vault (`serveKeys` in
  `proxy/internal/proxy/keys.go`). While locked the gateway keeps the last
  list it read; with none yet it answers `503` with the route's own `scro:`
  message, as the proxy process would for any request.
- A proxy process older than `GET /v1/token`: the gateway does not start,
  and says the scro VM needs the release that serves it. When that answer
  comes after the 5 seconds, each request gets it as a `503`.

### 4.4 The gateway file and secret

- `~/.config/scro/gateway.json`, or `gateway.<machine name>.json` beside it for
  `--agent`, mode 600, written in one rename as `writeEnvFile` writes the
  env file:

  ```json
  { "agent": "box1-usage", "base_url": "http://localhost:47100/scrogw_Q2x…" }
  ```

- The gateway secret is `scrogw_` and 32 random bytes in base64url. The
  prefix is its own: the skill's check for `scro_`, a machine token's,
  does not match it.
- It is in the base URL's first path segment (Q2), so an app that takes
  only a base URL needs nothing else.
- The base URL names `localhost`, not an address. Apple documents that from
  macOS 14 App Transport Security no longer allows connections to IP
  addresses by default, and that `NSAllowsLocalNetworking` lets an app reach
  unqualified domains, `.local` domains and IP addresses (`NSAllowsLocalNetworking`,
  Information Property List reference). An app that uses the gateway sets
  that key.
- `--new-secret` writes a new secret. The gateway reads the file again when
  it changes; an app with the old base URL gets `403` until the person
  pastes the new one.

### 4.5 Lifetime and install

- **macOS.** `scro setup gateway` writes a launch agent in
  `~/Library/LaunchAgents/` that runs `scro gateway [--agent ID]` with
  `RunAtLoad`, `KeepAlive`, `ThrottleInterval=1`, `SCRO_SOCKET_ACTIVATED=1`,
  and a `Sockets` (`Listeners`) entry holding `127.0.0.1:PORT` (and `::1:PORT`
  when IPv6 loopback is available), and loads it into the person's GUI domain
  (`launchctl bootstrap gui/<uid>`). The launch agent starts at login, and
  launchd keeps the port bound across restarts and crashes. The gateway's
  stderr goes to `~/.config/scro/gateway.log` (`gateway.<machine name>.log` with
  `--agent`). The gateway empties it once it passes 4 MiB, checking at its
  start and each minute; a gateway that listens then says that it still does.
  When it fails, it stops the minute's check, checks once more, then writes
  the failure's line, so that line stays last. When the plist is unchanged,
  the launch agent runs, and its log ends with neither a failure nor the line
  of its emptying, which stays last only until the run listens or fails,
  setup leaves the launch agent alone: on `--new-secret`, `gateway.json`'s
  watcher rotates the secret in place without releasing the sockets.
  Otherwise setup boots the launch agent out, checks that no process listens
  on the port, loads the launch agent again, and waits up to 15 seconds for a
  new `scro gateway: listening` line in its log. When a gateway file of the same machine name exists, the gateway
  starts on it, and setup writes the new file only once that line came;
  without one, setup writes the new file first and, when the start fails,
  puts back the file it replaced or removes the new one. A start that fails
  unloads the launch agent and ends setup with the reason: the log's `scro:`
  line, or that no `listening` line came within 15 seconds. So
  `--new-secret` fails and keeps the old secret while another process holds
  the port, even one that took it after setup's check. Setup never counts an
  answer on the port as the gateway's: while a gateway that refused its
  sockets waits, launchd shows it as running and the other process answers
  there.
- **Linux.** A systemd user `.socket` unit (`scro-gateway.socket` or
  `scro-gateway-<agent>.socket`, with `ListenStream=127.0.0.1:PORT`,
  `ListenStream=[::1]:PORT` when IPv6 loopback is available, and `ReusePort=no`)
  and matching `.service` unit (`Requires=` the socket unit, `Type=notify`,
  `Environment=SCRO_SOCKET_ACTIVATED=1`, `SuccessExitStatus=130 143`), enabled
  and started with `systemctl --user`. The gateway tells systemd once it
  listens, so a start that fails ends setup with what `systemctl` says. When the socket unit changed or its
  socket is not active, setup stops both units and checks that no process
  listens on the port. It writes the gateway file only once the socket unit is
  active, then starts the service. systemd holds the port across restarts and
  crashes while the user's manager runs (always with lingering, `loginctl
  enable-linger`, which the command prints and does not set).
- **Port.** A free port on loopback, picked at the first setup and kept in
  the gateway file, so the base URL survives restarts and upgrades. Setup's
  check counts the port as free when the person's account can bind it, or
  when a connect to it is refused: for 30 seconds after the gateway closed
  connections on sockets launchd bound and was booted out, the account cannot
  bind the port while launchd can. When the service manager still cannot bind
  it, the start fails, and setup says so.
- **The sockets it is handed.** Before it listens, the gateway reads each
  socket's address (`getsockname`). It refuses to start unless each is bound to
  `127.0.0.1:PORT` or `[::1]:PORT`, with `127.0.0.1:PORT` among them and
  `[::1]:PORT` too when IPv6 loopback is available. When another process holds
  `127.0.0.1:PORT` as launchd loads the launch agent, launchd hands over an
  unbound socket, and a listen on it would bind every interface. Then the
  refusal says to stop that process and rotate the secret with
  `scro setup gateway --new-secret`; when only `[::1]:PORT` is missing, it
  says to run setup again.
- **A start that fails.** On macOS, when the gateway's start fails, on a
  refusal or another cause such as an unreadable proxy CA, it writes one line
  that starts with `scro:` to the log, waits a minute, then exits, so
  launchd's restarts add a line a minute to the log, not one a second. A
  running gateway writes only lines that start with `scro gateway:`, so the
  log's last line tells whether its latest start failed. `scro doctor` reads
  the last 4 KiB of each launch agent's log and names a gateway whose latest
  start failed. When the log ends with the line of its emptying, the run has
  neither listened nor failed yet: `scro doctor` says that it could not check,
  and names the setup that loads the gateway again.
- **Slow connections.** On a socket the service manager handed over, a
  connection closes when it has not sent a whole request head 15 seconds after
  it opened or after its last response, however many bytes it sent. While a
  request is in flight, pipelined ones too, that clock stops. Each socket
  takes at most 512 connections at once. Each of the gateway's own `4xx`
  answers closes its connection (`Connection: close`), so a body sent slowly
  after a refusal holds none.
- **A new token.** A mint again for the same machine name replaces the env file
  (C426). The gateway watches its env file, exits when the `HTTPS_PROXY` line
  changes, and the service manager starts it again with the new token while
  holding the listening socket.
- **Remove.** `--remove` stops and deletes the service (including the `.socket`
  unit on Linux, and the launch agent's log on macOS) and the gateway file. It
  fails and deletes nothing when the service does not stop.
- **The binary.** The service runs the CLI's own binary, at the path it ran
  from. When an upgrade moves the binary, `scro doctor` says the service
  names one that is gone, and `scro setup gateway` writes the service
  again.

### 4.6 What the app does

- **Base URL:** `base_url` from the gateway file, then the API's host: for
  Mistral, `http://localhost:47100/scrogw_Q2x…/api.mistral.ai`. Its SDK
  appends `/v1/models`.
- **Key:** the credential's placeholder, from the env file's line, such as
  `MISTRAL_API_KEY=scro-mistral-k3n9x2ab`. A placeholder is no secret.
- **Errors:** an answer whose body starts with `scro:` comes from scro: show
  it to the person as it is.

| When | The app gets |
|---|---|
| allowed | upstream's answer |
| vault locked | `503`, `scro: vault locked; …` from the proxy process |
| token expired | `502`, `scro: machine token expired at …` |
| host not on the token | `403`, `scro: api.example.com is not a host of box1-usage's credentials; the gateway sends only to those` |
| wrong or missing secret | `403`, `scro: this gateway takes its secret as the first path segment; the base URL is in ~/.config/scro/gateway.json` |

## 5. Threats

### 5.1 Closed

- **A GUI app holds the real key.** It holds a placeholder; the key lives
  in the vault, and the person revokes the app's old copy.
- **One more machine token per app.** No app holds one, nor the proxy
  CA.
- **Other OS users on the machine, while the user service manager holds the
  socket.** They reach loopback but cannot read the gateway file (mode 600 in
  another user's home), and socket activation keeps the listening port bound in
  launchd or `systemd --user` across gateway restarts and crashes (see §5.2 for
  when the user manager itself is not running).
- **A web page in the person's browser.** It cannot guess the secret, a
  rebound name fails step 1, and without CORS headers it reads no answer.
- **An open forwarder.** Classic routes send only to the token's hosts, each
  a credentialed host, and trust only the proxy CA upstream, so they reach no
  host the token's credentials do not name. MCP/OAuth routes (`/mcp/` and
  `/.well-known/oauth-*/.../mcp/`) enroll unenrolled hosts explicitly through
  `POST /v1/mcp/enroll-intent` before relaying through the proxy listener under
  the same proxy CA verification.
- **Redirect steering.** The gateway follows no `Location`. One that names
  a token host comes back through the gateway, where the proxy listener
  checks the hop; one that names any other host goes back unchanged, and an
  app that follows it reaches that host outside scro with only its
  placeholder, which the host refuses.

### 5.2 Left

- **Processes of the same OS user** read the gateway file, as they read the
  env file and its token today. An agent may send through the gateway what
  it could send through `HTTPS_PROXY`: no more.
- **Root, and any user who may capture loopback packets,** reads the
  secret and the placeholders on the wire: the gateway speaks plain HTTP.
- **A process that holds the port while the user service manager itself is not
  running** (for example before login, or on Linux while logged out without
  `loginctl enable-linger`) could bind the port and receive requests carrying
  the gateway secret. Socket activation keeps the port bound across gateway
  restarts and crashes once the user manager is active; enabling lingering on
  Linux keeps the user's `.socket` unit active across logins. On macOS the
  port is safe only once launchd has bound it: when another process holds
  `127.0.0.1:PORT` as launchd loads the launch agent, the gateway refuses to
  start (§4.5). If another process ever held the port, rotate the secret with
  `scro setup gateway --new-secret`.
- **The policy and the gate are unchanged.** A poll on a gated route asks
  as often as the policy says ask; a token minted for the app (Q3) lets the
  approvals and the Now page name the app.

## 6. What changes where

| Where | Change |
|---|---|
| the proxy process | `GET /v1/token` (C480) already lists each credential's hosts; `POST /v1/mcp/enroll-intent` registers unenrolled MCP hosts for OAuth/MCP routing |
| `proxy/PRODUCT.md` | "Machine" and "Out of scope", as Q1 decides |
| `gate/apps/cli` | `scro gateway [--watch-mcp]`, which reads `GET /v1/token`, serves classic and `/<secret>/mcp/...` + `/.well-known/oauth-*/<secret>/mcp/...` routes, opens its own `CONNECT` + TLS tunnel (`openProxyTunnel`), and rewrites a `Location` (§4.2); `scro setup gateway [--watch-mcp]`; `gatewayCommand` running `runGatewayInProcess` directly in-process with systemd/launchd socket activation; `scro doctor` names a gateway service whose binary or env file is gone, and on macOS one whose latest start failed or could not be checked |
| the gate process | nothing: the gateway's requests are the token's, from the machine's address |
| `gate/skills/scro/references/setup.md` | the gateway is for apps: an agent keeps `HTTPS_PROXY`; never print the gateway file. The words "It cannot read … a local gateway" in its `scro doctor` line mean a gateway that holds a real token, and stay |
| `gate/docs/agent-machine.md` | a section "Apps that ignore HTTPS_PROXY": the setup, the base URL, the placeholder, `NSAllowsLocalNetworking` |
| `docs/design/telemetry.md` §2.7 | settled: no marker header is added, so gateway requests are not counted |
| `GLOSSARY.md` | §9 |

Tests: each refusal of §4.2 and §4.6; the `Host` check against a rebound
name; a `Location` to a token host rewritten, a relative one too, and one
to another host, an `http` one or one with a user name left as it came; a
server-sent event stream through the gateway; a host outside the token,
and a blind-tunnel host, refused; the token's hosts from a `GET /v1/token`
answer with a `deleted` credential; the env file watch; the gateway on
sockets handed over the systemd way, closing a connection that sends nothing
or its head a byte at a time, closing a refused request's connection while its
body still comes, keeping a connection across a response, answering a
pipelined request still in flight after the first response, and refusing an
unbound socket or one on every interface, and setup's port check on a port a
process listens on (`socket-activation.test.ts`); setup and `scro doctor` on
a launch agent whose start failed while another process holds the port or
whose log ends with its emptying, a first start and a reload that fail,
which leave no new gateway file, the new file written after the gateway
listens, and on Linux after the socket unit starts, and `--remove` on a
service that does not stop (`gateway.test.ts`); a failed start's line, wait and exit, the log's cap, the line after it that
says the service still listens, and a failure that stays the log's last line
while the job waits, from a log just under the cap (`service-log.test.ts`).

## 7. With the token forwarder

`docs/design/token-forwarder.md` keeps the machine token from agents. On
a machine that uses it, the gateway's env file holds the forwarder line,
and the gateway sends its `CONNECT` to the token forwarder instead of the
proxy listener. Nothing in the gateway changes, and the gateway then holds
no machine token either.

## 8. Rejected

- **Each app on the proxy listener.** A token and a pinned CA per app, and
  a `URLSession` app needs code to trust the CA.
- **The proxy CA in the system keychain.** Every app on the machine would
  trust the proxy process's leaves (`proxy/PRODUCT.md`, "Machine").
- **A Unix socket.** File modes would pick the users, but `URLSession`
  natively supports only the `data`, `file`, `ftp`, `http` and `https` URL
  schemes (Apple, `URLSession`).
- **A peer-user check instead of the secret.** `LOCAL_PEERCRED` on macOS
  and `SO_PEERCRED` on Linux answer for a Unix socket's peer, not a TCP one
  (macOS unix(4), Linux unix(7)). The owner chose the secret.
- **Following redirects.** The proxy process follows none; each hop is
  checked on its own (`proxy/PRODUCT.md`, "Allowlist").
- **Any host.** A plain-HTTP door to every host a blind tunnel reaches.
- **The gateway filling in the placeholder.** It would send a header the
  app did not, and pick a credential the app did not name.

## 9. Terms

New in `GLOSSARY.md` at build:

| Term | Meaning |
|---|---|
| loopback gateway | `scro gateway`: a process of the app's OS user that takes plain HTTP on loopback from an app that ignores `HTTPS_PROXY`, at `http://localhost:PORT/<gateway secret>/<host>/<path>`, and sends it to one of the token's hosts through the proxy listener with one env file's proxy line. Follows no redirect, and points a `Location` that names a token host back at itself. Not a local gateway that holds a real token, which `scro doctor` cannot read. |
| gateway secret | `scrogw_…`: the first path segment the loopback gateway requires, in the gateway file. Works only at that gateway. |
| gateway file | `~/.config/scro/gateway.json`, or `gateway.<machine name>.json`: the loopback gateway's machine name and base URL, its secret in it; readable only by its owner. |
| token's hosts | The hosts of the allow rules of the credentials a machine token may use: the union of the `hosts` that `GET /v1/token` lists for its stored credentials. Each is a credentialed host. |

## 10. Questions for the owner

1. **Q1. `proxy/PRODUCT.md` says the machine "runs no credential process and
   listens on no credential port", and lists "a localhost forwarder" as out
   of scope. The gateway is a loopback process that holds a machine
   token, no credential.**
   a) Amend both lines: the machine runs no process that holds a
   credential, and a loopback process that holds only a machine token is
   in scope, as proxy D126 already reads the out-of-scope line for the
   hardware forwarder. b) Keep the lines and name the gateway as an
   exception in `DECISIONS.md` only. c) Keep the lines and drop the gateway.
   **Recommended: a**, with the token forwarder's Q1, one amendment for
   both. **The owner chose a** (2026-12-09), with "service" in place
   of "process" so `scro key add` and browser sealing are not contradicted.
2. **Q2. Where does the app send the gateway secret?**
   a) The base URL's first path segment. b) A header, such as
   `X-Scro-Gateway-Secret`. c) Either.
   **Recommended: a.** An app that takes only a base URL needs nothing else.
   An app that logs URLs logs the secret, which works only at this gateway,
   on this machine. **The owner chose a** (2026-12-07, C494).
3. **Q3. Which machine token does the gateway use?**
   a) One env file's: the machine's by default, `--agent ID` for another;
   the docs recommend a token minted for the app, with only its credentials
   ticked. b) Always a token of its own: refuse the env file the agents use.
   c) Only the machine's.
   **Recommended: a.** A token of its own limits the gateway to the app's
   credentials and lets approvals name the app, and C426 already gives it
   an env file; b forces a second mint on a person with one app and one key.
   **The owner chose a** (2026-12-07, C494).
4. **Q4. What does the gateway do with a `3xx`?**
   a) Return it with `Location` unchanged. b) Rewrite a `Location` that
   names one of the token's hosts onto the gateway, so the app's next hop
   comes back through it.
   **Recommended: a.** It is the owner's "no redirects" read strictly: b
   lets an upstream answer steer the app's next request through the token.
   The proxy process checks that hop too, so b is a convenience, never a
   widening; it can come later if an app needs it. **The owner chose b**
   (2026-12-07, C494), against the recommendation: §4.2 step 8 rewrites a
   `Location` that names a token host, and the gateway still follows none.
5. **Q5. Does `scro setup gateway` install the service?**
   a) Yes: a launch agent on macOS, a systemd user unit on Linux, loaded
   and started; `--remove` undoes it. b) It prints the file and the command;
   the person installs it. c) No service: the person adds `scro gateway` as
   a login item.
   **Recommended: a**, on both systems: the code is the same and only the
   service file differs. **The owner chose a** (2026-12-07, C494).

## Note: `pg.scro.agent`

For named PostgreSQL operations (`SCRO_PROXY_PG_BROKER=on`), `scro mcp wrap
--url https://pg.scro.agent/mcp/<target_id>` spawns no child process and bridges
stdio JSON-RPC directly over `openProxyTunnel` without reading PostgreSQL client
environment variables or routing through duplicate `POST /v1/agent/mcp/authorize`
checks, because `action.v1` on the proxy-to-gate seam is the single decision
point. For wrapped stdio child processes (`scro mcp wrap --name SERVER -- CMD`),
scro scrubs ambient `PGPASSWORD`, `PGPASSFILE`, `PGSERVICEFILE`, `DATABASE_URL`,
and `POSTGRES_URL` variables unless carrying a `scro-` placeholder.
