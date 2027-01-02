# Proxy process architecture

The proxy process of scro is a `CONNECT` proxy on a VM. It holds credentials as ciphertext
and attaches one to a request only when the request matches that credential's
allowlist and the vault is unlocked. `PRODUCT.md` is the requirements. Terms are
defined in `../../GLOSSARY.md`. Wire and crypto formats are in `docs/formats.md`.

## Topology

```
machine                               proxy VM                                approver device
───────                               ────────                                ───────────────
gh / git / curl ──HTTPS_PROXY──▶ proxy listener ──credential attached──▶ api.github.com
  machine token in proxy URL       │    └──blind tunnel──▶ any public host
  proxy CA via SSL_CERT_FILE          │
  placeholder GH_TOKEN                ├──authorize──▶ gate (gate process)
                                      │
                                 vault listener ◀──passkey assertions── vault page (browser)
                                      └──relay──▶ gate process /v1/vault/
                                 fetch listener ◀── /v1/fetch, /v1/passkeys, /v1/vault-state, … ── gate process
```

- The **proxy listener** faces the machine. It speaks only `CONNECT`.
  Through it, the agent host (`SCRO_PROXY_AGENT_HOST`) reaches the gate
  process's agent API, and the intake and the key routes, which the proxy
  process serves itself (see "Intake" and "Keys from a machine").
- The **vault listener** faces the approver device. The gate process cannot
  reach it, and on the tailnet model the tailnet policy keeps machines
  off it. An agent on the person's own machine can reach it, and changes
  nothing there without the person's passkey tap; the person approves only
  prompts they started (C153). It relays the vault page's gate
  ceremonies to the gate process (`docs/seam.md` §5).
- The **fetch listener** serves `/v1/fetch`, the passkey read,
  `/v1/passkeys`, the vault state read, `/v1/vault-state`, the credential
  read, `/v1/credentials`, the token expiry read, `/v1/token-expiries`,
  the notice read, `/v1/notices`, and the counter read, `/v1/counters`, to the gate process on the compose-internal network and
  answers only private peers. Deployment keeps it
  off the agent's network path, and the proxy refuses to tunnel to it (see
  Network guard).
- State lives in one data directory: `state.json`, `audit.jsonl`, `ca.key`,
  `ca.pem`, `read-cookie.key`, `blocks.json`. Nothing in it decrypts a credential without the
  vault key.

## Packages

| Path | What |
|---|---|
| `cmd/scro-proxy` | `serve`, `lock`, `health`, `audit verify` and `version`. Reads `config` and calls `internal/server`. |
| `internal/server` | Assembly: opens the data directory, consumes `planned-restart.json`, adapts packages to the interfaces their consumers declare, runs the three listeners, handles `SIGUSR1` (local lock), `SIGHUP` (fetch-lists reload), `CheckHealth`, and graceful shutdown (`Proxy.Shutdown`). Only the test build compiles its test upstream hooks (D96). |
| `internal/config` | Environment variables → typed config. |
| `internal/allowlist` | Rule type and request matching. Pure. |
| `internal/ca` | Proxy CA load or create, leaf certificate minting and cache. |
| `internal/proxy` | Proxy listener, machine token and ephemeral token check, `<agent_id>+<label>` local session label parsing, MITM, blind tunnel, network guard, injection, scrub, the mint guard, the lifetime cap's check, the SIP call check, the E2B sandbox-create check, deny notes in refusals, carried sockets, the agent host's intake, key and `/v1/oidc/exchange` routes. |
| `internal/redact` | Streaming, multi-encoding, leftmost-longest Aho-Corasick secret redactor with deterministic zeroing. Pure. |
| `internal/jwttrust` | Inbound cloud job verification (`RS256`, `ES256`, `EdDSA`), OIDC/WAG JWKS discovery and cache, single-use `jti` replay cache, setup-time trust checks, and the in-memory ephemeral token store cleared on lock, restart, trust change or expiry (`docs/design/jwt-trust.md`). |
| `internal/gate` | Client for the gate process: the authorize call (`docs/seam.md` §1), which leaves a request record, and the relay (§5). |
| `internal/requests` | The request records of the authorize calls: an in-memory table, bounded, 1 h plus the gate timeout per record. Pure. |
| `internal/vault` | Vault state machine, with when the vault entered its state and what locked it. Holds the vault key and the seal keys in memory. Seals and opens credentials, and opens a secret sealed to a seal key. |
| `internal/intake` | The intake (`docs/intake.md`): the one intake in memory, `Box`, with its state type and `Transition`; the plaintext checks, `ParsePlaintext`; the strict body decoder; the intake vectors. Pure. |
| `internal/keybox` | The credential offers and credential requests in memory, `Box`, with the offer's state type and `Transition` (`docs/design/key-onboarding.md` §5.1). Pure. |
| `internal/webauthn` | Challenge issue and redemption, registration and assertion verification. |
| `internal/store` | Persistent records (credentials, tokens, passkeys, cloud jobs, vault metadata) in `state.json`. |
| `internal/audit` | Hash-chained append-only `audit.jsonl`. |
| `internal/blocks` | The blocks in force, in `blocks.json`: start, lift, and the check before a request and before the credential is attached (see "Blocks"). |
| `internal/admin` | Vault listener: JSON API, the relay, the request record read, the assertion check, passkey offers, the intake's changes, read and seal, `credential.add`, `credential.add_many`, the credential offer and request reads, a batch offer's reject, embedded vault page. Keeps the passkey list as last verified. |
| `internal/fetch` | Fetch listener: `/v1/fetch`, with the AWS gate's fetch shapes, `/v1/passkeys`, `/v1/vault-state`, `/v1/credentials`, `/v1/token-expiries`, `/v1/notices` and `/v1/counters`. |
| `internal/counters` | The closed lists of telemetry's counters and the counts kept in memory since the start (`docs/seam.md`, "Counter read"). |
| `internal/sigv4` | The sigv4 host table, the AWS SigV4 signer with S3's rules, the AWS gate's declared headers, the refusals before the gate (`Check`) with the `aws-chunked` and reserved bucket suffix checks, the parse of an AWS key pair, the mint guard's markers, the object read check and the read-through fetch's floor (`docs/design/aws-proxy.md` §3 to §6, §8, §9); and, apart from that table, the R2 S3 hosts, their key pair, declared headers and digest (`LookupR2`, `docs/design/cloudflare.md` §7.8). The proxy listener runs the checks before the gate, `Inject` signs with the signer, and `config` and `internal/fetch` check the floor. Pure. |
| `internal/cloudflare` | What the proxy process knows of `api.cloudflare.com`: the declared headers, the checks before the gate (`Check`) and Cloudflare's v4 error envelope (`ErrorBody`), `docs/design/cloudflare.md` §7. Pure. |
| `internal/railway` | What the proxy process knows of `backboard.railway.com`: its GraphQL path and `railway up`'s upload route (`UpRoute`), the envelopes the Railway CLI prints (`ErrorBody`, `UpErrorBody`) and the phrases it misreads (`Misread`), and the gate `railway`'s fetch budget and rate limit floor (`Pause`), `docs/design/railway.md` §7, §8.3. Pure. |
| `internal/workspace` | What the proxy process knows of Google Workspace: the hosts and the paths a credential attaches on (`Attaches`), the routes it refuses whatever they carry (`CheckRoute`), the gate's two read-through lookups (`Lookup`), the declared headers, and the mail preview the gate decides a message by (`ParseMail`, `docs/seam.md` §1 "Mail preview"). Pure. |
| `internal/fly` | What the proxy process knows of Fly.io's hosts, `api.fly.io`, `api.machines.dev`, `registry.fly.io` and `fly.io`: the surface each route takes (`SurfaceOf`), the envelopes flyctl prints on each (`GraphQLErrorBody`, `RESTErrorBody`, `RegistryErrorBody`), the declared headers and the form of a stored Fly token (`CheckToken`), `docs/design/fly.md` §5. Pure. |
| `internal/hetzner` | What the proxy process knows of `api.hetzner.cloud`: its gate id (`hetzner`), default read-through fetch path (`/v1/servers/*`), and Hetzner Cloud's v1 error envelope (`ErrorBody`, `RefusalBody`). Pure. |
| `internal/slack` | What the proxy process knows of Slack's hosts, `slack.com` and `files.slack.com`: the Web API's error shape (`ErrorBody`, `RefusalBody`), the form of a stored token and the placeholders that tell a bot token's credential from a user token's (`CheckToken`, `KindOfPlaceholder`), and the gate `slack`'s closed list of lookups (`IsLookup`). Pure. |
| `internal/ssbroker` | What the proxy process knows of the admin API of session-syncer's message broker: its gate id (`ssbroker`), the shape of the admin host a person names (`HostPattern`), the routes the preset allows (`Routes`), and the broker's error shape (`ErrorBody`, `RefusalBody`). Pure. |
| `internal/npm` | What the proxy process knows of `registry.npmjs.org`: the audit routes, the declared headers `npm-otp` and `npm-auth-type`, which of them a request record redacts, and the refusal shape npm prints. Pure. |
| `internal/polar` | What the proxy process knows of `api.polar.sh`: its gate id (`polar`), the declared header `polar-version`, the default read-through fetch paths of single items (`DefaultFetchPaths`), and Polar's error shape (`ErrorBody`, `RefusalBody`). Pure. |
| `internal/e2b` | The E2B sandbox-create check on `api.e2b.app` (`POST /sandboxes`, `POST /v2/sandboxes`): refuses `iam`, `network.rules`, `network.egressProxy`, alternate spellings, duplicate keys, encodings and malformed bodies fail-closed while allowing ordinary sandbox creation (`LookupCreate`, `Check`, C-e2b-preset). Pure. |
| `internal/streamroute` | The stream route table: the methods and paths on a gated host whose body the proxy listener streams upstream after the gate decides them without it (`Lookup`), `docs/design/fly.md` §7. Pure. |
| `internal/passroute` | The pass route table: the methods and paths the proxy listener forwards with no credential and no gate call (`Lookup`). Pure. |
| `internal/bodyfield` | The strict JSON walk the lifetime cap, the SIP call check and the E2B sandbox-create check share: finds a route on any spelling of its path a server may route (`Route.On`), and reads one field from a JSON body, refusing a body a lenient parser could read another way (`Read`). Pure. |
| `internal/lifetimecap` | The lifetime cap table: the routes that mint a client secret whose JSON body names its lifetime (`Lookup`), and the check that the body asks for at most the cap (`Check`), `docs/design/websocket.md` §8.1. Pure. |
| `internal/sipcall` | The SIP call table: the routes whose JSON body may ask the provider to place a phone call over SIP (`Lookup`), and the check that the body names a transport the provider documents as other than SIP (`Check`), `docs/design/websocket.md` §8.4. Pure. |
| `internal/wsframe` | The provider's half of a carried socket: reads its RFC 6455 frames, refuses the shapes `docs/design/websocket.md` §5 names, scrubs each message and writes it to the client as frames of at most 32 KiB (`Pump`), and writes the proxy process's own close frame (`Writer`). Pure. |
| `internal/presets` | Allowlist and injection templates per service: GitHub, AWS, OpenAI, Anthropic, Gemini and the rest, each with its title and the gate its credentials carry (`github` → `github`, `aws` → `aws`, `gcp` → `gcp`, `google-workspace` → `googleworkspace`, `azure` → `azure`, `cloudflare` and `cloudflare-r2` → `cloudflare`, both Railway presets → `railway`, `fly` → `fly`, `hetzner-cloud` → `hetzner`, both Slack presets → `slack`, `polar` → `polar`, `mcp` → `mcp`, `ss-broker` → `ssbroker`; the others none). The setup lines builder the intake and `/v1/setup-lines` share, pinned with the vault page's by `docs/testdata/setup_lines.json`. |
| `internal/azure` | What the proxy process knows about Azure: the host and audience table, the Azure root (`ParseRoot`), the exchange for Entra access tokens, held in memory only, the answer at `login.microsoftonline.com`, the checks before the gate, the gate's fetch paths and the mint guard. |
| `internal/testing/softpasskey` | Software authenticator with PRF. Tests only. |
| `internal/testing/brokeradmin` | Admin API client that does what the vault page does, with `softpasskey`. Tests and testkit only. |
| `internal/testing/sigv4check` | A fake AWS endpoint's check of a SigV4 signature, written apart from `internal/sigv4`. Tests only. |
| `internal/testing/wsframetest` | Writes and reads RFC 6455 frames, masked client frames and unmasked server frames, written apart from `internal/wsframe`. Tests only. |
| `cmd/scro-proxy-testkit` | `bootstrap`, `unlock`, `lock`, `set-credentials` against a running test build, from a state file, and `offer`, which makes a passkey offer and writes its key to a state file (`agent_docs/local-e2e.md`). |

`internal/proxy` declares the interfaces it consumes (token lookup, credential
lookup, vault open). `internal/server` adapts the concrete packages to them.

## Request path

For each `CONNECT host:port` on the proxy listener:

1. **Machine token.** Read `Proxy-Authorization: Basic`. The password is the
   machine token. Missing, unknown, expired, or outside the token's source
   CIDRs → `407` with `Proxy-Authenticate: Basic realm="scro"`. An expired
   token whose machine name and secret match gets "machine token expired at
   {time}; ask the person to renew it on the vault page", the time in UTC to
   the minute; any other mismatch gets "machine token missing, unknown or
   expired; if it is an ephemeral token, exchange a new JWT at POST
   /v1/oidc/exchange (proxy password oidc:JWT)", which tells a guesser nothing (C179).
   A JWT sign-in that reaches no exchange gets a text that says why. The
   first `407` on a connection keeps it open for the retry with credentials;
   a second closes it (D128).
2. **Route the connection.** A host that appears in any credential's allow or
   ask rules is a **credentialed host**. The proxy terminates TLS for it with a leaf
   certificate from the proxy CA when the token may use a credential naming
   it, and for every token when a credential with a gate or ask rules names
   it (C556). A host of the Google host table, a Google Workspace host and
   Google's token host are
   terminated only for a token that may use a credential naming them
   (C332), or for every token on a Google Workspace host that a credential of
   another gate or with ask rules names. Azure's `management.azure.com` and
   `login.microsoftonline.com` are terminated only for a token that may use
   a credential naming them. For a token that may use an `azure`
   credential every `*.vault.azure.net` host is terminated, named or not: a
   scro placeholder sent to a vault no credential names is refused with the way
   to add it, and any other request goes on as the client sent it; unnamed
   Key Vault hosts share the per-caller blind-tunnel rate limit and run
   `Config.CheckTunnelHost` before TLS termination or DNS resolution. Any other host, a credentialed host for any other token among
   them, gets a **blind tunnel** if the per-caller rate limit and network guard allow it, otherwise
   `429` (with `Retry-After`) or `403` (C-blind-tunnel-connect-limit).
   **Other names of a host.** When a `CONNECT` uses another name for a
   host the proxy terminates for the token, the proxy looks for the host's
   own name (C567). It drops the dot that ends a fully qualified name, in
   `CONNECT` and in `Host`. On a blind tunnel it reads the TLS `ClientHello`
   before it passes it on. When the server name in it is such a host, the
   proxy closes the connection it dialed, terminates TLS on the client's
   connection and answers each request `421`. A `ClientHello` that does not
   end within 10 s of its first byte, or within 128 KiB, or that the proxy
   cannot parse closes the tunnel. A client that opens no TLS connection, or
   does not name such a host, keeps its blind tunnel, which carries no
   credential of the vault. Where the proxy terminates TLS, a server name
   that ends in a dot fails the handshake, since Go's TLS refuses it: a URL
   such as `https://api.github.com./` works from curl, which leaves the dot
   out of that name, and not from Node or Bun.

For each HTTP request inside a terminated connection:

3. **Parse.** The proxy reads the raw header block, then `http.ReadRequest`. A
   method other than `GET HEAD POST PUT PATCH DELETE OPTIONS` in exact
   uppercase → `400` (D79). A request with both `Content-Length` and `Transfer-Encoding` → `400`
   (`net/http` drops one silently, so the raw block is checked). Bodies over
   64 MiB → `413`. Any refusal closes the connection. Every upstream request
   is re-serialized by an `http.Client`; the proxy splices bytes only on a
   carried socket, after its handshake (step 4, "Upgrade").
   **Body budget.** The bodies the proxy holds at once total at most 80 MiB,
   the largest body plus 16 MiB (C303). A request takes room for the first
   64 KiB of its body before it reads it, then room for the rest of its
   `Content-Length`, or of 64 MiB when it is chunked, whose unused part it gives
   back once read. It holds the room until its response is written. A take
   waits for room at most `SCRO_PROXY_GATE_TIMEOUT`, and only for room that
   frees up while every waiting request keeps what it holds; otherwise →
   `503`, send again in a minute. Once the budget is empty again after
   holding more than 1 MiB, the proxy returns the freed memory to the system
   at once, which Go's collector would keep for minutes. A client that sends
   nothing of a body for 2 minutes gets `408` (C-recheck-before-attach).
   **Stream route.** A request on a row of the stream route table
   (`internal/streamroute`), a registry blob upload's `PATCH` or `PUT` on
   `registry.fly.io` with a gated credential, or an R2 object `PUT` on an R2 S3
   host that declares its length and SHA-256, is the exception: the proxy
   asks the gate at step 6 before it reads the body, with `body_streamed`,
   and on `allow` streams the body upstream as it arrives, with no 64 MiB cap
   and no room in the body budget; after `Expect: 100-continue` it answers
   `100 Continue` only then. While the body arrives, step 7's check runs
   again every second and at the body's end; a failure ends the request before
   upstream gets that end (C-recheck-before-attach). On a deny it reads into nothing up to 64 MiB of
   a body the client sends unasked, then answers and closes. On a failure while
   the body arrives it answers, then reads into nothing, so the client gets the
   answer. A body upstream
   did not read to its end closes the connection (`docs/design/fly.md` §7).
   **Upstream URL.** The proxy builds `https://{connect host}{request path}`. A
   `Host` header that differs from the `CONNECT` host → `421`. Absolute-form
   request targets → `400`. This URL is the exact request-target written
   upstream and the `url` sent to the gate.
4. **Token and window.** The machine token is re-checked on every request
   (expiry, revocation, record MAC); failure → `403` and close. Vault not
   unlocked → `503` "vault locked". Nothing else runs on a terminated connection
   while locked, and the gate is not called.
   **Own login.** Before these checks, a request that carries an **own
   login**, on a host no credential with a gate or ask rules names, goes
   upstream with the client's own headers, while locked too: no credential
   is opened or attached, no allowlist matched, no gate called (C557). Step
   3's checks still hold; the forwarded-header checks do not, as on a blind
   tunnel. Its login
   headers are `Authorization`, read as the Basic password or the value after
   the scheme, and each header a preset or a credential on the host injects
   into, such as `x-api-key` on `api.anthropic.com`; one holds a value other
   than a stored credential's identifier field, and neither they, nor a Basic
   user, nor a query parameter such a credential fills hold a
   placeholder: a value with `scro`, or `cram` from before the
   rename, as a word (with no letter or digit beside it), as every
   placeholder the vault page builds or a preset sets has it, or a
   stored credential's placeholder. A stale placeholder, or one of another
   host's credential, stays on the credential path; a real token whose
   random part holds `scro` inside a word stays an own login, where
   `ValidatePlaceholder`'s shape would not. The request goes with the
   client's headers less the hop-by-hop ones, `Expect` and `Accept-Encoding`.
   The machine token is checked as at `CONNECT`: with its record MAC
   while unlocked, without it while locked (D48), since the request opens
   nothing in the vault. An ephemeral token ends at a vault lock (C550), so
   it carries no own login after one. An upgrade never goes this way.
   **Public registry read.** On `registry.npmjs.org`, `test.pypi.org` and
   `crates.io`, a `GET` or `HEAD` with no `Authorization`, and such a post to
   npm's audit routes, goes upstream with the forwarded headers and no
   credential, for every token and while locked too, with the machine token
   checked as for an own login (`publicRegistryRead`,
   C-package-registry-presets).
   **Upgrade.** A request with an `Upgrade` header, on any host, goes to the
   WebSocket handshake instead of the steps below
   (`docs/design/websocket.md` §4). It is refused before the dial unless it
   is on a socket route of one credential without a gate. The re-check of
   §6 there runs before the handshake goes out. A provider's
   answer other than `101` goes back as an answer to any request does, and
   the connection serves on; a `101` the proxy process does not carry gets
   `502`. The checks run again before the `101` reaches the client, since
   the socket's authority may have ended during the round trip; a credential
   changed meanwhile gets `409`. Any other `101` makes a carried socket. The
   secret rides the handshake only. The client's frames go upstream as
   bytes; the provider's are scrubbed message by message. The socket closes
   when its window, token, credential or rules no longer allow it (§6
   there).
   **Pass route.** A request on a row of the pass route table
   (`internal/passroute`, C340), for a token that may use a credential naming
   the host, goes upstream at once with the forwarded headers and the row's
   own, and steps 5 to 7 and the scrub's wire forms do not apply: no
   credential is opened and no gate is asked. The rows: a Cloud Storage
   upload session's continuation, with `content-range`, Cloudflare's
   Workers assets and Pages upload routes, with the client's own
   `Authorization`, which holds the upload token, and E2B's volume content
   routes (`/volumecontent/{volumeID}/(path|dir|file)` on `api.e2b.app`, with
   query `path`), with the client's own `Authorization`, which holds the
   volume token (C-e2b-preset), and Slack's upload URL,
   `POST files.slack.com/upload/v1/*` with no query, which authorizes the
   upload itself, so no `Authorization` is forwarded.
   A Drive upload session's continuation goes
   the same way as Cloud Storage's. On a Google Workspace host, so does a
   request with no `Authorization`, such as a read of an API description.
   A credential of no gate stored on `www.googleapis.com` for another Google
   API before the gate covered that host, where a new one now needs
   `google_oauth`, attaches as on any host: it serves a request its rules name, and
   neither these two rows nor the Google Workspace refusals apply, unless
   the request carries a Google Workspace placeholder
   (`workspaceRequest`, `internal/proxy/terminated.go`).
5. **Match.** Among the credentials the token may use, keep those whose deny rules
   do not match and whose allow rules match. The remainder are the candidates:
   exactly one credential, whatever the request carries, or several that all
   share one credential group (D106), sorted by id. Of several with no gate,
   the one whose placeholder the request carries, and no other's, is the one
   candidate (C93). The placeholder is read where that credential's injection
   on this host would put its secret: for `bearer` and `token` the one
   `Authorization` value after its scheme word, which must be the
   injection's, ignoring case; for `basic` the password of the one
   `Authorization: Basic` value; for `header` the one value of the named
   header; for `mcp_oauth` the bearer token matches either the stored
   placeholder or `scro-mcp-<credential_id>`. It is compared, never logged,
   and dropped with every client credential header at step 7. None, or several
   outside a GitHub credential group that no placeholder picks → `403` with a
   refusal that names why (see Refusals). Every gate except `github` (and
   `pg`, which routes on `pg.scro.agent` by target contract and operation
   kind) selects one candidate in the proxy process before calling the gate
   (`docs/design/credential-selection.md`) (C-placeholder-selection-default):
   Cloudflare, Fly.io, Hetzner Cloud, Slack, `ssbroker`, Polar, direct LLM, remote MCP, generic
   ask-rule (`route`) and ungated credentials pick by placeholder when several
   match; Railway picks by placeholder and falls back to `RAILWAY_TOKEN` then
   `RAILWAY_API_TOKEN` when neither header is sent (`docs/design/railway.md`
   §7.1); Google Cloud, Google Workspace and Azure require the bearer
   placeholder on their host tables; and on the sigv4 host table the access
   key ID in `Authorization` picks one AWS credential when several match or
   the token holds another under distinct access key placeholder names
   (C-aws-placeholder-selection).
   A candidate that does not fit the host gives `403`. On the exact URL the
   proxy would send, before it reads the body, it applies the refusals of
   `docs/design/aws-proxy.md` §4 (see Refusals).
   **Lifetime cap.** On a route of the lifetime cap table
   (`internal/lifetimecap`), whatever the credential, the proxy reads one
   number from the buffered JSON body, the lifetime of the client secret the
   request mints, and refuses a lifetime over the cap, or a request it cannot
   read the lifetime from, with `403` before the gate
   (`docs/design/websocket.md` §8.1).
   **SIP call check.** On a route of the SIP call table (`internal/sipcall`),
   whatever the credential, the proxy reads one string from the buffered
   JSON body, the type of the call's transport, and refuses `sip`, or any
   transport it cannot confirm is another, with `403` before the gate
   (`docs/design/websocket.md` §8.4).
   **E2B sandbox-create check.** On `POST /sandboxes` and `POST /v2/sandboxes`
   of `api.e2b.app` (`internal/e2b`), whatever the credential, the proxy
   inspects the buffered JSON body fail-closed and refuses `iam` (signed
   workload identity tokens), `network.rules` (egress credential transforms),
   `network.egressProxy` (upstream SOCKS5 proxy), query strings, encodings,
   non-JSON bodies, duplicate keys or alternate spellings with `403` before
   the gate, while allowing ordinary sandbox creation (C-e2b-preset).
6. **Gate.** If the candidates carry a gate (members of a group share one),
   ask it through the one gate process, `SCRO_PROXY_GATE_URL`; with no gate
   process configured → `503`. Buffer the full body, but on a stream route,
   and call it once
   (`docs/seam.md` §1) with `gate` (the candidates' gate id),
   `credential_ids` (the candidates), `credential_stamps` (each candidate's
   credential stamp, from the record step 7 opens), `agent_addr` (the agent
   connection's peer IP, so the gate can tell an approver on the agent's own
   network, D114), the forwarded headers and the gate's declared headers, the URL,
   the body SHA-256 and the body preview (up to `64 KiB` by default, `1 MiB` on
   `github`, `azure` and `ssbroker`, configurable from `4 KiB` to `4 MiB` globally or per
   gate, C-github-body-preview, C-configurable-body-preview-cap). `deny` → return the gate's
   status, content type and body verbatim. A deny status is 400 to 599, or 200
   in one of the deny shapes (a GraphQL error for `POST /graphql`, a git push
   rejection for `POST …/git-receive-pack`, `docs/formats.md` "Deny shapes",
   D111) so `gh` and `git` show the reason. A call on the sigv4 host table
   carries the row's `signing` and takes only the AWS deny shapes, a call of
   the gates `gcp` and `googleworkspace` only Google's error object, one of
   the gate `azure` only Azure's error object, one of the gate
   `cloudflare` only Cloudflare's envelope, or on an R2 S3 host the AWS
   rest-xml shape, one of the gate `railway`
   only the shape the Railway CLI prints on its route, one of the gate
   `fly` only the shape flyctl prints on its route, one of the gate
   `hetzner` only Hetzner Cloud's v1 error envelope, one of the gate
   `slack` only the Web API's error shape, one of the gate `polar` only
   Polar's error shape, and one of the gate `ssbroker` only the broker's error
   shape, and every
   deny carries `pending_approval` (`docs/seam.md` §1); any other deny →
   `503`. An
   unreachable gate process denies reads too: there is no degraded pass-through
   mode (D113). `allow` carries `credential_id`, the
   candidate to attach, and a request hash; the proxy recomputes the hash over
   that credential id and what it is about to send (`docs/formats.md`). A
   `credential_id` that is missing or not a candidate, a missing or different
   hash, or any failure → `503`. Upstream is not contacted. Each call
   leaves a request record for the vault page (see "Passkey read, vault state
   read, credential read, token expiry read, relay and the vault page's
   checks"). A single candidate
   with no gate skips this step.
7. **Attach.** Check again what may have changed while the request waited for
   its body or the gate (C-recheck-before-attach): the token, as step 4 does; that it lists the
   chosen credential, else `403`; and that the credential is as step 5 matched
   it, but for its folder and label, else `409`. A window that closed meanwhile
   fails the check, though another one opened (C49). The check runs once more
   when the upstream connection is ready, right before the request goes out on
   it. A request of the agent host gets only the token check, once its body
   arrived.
   Open the credential (its record MAC is checked; fails if
   the window closed meanwhile → `503`).
   Build the upstream request from the forwarded headers, plus the provider
   headers without a gate or the gate's declared headers with one (see
   Forwarded headers). Every other client header is dropped, including
   `Authorization`, `Cookie`, hop-by-hop and `Proxy-*` headers. Then inject
   the real secret; for `sigv4`, sign the request as built (see Injection).
   An own login never reaches this step (step 4): it goes with its own
   `Authorization`.
8. **Forward.** One round trip. The proxy never follows a redirect. The client
   follows it, and the next hop goes through this path again. On an IAM, STS
   or SSM host of the sigv4 host table the mint guard buffers the answer, up
   to 8 MiB, the fetch listener's bound: one that carries a marker of
   `docs/testdata/aws_floor.json`, as an XML element or a JSON key, gets
   `403` and no byte of it, one over the bound `502` (`docs/design/aws-proxy.md`
   §8). An answer with status `206` or a `Content-Range` gets the `403` too,
   marker or none (C64). On the S3 rows the transport asks for no encoding
   and decodes none, so the proxy relays the bytes S3 sends (C63).
9. **Scrub.** Replace any leftmost-longest occurrence of the matched patterns
   in response headers, transport errors, and body with `[scro:redacted]` in
   two tiers:
   - **Tier 1 (required, unconditional):** the plaintext credential and exact
     as-sent wire forms (`token …`, `Bearer …`, `Key …`, `FlyV1 …` and each
     macaroon, the Basic `{name}:{secret}` pair and its exact base64 value;
     for `fields`, each secret field, each secret-bearing rendered placement
     capped at `16 KiB`, exact Basic base64, and exact percent-encoded query
     wire value; for `sigv4`, the signature, the secret access key and the
     access key id). If the process-wide `redact.Budget` (`12 MiB` default,
     bounding both peak construction and retained automaton memory) cannot
     admit the request, the proxy refuses with `503` before forwarding.
   - **Tier 2 (derived, bounded best-effort):** for any seed of at least 8
     bytes, its percent-encoded (RFC 3986, query, and path, upper- and
     lowercase hex), 3-alignment standard and URL-safe base64 (trimmed
     boundary-invariant cores plus standalone offset-0 padded and unpadded
     forms, with `\/` JSON-escaped slash variants), and JSON-escaped forms,
     plus `fields` language-specific URL, JSON, and base64 variants. Tier 2
     is capped by `DefaultMaxDerivedPatternBytes` (`64 KiB`; `48 KiB` for
     `fields` pre-expanded literals) and `DefaultMaxStates` (`65536` states).
   Both the proxy listener and `/v1/fetch` compile one `internal/redact`
   Aho-Corasick automaton per request (or WebSocket upgrade), zero its tables
   on teardown, and fail closed by discarding any buffered tail on non-EOF
   stream errors. A response body
   that still carries a `Content-Encoding` after the transport → `502`: the
   scrub cannot read it (D84). The one exception is the `2xx` answer to an
   S3 object read: its encoded body is the stored object, relayed as S3 sent
   it, unscrubbed, with its `Content-Length` (C63, `docs/design/aws-proxy.md`
   §8). This is a backstop. Deny rules are the control. The scrub reads one
   response, or one message of a carried socket, at a time: a secret split
   across two responses, two socket messages or two control frames is not
   caught.
   The body streams: each upstream read is scrubbed and flushed to the client
   at once, as a chunk. The scrub holds back only the bytes after the read's
   last `\n`, at most the longest compiled pattern less one byte, when no
   pattern contains `\n` (a secret that contains `\n`, such as a PEM private
   key, disables early newline release and keeps the full fixed holdback).
   The holdback length depends only on compiled pattern lengths and newline
   positions (never on prefix-match state against incoming bytes), so chunk
   sizes and timing cannot probe for a secret prefix, and server-sent events
   leave whole as they arrive (D141). The upstream response headers may take up
   to 10 minutes (D142).

**Client gone.** From the moment the body is read until the response is written,
the proxy watches the agent connection. A client that closes it cancels the
request (D120): the authorize call is aborted, so the gate sees the
disconnect, and an allow that still arrives is never forwarded. Upstream round
trips and agent host requests are cancelled the same way. The log line says
`decision=abandoned` and nothing is written back.

Request logs carry method, host, path without query, credential id (the chosen
one; the candidates, comma-separated, when the request ends before a choice),
machine name, decision and status. A carried socket logs `decision=socket` with
status 101 at its handshake, and `decision=socket_close` with its duration,
bytes each way, who closed it and why at its close
(`docs/design/websocket.md` §7). They never carry a query string, a header
value, a body or a frame.

## Refusals

Every refusal the proxy process itself produces on a terminated connection, for a
credentialed host or an agent host, is JSON (D115):
`Content-Type: application/json`, body `{"message": "scro: <reason>;
<what to do>"}`, and the status below. A `POST` to the path `/graphql` gets
status 200 and `{"errors": [{"message": "scro: …"}]}` instead, so `gh`
prints it (as D111 for a gate's deny). A git smart HTTP path (ending in
`/info/refs`, `/git-upload-pack` or `/git-receive-pack`) gets the message as
`text/plain` with the same status, which git prints as `remote:` lines on its
first request (D123). On a host of the sigv4 host table every refusal takes
the error shape of the host's AWS protocol instead, with no `RequestId`, so
the SDK prints it (`docs/design/aws-proxy.md` §4): `AccessDenied` (query,
rest-xml) or `AccessDeniedException` (json, rest-json) for a 4xx, and
`ServiceUnavailable` or `ServiceUnavailableException` for a 5xx, which the
SDK retries. On a host of the Google host table, a Google Workspace host where the token may use a Google Workspace credential, and Google's token host,
every refusal is Google's error object with the reason `SCRO_DENIED`
(`docs/design/google-cloud.md` §3). On a host of the Azure host table every
refusal is Azure's error object with the code `ScroDenied`, and on
`login.microsoftonline.com` it is OAuth's `{"error","error_description"}`,
which MSAL prints. On an R2 S3 host every refusal is S3's error XML, as on an
AWS rest-xml host. On `api.cloudflare.com` every refusal is
Cloudflare's v4 envelope with the code `9403`, which Wrangler and `cf` print
(`docs/formats.md` "Deny shapes", C346). On `backboard.railway.com` a refusal
of `railway up`'s upload, `POST /project/*/environment/*/up`, is `400` with
`{"message"}`, whatever its own status, and every other refusal there is
GraphQL's error envelope with the code `SCRO_DENIED` and its own status, the
shapes the Railway CLI prints (`docs/design/railway.md` §7.2). On a host of
the gate `fly` every refusal takes the shape flyctl prints on its route:
GraphQL's error envelope with the code `SCRO_DENIED` and status `200` on
`POST api.fly.io/graphql`, since flyctl's GraphQL client drops the body of
any other status; the registry's error envelope with code `DENIED` on
`registry.fly.io`; flaps' `{"error", "status": "scro_denied"}` on every other
route; the last two with the refusal's own status (`docs/design/fly.md`
§5.3). On `api.hetzner.cloud` every refusal is Hetzner Cloud's v1 error
envelope, `{"error": {"code": "scro_denied", "message": "scro: …"}}`, with the
refusal's own status (`docs/formats.md` "Deny shapes"). On
`registry.npmjs.org` a refusal repeats its message in the member `error`, the
only one npm prints: the proxy process adds it to the generic gate's too. On `slack.com` and
`files.slack.com` every refusal is the Web API's error shape with `error`
`scro_denied`: with status `200` on `slack.com`, since Slack's Node SDK drops
the body of any other status, and with the refusal's own status on
`files.slack.com`, so no client saves a refusal as the file. On
`api.polar.sh` every refusal is Polar's error shape,
`{"error": "ScroDenied", "detail": "scro: …"}`, with the refusal's own
status; when Polar's answer to a write was lost, the status is `403`, since a
client may resend after a 5xx by itself, and `detail` says what to read before
sending it again. On a host that a
credential of the gate `ssbroker` names, every refusal is the broker's error
shape, `{"error": "scro_denied", "message": "scro: …"}`, with the refusal's
own status. Every other gate
deny passes through verbatim, and the `407` on the proxy listener stays plain
text.

Each refusal kind has one fixed reason, in one table in `internal/proxy`
(`refusals`, `refusal.go`). `{route}` is the method and the path without query.
A reason never carries a query string, a raw header value, a body, a secret or a
token (the GitHub missing-permission refusal carries only validated
`name=level` pairs parsed from `X-Accepted-GitHub-Permissions`); the request
log adds the internal detail without header values.

| Status | Reason |
|---|---|
| 431 | request header too large; send fewer or shorter headers |
| 400 | request has both Content-Length and Transfer-Encoding; send one of them |
| 400 | malformed HTTP request; check the client |
| 400 | method must be one of GET HEAD POST PUT PATCH DELETE OPTIONS in uppercase; resend with one of them |
| 400 | absolute-form and asterisk request targets are refused; send an origin-form path |
| 421 | Host header differs from the CONNECT host; open a connection to the host you address |
| 421 | the connection was opened to another name or address than its TLS server name; open a connection to the server name itself |
| 417 | only Expect: 100-continue is supported; drop the Expect header |
| 503 | vault locked; ask the person to open an unlock window on the vault page |
| 503 | vault locked: scro restarted, which locks the vault, and the person was told; run scro vault wait, which returns once it is unlocked, then send the same request again (a lock by a restart, `locked_by` `start` or `upgrade`, C443, C484) |
| 503 | vault locked: its unlock window ended, and the person was told; run scro vault wait, which returns once it is unlocked, then send the same request again (a lock by a window end, `locked_by` `window`, C484) |
| 503 | vault locked: the person locked the vault; stop work through scro and tell the person (a lock by the person, `locked_by` `passkey` or `local`, C484) |
| 403 | the person blocked your requests until {until}; stop work through scro and tell the person (see "Blocks", C-machine-block) |
| 503 | the proxy process is restarting and sent nothing upstream; run scro vault wait, then send the same request again; a request that asked the person joins its approval |
| 403 | machine token expired or revoked; ask the person to renew it or mint a new one |
| 403 | machine token expired at {expires_at}; ask the person to renew it on the vault page (a token that expired after its connection opened, C179) |
| 503 | vault locked, which ended this ephemeral token; ask the person to unlock the vault, then exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT) and send the same request again with the new token (an ephemeral token's connection, any lock but the person's, C563) |
| 503 | vault locked: the person locked the vault, which ended this ephemeral token; stop work through scro and tell the person; once they unlock the vault, exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT) for a new token (an ephemeral token's connection, C563) |
| 503 | the proxy process is restarting, which ends every ephemeral token, and sent nothing upstream; exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT), which refuses while the vault is locked, then send the same request again with the new token (an ephemeral token's or an exchange's connection, C563) |
| 403 | this ephemeral token has ended; exchange a new JWT at POST /v1/oidc/exchange (proxy password oidc:JWT), then send the same request again with the new token (an ephemeral token that ended after its connection opened, or whose own login meets a lock, C563) |
| 403 | no credential allows {route}: no allow rule matches; ask the person whether the token should reach this route |
| 403 | no credential allows {route}: a deny rule matches; this route is not available through the proxy process |
| 403 | several credentials match {route} and they are not one credential group, and the request does not carry exactly one of their placeholders; ask the person to check the placeholders on the machine or narrow the token's credentials |
| 403 | the matching credential has no injection for this host; ask the person to fix the credential |
| 503 | the credential carries a gate and the proxy process has no gate process configured; ask the person to check the proxy process's configuration |
| 400 | a forwarded or declared header appears more than once; send it once |
| 400 | method override headers are refused; send the method you mean without X-HTTP-Method-Override, X-HTTP-Method or X-Method-Override |
| 400 | request target cannot be reproduced exactly; send a normalized path |
| 400 | malformed request body; check the client |
| 413 | request body over the proxy process's limit; send a smaller body |
| 503 | the gate process did not answer or its answer was invalid; try again later |
| 503 | the proxy process holds as many request bodies as it may at once; send the request again in a minute |
| 503 | credential unavailable: its record does not verify; ask the person to check the proxy process |
| 409 | the credential or its rules changed while this request waited; send the same request again (C-recheck-before-attach) |
| 503 | the window closed while this request waited; send the same request again (another one opened since, C49) |
| 408 | the request body stopped arriving; send the same request again (C-recheck-before-attach) |
| 503 | the credential could not be attached; ask the person to check the credential |
| 502 | the upstream request failed; try again later |
| 502 | the upstream response has a content encoding the proxy process cannot scrub; retry without a Range header |
| 403 | the agent host serves only /v1/agent/ and /v1/intake/ paths; use one of them |
| 502 | the gate process did not answer; try again later |
| 502 | the gate process's response has a content encoding the proxy process cannot scrub; try again later |
| 403 | the matching credential does not fit this host: a host of the sigv4 host table takes only a credential with the gate aws and sigv4 injections, and such a credential signs only there; ask the person to store the credential again |
| 403 | the URL carries query authentication (X-Amz-Signature or another X-Amz-* signing parameter, or SigV2's Signature, AWSAccessKeyId or another of its parameters); send the request without a presigned URL, and the proxy process signs it |
| 400 | the body is framed as aws-chunked (Content-Encoding aws-chunked, X-Amz-Trailer, X-Amz-Decoded-Content-Length or a STREAMING- X-Amz-Content-Sha256), which the proxy process never signs; set AWS_REQUEST_CHECKSUM_CALCULATION=when_required and pass no ChecksumAlgorithm |
| 400 | the request uses an AWS wire protocol, header or RPC path scro does not support (such as Smithy RPC v2 CBOR, smithy-protocol, x-amz-target outside a JSON protocol host, or a path other than / on a query, EC2 or JSON host); send the request using the service's standard protocol on / without CBOR headers (REST-JSON and REST-XML hosts instead receive: "the request uses an AWS wire protocol or header scro does not support (such as Smithy RPC v2 CBOR, smithy-protocol, or x-amz-target); send the request to its REST operation path using the service's standard protocol without CBOR headers"; malformed `Accept` on any table host receives: "the Accept header is not valid RFC 9110 media-range syntax (each entry must match type/subtype with optional valid parameters); send valid media ranges without comments or malformed parameters"; malformed, empty, or comma-separated `Content-Type` off S3 receives: "the Content-Type header must be a single valid RFC 9110 media type (type/subtype with optional valid parameters, not empty or a comma-separated list); send a single valid Content-Type") |
| 400 | this AWS host takes no request Content-Encoding; send the body unencoded |
| 400 | the request carries an x-amz-*, x-amzn-* or smithy-protocol* header the gate does not declare; send the request without it |
| 400 | the request names an S3 bucket whose name ends with a suffix S3 reserves for access point aliases, Object Lambda aliases, Multi-Region Access Points, directory buckets or table buckets, which the proxy process does not reach; address a general-purpose bucket by its own name |
| 400 | this AWS host takes no query string, not even a bare ?; send every parameter in the body |
| 400 | the request path, query or a header value has no single canonical form for AWS signing (an empty or dot segment, a trailing /, an S3 path not in UriEncode form, a raw + or a stray % in the query, a byte outside printable ASCII); send the request in normal form |
| 403 | the response carried a new credential; the proxy process withheld it |
| 502 | the response is over the 8 MiB the proxy process reads to check it for a new credential; ask for fewer results per call |
| 400 | a header the proxy process would forward has a name that is not an HTTP token, such as one with a space before the colon; send the name without it |
| 400 | the IAM, STS and SSM hosts take no Range, If-Range, If-Match, If-None-Match, If-Modified-Since or If-Unmodified-Since header, since the proxy process checks only a whole answer there for a new credential; send the request without it |
| 403 | the response was partial (status 206 or a Content-Range header), which the proxy process cannot check for a new credential; the proxy process withheld it |
| 401 | this Google API host takes only a scro placeholder as the bearer token; run scro setup gcloud, so clients send the placeholder from the ADC file or gcloud's access token file |
| 403 | the URL carries a credential or an upload session in its query (access_token, key, oauth_token or upload_id); send the request without it, and the proxy process attaches the credential |
| 400 | the proxy process reads only REST on Google APIs, not gRPC or protobuf; switch the client to its REST transport |
| 400 | Google API hosts take no request Content-Encoding through the proxy process; send the body unencoded |
| 400 | the request carries a customer-supplied encryption key header (x-goog-encryption-* or x-goog-copy-source-encryption-*), a secret the proxy process never forwards; use an object without a customer-supplied key |
| 403 | the proxy process answers only the refresh of a scro placeholder at oauth2.googleapis.com (POST /token, grant_type refresh_token); for Google Cloud run scro setup gcloud, and for Google Workspace run scro setup google-workspace |
| 400 | the token request refreshes a Google credential that is not a scro placeholder, so a real Google credential is on this machine; tell the person where it is, never its value, and for Google Cloud run scro setup gcloud, for Google Workspace scro setup google-workspace |
| 403 | Google refused the stored Google root: it may be revoked or need a new sign-in; ask the person to store a new root |
| 502 | the proxy process could not get a Google access token; try again in a minute |
| 403 | the matching credential does not fit this host: a host of the Google host table takes only a credential with the gate gcp and google_oauth injections; ask the person to store the credential again |
| 403 | {host} is not in scro's Google Cloud host table, so scro cannot attach a Google Cloud credential there; hand this step to the person |
| 403 | the credential {credential} does not name {host}; ask the person to add it on the vault page, under Credentials, {credential}, Edit rules: the allow rule * {host}/** and, under How the secret is sent, {host} google_oauth |
| 401 | this Google Workspace host takes only the placeholder of a Google Workspace credential this token may use, as the bearer token; send the value of GOOGLE_WORKSPACE_CLI_TOKEN or GOG_ACCESS_TOKEN, or use the credentials file scro setup google-workspace writes |
| 403 | a Google Workspace credential attaches only on /gmail/v1/ and /upload/gmail/v1/ of gmail.googleapis.com and on /drive/v3/, /upload/drive/v3/ and /calendar/v3/ of www.googleapis.com, with no empty path segment; call one of those APIs |
| 400 | Google Workspace hosts take no batch request through the proxy process, since each call in it needs its own decision; send each call on its own |
| 400 | this is an older Google token URL, which the proxy process does not answer; refresh the placeholder at https://oauth2.googleapis.com/token |
| 400 | the proxy process passes Drive API v3 only; send the request to /drive/v3/ instead of /drive/v2/ |
| 400 | a resumable Gmail upload sends its message after the request that is decided; send the message with uploadType=media or uploadType=multipart, or base64url-encoded in raw |
| 413 | the request body is over the proxy process's limit; upload a large Drive file with uploadType=resumable in smaller chunks, and link a large file in a message instead of attaching it |
| 400 | the proxy process cannot read this message the way every recipient would, so the person cannot decide it; {what} |
| 403 | Google refused the stored sign-in of credential {credential}: a changed Google password ends a sign-in with Gmail access, as does removing the app from the Google account, and a sign-in to an app in Testing ends after 7 days; ask the person to reconnect it with scro key replace {credential} --client FILE |
| 403 | the matching credential does not fit this host: a Google Workspace host takes only a credential with the gate googleworkspace, google_oauth injections and a recorded Google account; ask the person to add the preset google-workspace again |
| 401 | this Google Search Console host takes only the placeholder of a google-search-console credential this token may use, as the bearer token; send the value of GOOGLE_SEARCH_CONSOLE_ACCESS_TOKEN |
| 403 | the matching credential does not fit this host: searchconsole.googleapis.com takes only an ungated google-search-console credential with google_oauth injections; ask the person to add the preset google-search-console |
| 403 | this Azure host takes only a scro placeholder as the bearer token; run scro setup azure, which logs az in with the placeholder, and do not run az login yourself |
| 403 | the URL carries a credential in its query (an access_token or a shared access signature); send the request without it, and the proxy process attaches the credential |
| 400 | the request carries bearer tokens for other tenants (x-ms-authorization-auxiliary), which the proxy process never forwards; send it without that header and work in one tenant at a time |
| 400 | Azure hosts take no request Content-Encoding through the proxy process; send the body unencoded |
| 400 | Azure hosts take through the proxy process api-version at most once and no ';' in the query; send the request in that form |
| 403 | the proxy process answers at login.microsoftonline.com only a service principal login (grant_type client_credentials) whose client secret is this machine's scro placeholder; run scro setup azure, and do not run az login yourself |
| 400 | scro gives an Azure token only for Resource Manager and Key Vault; do not run az login, which cannot add another scope. Microsoft Graph commands such as az ad do not work through scro: name a principal by its object id, as in az role assignment create --assignee-object-id ID --assignee-principal-type ServicePrincipal |
| 400 | the token request carries an Azure client secret that is not a scro placeholder, so a real client secret is on this machine; tell the person where it is, never its value, and run scro setup azure |
| 403 | Entra refused the stored client secret or certificate of {credential}: it may be expired or removed; ask the person to make a new one and run scro key replace {credential} |
| 502 | the proxy process could not get an Azure access token; try again in a minute |
| 403 | the matching credential does not fit this host: a host of the Azure host table takes only a credential with the gate azure and azure_oauth injections; ask the person to store the credential again |
| 403 | the credential {credential} does not name the Key Vault {vault}; ask the person to add it on the vault page, under Credentials, {credential}, Edit rules: the allow rule * {vault}.vault.azure.net/** and, under How the secret is sent, {vault}.vault.azure.net azure_oauth |
| 403 | the response held a credential in its member {member}, so the proxy process withheld it; read only the fields you need with az graph query, and to get a key call the resource's own operation that returns it, such as list keys, which asks the person |
| 400 | the request carries a cf-*, tus-* or upload-* header the proxy process does not forward to Cloudflare; send the request without it |
| 400 | the request carries an R2 access key header (r2-access-key-id or r2-secret-access-key), a secret the proxy process never forwards; this route is not available through the proxy process |
| 403 | the matching credential does not fit this host: an R2 S3 host takes only a credential with the gate cloudflare and sigv4 injections; ask the person to add the preset cloudflare-r2 |
| 400 | the body does not match the SHA-256 the request declares, so the proxy process ended the upload before R2 had all of it; send the part again with the SHA-256 of its bytes |
| 413 | a body over the proxy process's limit goes to R2 only with a Content-Length and its SHA-256 in x-amz-content-sha256; set payload_signing_enabled = true under s3 in the AWS config, or upload in smaller parts |
| 400 | api.cloudflare.com takes a request Content-Encoding through the proxy process only on an R2 object upload; send the body unencoded |
| 403 | several Railway credentials match {route}, and the request picks none of them: the proxy process takes the one whose placeholder the request carries, a project token's in the project-access-token header and a workspace or account token's as the bearer, and for a request with neither header the one named RAILWAY_TOKEN, else the one named RAILWAY_API_TOKEN; the railway CLI sends RAILWAY_TOKEN in project-access-token when it is set, else RAILWAY_API_TOKEN as the bearer, so set RAILWAY_TOKEN to a project token's placeholder, or unset it and set RAILWAY_API_TOKEN to a workspace or account token's, and give a token the name of its kind with scro key names |
| 403 | no rule allows a WebSocket on {route}; ask the person whether the token should open WebSockets on this route |
| 403 | the proxy process carries no WebSocket on this host or route; this WebSocket is not available through the proxy process |
| 403 | the proxy process carries no WebSocket for a gated credential; this WebSocket is not available through the proxy process |
| 403 | the proxy process carries no WebSocket on a route that asks; this WebSocket is not available through the proxy process |
| 400 | not a WebSocket handshake the proxy process carries: {what}; check the client |
| 400 | send the key in the {header} header; the proxy process injects no key into a query string or Sec-WebSocket-Protocol |
| 502 | the provider's WebSocket answer was not one the proxy process carries: {what}; tell the person the message |
| 429 | this machine token already has 32 WebSockets open; close one, then open this one again |
| 429 | the proxy process already carries 256 WebSockets; close one, or open this one again in a minute |
| 409 | the credential or its rules changed while this WebSocket opened; open it again |
| 403 | {route} asks for a client secret that lasts {n} s; scro allows at most {cap} s, so send {field} of {cap} or less (a route of the lifetime cap table; the request's other faults there, `docs/design/websocket.md` §8.1, each take a reason of `lifetimeCapReasons`, `lifetimeCapQuery` or `lifetimeCapType` in `refusal.go` with this status) |
| 403 | {route} asks for a phone call over SIP, which no rule allows; send transport.type "webrtc", or hand the step to the person (a route of the SIP call table; the request's other faults there, `docs/design/websocket.md` §8.4, each take a reason of `sipCallReasons`, `sipCallQuery` or `sipCallType` in `refusal.go` with this status) |
| 403 | {route} sets workload identity, egress credential transforms or an egress proxy, which scro refuses; omit iam, network.rules and network.egressProxy, or hand the step to the person (a route of the E2B sandbox-create table, `internal/e2b`; each fault takes a reason of `e2bCreateReasons`, `e2bCreateQuery` or `e2bCreateType` in `refusal.go` with this status) |
| 403 | GitHub refused the vaulted token {credential} on {route} (needs {permissions}); ask the person to add that permission to the token at https://github.com/settings/personal-access-tokens (and check repository access), then send the request again (when a GitHub-gated request gets HTTP 403 with at least one validated `name=level` pair in `X-Accepted-GitHub-Permissions`, a token-permission error body, `X-RateLimit-Remaining` not `0`, and no `Retry-After`) |
| 400 | anonymous GitHub release asset download must not carry a request body; send GET without a body (C-public-github-release-assets) |
| 403 | anonymous GitHub release asset download requires an HTTPS 302 or 307 redirect to release-assets.githubusercontent.com; check that the repository, release tag and asset are public, or use the GitHub API for private releases (C-public-github-release-assets) |

A carried socket that the proxy process ends gets a close frame whose reason
is `scro: ` and one of the reasons of `docs/design/websocket.md` §7, at most
123 bytes.

When the deny rule that refuses a request, or an upgrade at its match, is
one its credential's preset carries a deny note on, as stored, the deny-rule
refusal names why and what to do instead: `no credential allows {route}: a deny rule
matches: {why}[; {instead}]. The person can allow this route in Edit rules
on the vault page.` (`denyNoteMessage`, `docs/design/websocket.md` §7).

On the agent host's `/v1/intake/` paths every refusal is `{"error": code,
"message": "scro: …"}` (`docs/intake.md` §3): the intake routes' own (see
"Intake") and this table's, whose code is `vault_locked`, `token_invalid`,
`too_large`, `bad_request`, `unavailable` for a `5xx`, else the status's name
in snake case.

## Allowlist

- A rule is `{host, methods, path}`. `host` is lowercase, port 443 implied.
  `methods` is a list or `["*"]`. `path` is a path glob: a segment
  that is only `*` matches one segment; a `*` beside other characters, as in
  `app-*`, `*.tgz` or `pre*post`, matches zero or more characters within its
  segment; a final `**` matches zero or more segments. `**` is always a whole
  segment: `a**` is refused (C-path-rule-globs).
- The method `WEBSOCKET` names a WebSocket upgrade, which is a `GET` with an
  `Upgrade` header. An allow rule matches an upgrade only by `WEBSOCKET`, so
  its route is a socket route; a deny or ask rule matches one on its host and
  path whatever its methods, since the socket carries the operations of every
  method there. A request that is not an upgrade never matches `WEBSOCKET`
  (`docs/design/websocket.md` §3).
- Matching is case-insensitive and ignores duplicate and trailing slashes. A
  request path with a `.` or `..` segment, or a percent-encoded `/`, `\` or `.`,
  matches nothing. On the rest-json rows of the sigv4 host table, on Cloud
  Storage, on `api.cloudflare.com`, on `searchconsole.googleapis.com`, and on
  `registry.npmjs.org`, whose scoped names npm sends as `@scope%2fname`, a
  `%2F` inside one segment passes and matches as part of that segment (C40,
  C336, C345, C-presets-fishaudio-scaleway-meta-gsc,
  C-package-registry-presets); on
  `searchconsole.googleapis.com` a percent-encoded `http://` or `https://` URL
  segment (including `://` and an optional single trailing `/`, with no dot
  segments or other empty segments) also passes for `{siteUrl}` and
  `{feedpath}`. On all of those hosts a deny or ask rule also matches the path
  with each `%2F` read as a `/`, so it holds however the server decodes one.
  There the `*` of a glob such as `app-*` matches no `%2F` in an allow rule,
  and does in a deny or ask rule; a segment that is only `*` matches it in
  each.
- Deny rules win over allow rules. Presets ship deny rules for every route whose
  response contains a new credential. A segment in a deny or ask rule also matches
  what it matches followed by `.suffix` or `:suffix` (D31, D146). On AWS one route, `POST /`,
  serves many operations, so the AWS gate's locked actions deny the minting
  ones and the mint guard withholds any IAM, STS or SSM answer that carries a
  new credential (`PRODUCT.md` "Allowlist", C52).
- Allow rules, deny rules, injection, gate and credential group are part
  of the credential record. Changing any of them is an access change and needs a passkey assertion.

## Forwarded headers

The proxy forwards a fixed set of request header names, the same with or without
a gate: `accept`, `content-type`, `content-encoding`, `user-agent`,
`x-github-api-version`, `graphql-features`, `git-protocol`, `if-match`,
`if-none-match`, `if-modified-since`, `range`. The set lives in one Go variable
in `internal/proxy` and is the set the gate sees (`docs/seam.md`).

When the attached credential carries no gate, the proxy also forwards the
provider headers (D143), a second fixed list: `anthropic-version`,
`anthropic-beta`, `anthropic-workspace-id`, `anthropic-user-profile-id`,
`openai-organization`, `openai-project`, `openai-beta`,
`x-goog-upload-protocol`, `x-goog-upload-command`, `x-goog-upload-offset`,
`x-goog-upload-header-content-length`, `x-goog-upload-header-content-type`,
`x-goog-upload-file-name`, `http-referer`, `x-title`, `x-openrouter-title`,
`x-openrouter-categories`, `x-hf-bill-to` (D158), `x-pinecone-api-version` (D166),
`polar-version`, and `typesafe-danger-zone-images`. With a gate they are dropped, so upstream
still sees exactly what the gate saw (D23). Neither list names a header
that carries a credential. An own login (Request path, step 4) keeps every
header but those for this hop, `Expect` and `Accept-Encoding`, and skips
the refusal of a header sent twice and of a method override.

A credential with the gate `aws` also sends the AWS gate's declared headers
(C5, C41, `docs/seam.md` §1): the 84 names in `internal/sigv4`
`DeclaredNames` and every name under `x-amz-meta-`, pinned to
`docs/testdata/aws_headers.json`. The gate sees them and `request_hash`
covers them. On a host of the sigv4 host table an `x-amz-*`, `x-amzn-*` or
`smithy-protocol*` header is refused with `400`, not dropped, unless it is
declared, one the signer replaces (`x-amz-date`, `x-amz-content-sha256`,
`x-amz-security-token`), or one dropped as SDK metadata (`x-amz-user-agent`,
`x-amzn-trace-id`); so is any such name, or one under a declared prefix, that
is not an HTTP token (C39, C65), as well as `smithy-protocol`, `x-amz-target`
off a `json` row, CBOR `Accept` media ranges on any table host, CBOR
`Content-Type` off S3, and any path other than `/` on a `query`, `ec2` or
`json` host. Other headers outside the sets are dropped there too.

On `api.cloudflare.com` a credential with the gate `cloudflare` or none sends
Cloudflare's declared headers instead of the provider headers
(`internal/cloudflare` `DeclaredNames`, pinned to
`docs/testdata/cloudflare_headers.json`; C341 to C344): the R2 jurisdiction,
storage class and data catalog check, the R2 object metadata
`cache-control`, `content-disposition`, `content-language` and `expires`,
the Worker upload's part names, Stream's TUS headers and `upload-creator`,
and Wrangler's preview session token, whose value the request record
redacts. Any other `cf-*`, `tus-*` or `upload-*` header, an R2 key header
and a `content-encoding` on any request but an R2 object put → `400`.

On an R2 S3 host the credential sends the names of
`docs/testdata/r2_headers.json` and the prefix `x-amz-meta-`. Any other
`x-amz-*` header but the ones the proxy replaces or drops, any `cf-*`, `tus-*`
or `upload-*` header, and an R2 key header → `400`
(`docs/design/cloudflare.md` §7.8).

On `registry.npmjs.org` a credential without a gate sends npm's declared
headers instead of the provider headers (`internal/npm` `DeclaredNames`):
`npm-otp`, the one-time password of the account's second factor, whose value
the request record redacts, and `npm-auth-type`. They stay in `request_hash`,
so a publish npm repeats with a one-time password asks the person again
(C-package-registry-presets).

A forwarded, provider or declared header that appears twice → `400`, and so
does any one name under a declared prefix. User-Agent is the exception: its
lines are joined with a space into one (C89). A request
with `x-http-method-override`, `x-http-method` or `x-method-override` → `400`
(D129). The body
length comes from the buffered body, never from a client header.

## Injection

Each credential has one injection per credentialed host:

| Scheme | Effect |
|---|---|
| `bearer` | `Authorization: Bearer {secret}` |
| `token` | `Authorization: token {secret}` |
| `key` | `Authorization: Key {secret}` |
| `basic` | `Authorization: Basic base64({name}:{secret})` |
| `flyv1` | `Authorization: FlyV1 {secret}`: a Fly.io token, whose secret is its macaroons without the scheme word. A credential with a `flyv1` injection stores only such a secret (`fly.CheckToken`): its `basic` injection on `registry.fly.io` sends it as it is, as flyctl does. The placeholder is read after `FlyV1` or `Bearer`, since flyctl sends a token that is no macaroon as a bearer token (`docs/design/fly.md` §5.1). The scrub also takes each macaroon of the comma-separated secret. |
| `header` | `{name}: {secret}` |
| `fields` | A credential with fields only: each of its placements puts credential fields in a header, in `Authorization: Basic` or in a query parameter (`formats.md`, "Credential fields"). The request's own `Authorization`, `Proxy-Authorization` and `Cookie`, and every header and query parameter a placement fills, are dropped first; a parameter name counts in any case, and a query that hides one behind a bad escape or a `;` is refused (`could not be attached`). A carried socket takes no injection with a query placement. |
| `google_oauth` | `Authorization: Bearer {access token}`: the secret is a Google root, which the proxy process exchanges for an access token at Google and never sends to the host. Only on a host of the Google host table (`docs/design/google-cloud.md`), Google Workspace, Google Search Console (`searchconsole.googleapis.com`), and their shared token host. |
| `sigv4` | `Authorization: AWS4-HMAC-SHA256 …` and `X-Amz-Date`, plus `X-Amz-Content-Sha256` on S3: the request signed as sent, after the gate's `allow`, with the client's `X-Amz-Date`, `X-Amz-Security-Token` and `X-Amz-Content-Sha256` dropped. It signs every header sent but `User-Agent`, the URL as sent and the SHA-256 of the body, at one reading of the proxy process's clock (`docs/design/aws-proxy.md` §4, §5). The secret is `{access key id}:{secret access key}`, a long-term `AKIA` key. Only on a host of the sigv4 host table, or on an R2 S3 host, where the region is `auto` and the secret is an R2 API token's key pair (`docs/design/cloudflare.md` §7.8). |

The GitHub preset uses `token` on `api.github.com` and `uploads.github.com`, and
`basic` with name `x-access-token` on `github.com` for git smart HTTP.

## LLM presets

| Preset | Host | Injection | Allow | Deny |
|---|---|---|---|---|
| `openai` | `api.openai.com` | `bearer` | `/v1/**`; `WEBSOCKET` `/v1/realtime`, `/v1/realtime/translations`, `/v1/responses` | `/v1/organization/**`, `/v1/projects/**`, `/v1/realtime/sessions/**`, `/v1/realtime/transcription_sessions/**`, the SIP and undocumented call routes (`docs/design/websocket.md` §8.4), `/v1/chatkit/sessions/**`, `/v1/webhook_endpoints/**`, `/v1/fine_tuning/checkpoints/*/permissions/**` |
| `anthropic` | `api.anthropic.com` | `header` `x-api-key` | `/v1/**` | `/v1/organizations/**`, `/v1/tunnels/**`, `/v1/environments/*/work/**`, `/v1/oauth/**` |
| `claude-code` | `api.anthropic.com` | `bearer` | `POST` `/v1/messages`, `/v1/messages/count_tokens` | the `anthropic` preset's, `/api/oauth/**` |
| `gemini` | `generativelanguage.googleapis.com` | `header` `x-goog-api-key` | `/v1/**`, `/v1beta/**`, `/v1alpha/**`, `/upload/**`; `WEBSOCKET` `/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent` and its `v1alpha` twin | `/*/auth_tokens/**`, `/*/tunedModels/*/permissions/**`, `/*/corpora/*/permissions/**` |
| `groq` | `api.groq.com` | `bearer` | `/openai/v1/**`, `/v1/fine_tunings/**` | none |
| `mistral` | `api.mistral.ai` | `bearer` | `/v1/**`, `/v2/**` | `/v1/admin/**`, `/v1/service_accounts/**`, `/v1/libraries/*/share/**`, `/v1/connectors/*/share/**` |
| | `console.mistral.ai` | `bearer` | `GET` `/api/vibe/whoami` | `/api/vibe/sign-in/**` |
| | `chat.mistral.ai` | `bearer` | `GET` `/api/v1/code/managed-config`, `/api/v1/code/plugins`, `/api/v1/code/plugins/*/versions/*/content`; `PUT` `/api/v1/code/plugins/*/enabled` | none |
| `cohere` | `api.cohere.com` | `bearer` | `/v1/**`, `/v2/**` | none |
| `openrouter` | `openrouter.ai` | `bearer` | `/api/v1/**` | `/api/v1/` + `keys/**`, `auth/**`, `oauth/**`, `byok/**`, `vault/**`, `guardrails/**`, `organization/**`, `workspaces/**`, `scim/**`, `external-users/**`, `private-endpoints/**`, `credits/**`, `observability/**` |
| `huggingface` | `router.huggingface.co` | `bearer` | `/**` | none |
| | `huggingface.co` | `bearer` | `GET` only: `/api/**`, `/*/resolve/**`, `/*/*/resolve/**`, `/datasets/*/*/resolve/**`, `/spaces/*/*/resolve/**` | `/api/*/*/*/xet-read-token/**`, `/api/*/*/*/xet-write-token/**`, `/api/*/*/*/jwt/**`, `/api/registry/**`, `/oauth/**` |
| `deepseek` | `api.deepseek.com` | `bearer` | `/**` | none |
| `cerebras` | `api.cerebras.ai` | `bearer` | `/v1/**` | none |
| `fireworks` | `api.fireworks.ai` | `bearer` | `/inference/v1/**`, `/v1/**` | `/v1/accounts/*/` + `users/**`, `secrets/**`, `mcpServers/**`, `trails/**`, `externalKeys/**`, `identityProviders/**`, `awsIamRoleBindings/**`, `nodePoolBindings/**`, `policySettings/**`, `quotas/**`, `usageLimits/**`, `userUsageLimits/**`, `usageLimitIncreaseRequests/**`, `billing/**`, `billingUsage/**`, `usageCosts/**`, `billingSettings/**`, `creditRedemptions/**`, `pricingPlans/**`, `developerPasses/**`, `auditLogs/**`; `/v1/creditCodes/**`, `/v1/auth/**` |
| `together` | `api.together.xyz`, `api.together.ai` | `bearer` | `/v1/**`, `/v2/**`, `/v3/**` | `/v1/deployments/secrets/**`, `/v1/billing/**`; `/oauth/**` on `api.together.ai` |
| `deepinfra` | `api.deepinfra.com` | `bearer` | `/v1/**`, `/anthropic/**`; `WEBSOCKET` `/v1/realtime`, `/v1/openai/realtime` | `/v1/` + `api-tokens/**`, `scoped-jwt/**`, `realtime/token/**`, `agents/**`, `ssh_keys/**`, `me/**` |
| `moonshotai` | `api.moonshot.ai` | `bearer` | `/v1/**`, `/anthropic/**` | none |
| `xai` | `api.x.ai`, `us.api.x.ai` | `bearer` | `/v1/**`; `WEBSOCKET` `/v1/realtime`, `/v1/responses` | `/v1/files/*/public-url/**`, `/v1/realtime/calls/**` |
| `zai` | `api.z.ai` | `bearer` | `/api/paas/v4/**`, `/api/v1/**` | none |
| `zai-coding-plan` | `api.z.ai` | `bearer` | `/api/coding/paas/v4/**`, `/api/anthropic/**`, `/api/mcp/**`, `/api/paas/v4/**` | none |
| `minimax` | `api.minimax.io` | `bearer` | `/v1/**`, `/v2/**`, `/anthropic/**` | none |
| `typesafe` | `api.typesafe.ai` | `bearer` | `POST` `/v1/systemone`; `GET` `/v1/models` | none |
| `pydantic-ai-gateway` | `gateway-us.pydantic.dev`, `gateway-eu.pydantic.dev` | `bearer` | `/proxy/**` | none |
| `refuseless` | `api.refuseless.com` | `bearer` | `/v1/**` | `/v1/top-ups/**` |
| `orcarouter` | `api.orcarouter.ai` | `bearer` | `/v1/**`, `/v1beta/**` | none |
| `meta` | `api.meta.ai` | `bearer` | `POST` `/v1/responses`, `/v1/chat/completions`; `GET` `/v1/models`, `/muse-code/models` | `/muse-code/key/**` |
| `logfire` | `logfire-us.pydantic.dev`, `logfire-eu.pydantic.dev` | `header` `Authorization` | `POST` `/v1/traces`, `/v1/metrics`, `/v1/logs`; `GET` `/v1/info` | none |
| `logfire-read` | `logfire-us.pydantic.dev`, `logfire-eu.pydantic.dev` | `header` `Authorization` | `POST` `/v2/query`; `GET` `/v1/read-token-info`, `/v1/schemas` | none |
| `tavily` | `api.tavily.com` | `bearer` | `/**` | `/org-usage/**`, `/logs/**` |
| `tinify` | `api.tinify.com` | `basic` `api` | `POST` `/shrink`; `GET` `POST` `/output/*` | none |
| `pinecone` | `api.pinecone.io` | `header` `Api-Key` | `/**` | `/admin/**` |
| `elevenlabs` | `api.elevenlabs.io` | `header` `xi-api-key` | `/**`; `WEBSOCKET` `/v1/` + `convai/realtime`, `convai/conversation`, `text-to-speech/*/stream-input`, `text-to-speech/*/multi-stream-input`, `speech-to-text/realtime` | `/v1/` + `service-accounts/**`, `workspaces/api-keys/**`, `convai/conversation/token`, `convai/agents/*/link`, `workspace/members/**`, `workspace/invites/**`, `workspace/groups/**`, `workspace/resources/*/share`, `reception/team/**`, `workspace/webhooks/**`, `workspace/auth-connections/**`, `convai/secrets/**`, `convai/environment-variables/**`, `user/subscription`, `reception/reseller/**` |

## Service presets

| Preset | Host | Injection | Allow | Deny |
|---|---|---|---|---|
| `google-workspace` | `gmail.googleapis.com` | `google_oauth` | `/gmail/v1/**`, `/upload/gmail/v1/**` | none |
| | `www.googleapis.com` | `google_oauth` | `/drive/v3/**`, `/upload/drive/v3/**`, `/resumable/upload/drive/v3/**`, `/calendar/v3/**` | none |
| | `oauth2.googleapis.com` | `google_oauth` | `POST` `/token`, which the proxy process answers itself | none |
| `google-search-console` | `searchconsole.googleapis.com` | `google_oauth` | `GET` `/webmasters/v3/sites/**`; `POST` `/webmasters/v3/sites/*/searchAnalytics/query`, `/v1/urlInspection/index:inspect`; ask on `PUT` `DELETE` `/webmasters/v3/sites/*`, `/webmasters/v3/sites/*/sitemaps/*` | none |
| | `oauth2.googleapis.com` | `google_oauth` | `POST` `/token`, which the proxy process answers itself | none |
| `cloudflare` | `api.cloudflare.com` | `bearer` | `/client/v4/**` | `/client/v4/` + `POST` `user/tokens`, `accounts/*/tokens`; `PUT` `user/tokens/*`, `accounts/*/tokens/*`, `user/tokens/*/value`, `accounts/*/tokens/*/value`; `PUT` `DELETE` `memberships/*`; `PATCH` `user`; `POST` `accounts/*/oauth_clients`, `accounts/*/oauth_clients/*/rotate_secret`, `accounts/*/stream/keys`, `accounts/*/artifacts/namespaces/*/tokens`, `accounts/*/magic/ipsec_tunnels/psk`, `accounts/*/magic/ipsec_tunnels/*/psk_generate`, `accounts/*/mnm/vpc-flows/token`, `zones/*/client_certificates`; `POST` `PUT` `PATCH` `accounts/*/members/**`, `accounts/*/access/service_tokens/**`, `zones/*/access/service_tokens/**`; `POST` `PUT` `PATCH` `DELETE` `accounts/*/roles/**`, `accounts/*/iam/**`, `user/invites/**`, `organizations/**`, `accounts/*/billing/**`, `accounts/*/subscriptions/**`, `user/billing/**`, `accounts/*/ai-gateway/billing/topup/config`; `accounts/*/client-secret`, `accounts/*/ai-gateway/billing/topup`; `POST` `accounts/*/pay-invoice`, `accounts/*/bulk/subscriptions`; `POST` `PUT` `DELETE` `zones/*/subscription`, `zones/*/subscriptions`, `user/subscriptions`, `user/subscriptions/*`; `DELETE` `accounts/*/ai-gateway/billing/spending-limit`; `accounts/*/r2/temp-access-credentials`, `accounts/*/cfd_tunnel/*/token`, `accounts/*/cfd_tunnel/*/management`, `accounts/*/warp_connector/*/token`, `accounts/*/images/v1/keys/**`, `accounts/*/devices/override_codes`, `accounts/*/devices/*/override_codes`, `accounts/*/devices/registrations/*/override_codes`, `zones/*/logpush/edge/jobs`; `GET` `POST` `PUT` `PATCH` `accounts/*/builds/workers/*/deploy_hooks/**` |
| `cloudflare-r2` | `{a}.r2.cloudflarestorage.com`, `{a}.eu.r2.cloudflarestorage.com`, `{a}.fedramp.r2.cloudflarestorage.com` | `sigv4` | `/**` | none: the gate takes five upload requests and refuses the rest |
| `hetzner-cloud` | `api.hetzner.cloud` | `bearer` | `/v1/**` | `/v1/servers/*/actions/` + `reset_password`, `request_console`, `enable_rescue`, `rebuild`, `create_image`, `enable_backup` |
| `tailscale` | `api.tailscale.com` | `bearer` | `/api/v2/**` | `/api/v2/` + `DELETE` `device/*`, `tailnet/*`; `POST` `tailnet/*/keys`, `tailnet/*/acl`, `users/**`, `tailnet/*/posture/integrations`; `PUT` `DELETE` `tailnet/*/keys/*`; `PATCH` `tailnet/*/settings`; `PATCH` `DELETE` `posture/integrations/*`; `device/*/expire`, `device/*/authorized`, `device/*/tags`, `device/*/key`, `device/*/attributes/*`, `tailnet/*/device-attributes`, `oauth/**`, `tailnet/*/user-invites`, `user-invites/**`, `device/*/device-invites`, `device-invites/**`, `tailnet/*/oauth-apps/**`, `organizations/**`, `tailnet/*/contacts/*/**`, `tailnet/*/webhooks`, `webhooks/**`, `tailnet/*/logging/*/stream`, `tailnet/*/aws-external-id/**` |
| `railway` | `backboard.railway.com` | `bearer` | `POST` `/graphql/v2`, `/project/*/environment/*/up` | none |
| `railway-project` | `backboard.railway.com` | `header` `project-access-token` | `POST` `/graphql/v2`, `/project/*/environment/*/up` | none |
| `fly` | `api.fly.io`, `api.machines.dev`, `registry.fly.io`, `fly.io` | `flyv1`; `basic` `x` on `registry.fly.io` | `POST` `api.fly.io/graphql`; `api.fly.io/api/v1/**`, `api.machines.dev/v1/**`, `registry.fly.io/v2/**`; `GET` `fly.io/api/v1/organizations/*/billing`, `fly.io/api/v1/organizations/*/billing/usage`, `fly.io/api/v1/organizations/*/billing/spend_alert` | `api.fly.io/api/v1/` + `sessions/**`, `cli_sessions/**`, `postgres/*/users/*/rotate_password`, `postgresv2/*/users/*/rotate_password`; `GET` `postgres/*/users/*/credentials`, `postgresv2/*/users/*/credentials`; `api.machines.dev/v1/` + `apps/*/deploy_token`, `tokens/oidc`, `tokens/kms`, `postgres/*/users/*/rotate_password`; `GET` `postgres/*/users/*/credentials` |
| `slack`, `slack-user` | `slack.com`, `files.slack.com` | `bearer` | `slack.com/api/*`; `GET` `files.slack.com/files-pri/**` | `slack.com/api/` + `admin`, `oauth`, `openid`, `tooling`, `apps.manifest`, `apps.auth`, `apps.connections`, `rtm`, each with every method below it, such as `admin.users.list` |
| `ss-broker` | the one host the person names (`{h}`) | `bearer` | `/v1/admin/` + `GET` `machines`, `machines/*`, `audit`, `directory`, `pending-devices`, `pending-devices/*`; `POST` `enroll`, `revoke`, `directory`; `DELETE` `pending-devices/*` | none |
| `vultr` | `api.vultr.com` | `bearer` | `/v2/**` | `/v2/` + `users/**`, `apikeys/**`, `organizations/**`, `invitation/**`, `groups/**`, `roles/**`, `policies/**`, `role-trusts/**`, `assumed-roles/**`, `oidc/**`, `subaccounts/**`, `object-storage/*/regenerate-keys`, `registry/*/docker-credentials`, `registry/*/robots`, `registry/*/robot/**`, `kubernetes/clusters/*/config`, `databases/*/users/**`, `inference/**`, `vpns/*/endpoints/**`, `bare-metals/*/vnc`, `instances/*/reinstall`, `bare-metals/*/reinstall` |
| `e2b` | `api.e2b.app` | `header` `X-API-Key` | Verified `ApiKeyAuth` routes under `/sandboxes`, `/v2/sandboxes`, `/snapshots`, `/templates`, `/default-templates`, `/v2/templates`, `/v3/templates`, `/volumes`, `/events/sandboxes`, `/teams/*/metrics`, `/unstable/templates/search`, `/unstable/builds` | `/api-keys/**`, `/secrets/**`, `/events/webhooks/**`, `PATCH` `/templates/*`, `PATCH` `/v2/templates/*`, `PUT` `/sandboxes/*/network`, `/admin/**`, `/nodes/**`, `/clusters/**`, `/unstable/admin/**`, `/unstable/management/**` |
| `polar` | `api.polar.sh` | `bearer` | `GET` `/v1/**`; each write the gate `polar` classifies, by name, such as `POST` `/v1/products`, `/v1/refunds`, `PATCH` `/v1/subscriptions/*` | `/v1/` + `organization-access-tokens/**`, `personal_access_tokens/**`, `oauth2/**`; `POST` `cli/identity-token`, `customer-sessions/**`, `organizations/*/customer-session`; `POST` `PUT` `PATCH` `DELETE` `webhooks/endpoints/**`, `platforms/webhooks/endpoints/**`, `payouts/**`, `payout-accounts/**` |
| `polar-sandbox` | `sandbox-api.polar.sh` | `bearer` | `/v1/**` | none |
| `fal` | `fal.run`, `queue.fal.run`, `rest.alpha.fal.ai`, `api.fal.ai` | `key` | `fal.run/**`, `queue.fal.run/**`, `POST` `GET` `rest.alpha.fal.ai/storage/upload/**`, `GET` `api.fal.ai/v1/models/**`, `GET` `api.fal.ai/v1/openapi.json`, `GET` `api.fal.ai/v1/meta` | `api.fal.ai/v1/` + `keys/**`, `auth/**`, `secrets/**`, `admin/**`, `account/**`, `billing/**` |
| `vercel` | `api.vercel.com` | `bearer` | `GET` reads across user, teams, projects (masked `v9`/`v10` env lists only), deployments, aliases, domains, DNS records, and webhooks; ask rules cover promotes, alias mutations, env var writes/deletes, DNS record mutations, webhook writes, and deployment creates/cancels/deletes | `POST` `PUT` `PATCH` `DELETE` `/*/user/tokens/**`, `/*/teams/*/members/**`, `/*/teams/*/invites/**`, `/*/access-groups/**`; `/*/oauth/**`; `GET` `/*/projects/*/env/*`, `/*/env/*`, `/*/registrar/domains/*/auth-code`; `POST` `/*/registrar/domains/*/buy`, `/*/registrar/domains/*/transfer`; `DELETE` `/*/teams/*`, `/*/projects/*`, `/*/domains/*` |
| `planetscale` | `api.planetscale.com` | `header` `Authorization` | `GET` `/v1/organizations/**`, `GET` `/v1/user`; ask rules cover branch and backup deletes | `POST` `/v1/organizations/*/databases/*/branches/*/passwords/**`, `/v1/organizations/*/databases/*/branches/*/roles/**`; `/v1/organizations/*/service-tokens/**`, `/v1/organizations/*/oauth-applications/**`, `/v1/oauth/**`; `POST` `PUT` `PATCH` `DELETE` `/v1/organizations/*/members/**`, `/v1/organizations/*/invitations/**`, `/v1/organizations/*/teams/**`, `/v1/organizations/*/databases/*/webhooks/**`; `DELETE` `/v1/organizations/*/databases/*` |
| `scrapecreators` | `api.scrapecreators.com` | `header` `x-api-key` | `GET` `POST` `/**` | none |
| `agent37` | `api.agent37.com`, `sandbox.agent37.app` | `bearer` on `api.agent37.com`; `header` `X-Agent37-Key` on `sandbox.agent37.app` | `api.agent37.com` instance lifecycle and template reads (ask on `DELETE` `/v1/instances/*`); `POST` `sandbox.agent37.app/v1/instances/*/exec` (workspace-wide key scope) | `api.agent37.com/v1/` + `keys/**`, `api-keys/**`, `workspace/**`, `billing/**`; `POST` `api.agent37.com/v1/instances/*/public-ports/**`, `api.agent37.com/v1/instances/*/signed-urls/**` |
| `fishaudio` | `api.fish.audio` | `bearer` | `GET` `POST` `PATCH` `DELETE` `/v1/agent/**`, `/model/**`; `POST` `/v1/tts/**`, `/v1/asr`, `/v1/audio/**`, `/v1/voice-design`; `GET` `/apikey/self` | `/v1/auth/tokens/**`, `/v1/api-keys/**`, `/wallet/**`, `/v1/audit-logs/**` |
| `scaleway` | `api.scaleway.com` | `header` `X-Auth-Token` | `GET` `/**`; ask on `POST` `PUT` `PATCH` `DELETE` `/**` | `POST` `PUT` `PATCH` `DELETE` `/iam/*/` + `api-keys/**`, `jwts/**`, `policies/**`, `rules/**`, `groups/**`, `users/**`, `ssh-keys/**`; `/secret-manager/**`, `/k8s/*/regions/*/clusters/*/kubeconfig` |

## Package registry presets

| Preset | Host | Injection | Allow | Deny |
|---|---|---|---|---|
| `npm` | `registry.npmjs.org` | `bearer` | `GET` `/**`; `POST` `/-/npm/v1/security/advisories/bulk`, `/-/npm/v1/security/audits/quick`, `/-/stage/package/*`, `/-/stage/package/*/*`; ask, with a package as one segment or two, on `PUT` a package (publish, deprecate), `PUT` `DELETE` its `-rev/*` and `DELETE` its tarball's `-rev/*` (unpublish, maintainers), and under `/-/package/*/` on `PUT` `DELETE` `dist-tags/*`, `POST` `access`, `POST` `trust`, `DELETE` `trust/*` and writes to `collaborators/**` | `/-/npm/v1/tokens/**`, `/-/npm/v1/oidc/**`, `/-/org/**`, `/-/team/**`, `/-/user/**`; `POST` `PUT` `PATCH` `DELETE` `/-/npm/v1/user/**`; `POST` `PUT` `/-/v1/login` |
| `pypi` | `upload.pypi.org` | `basic` `__token__` | ask on `POST` `/legacy` | none |
| `testpypi` | `test.pypi.org` | `basic` `__token__` | `POST` `/legacy` | `/_/oidc/**` |
| `crates-io` | `crates.io` | `header` `Authorization` | `/api/v1/` + `GET` `crates/**`, `users/**`, `summary`; ask on `PUT` `crates/new`, `DELETE` `crates/*/*/yank`, `PUT` `crates/*/*/unyank` | `/api/v1/` + `PUT` `DELETE` `crates/*/owners`; `me/tokens/**`, `trusted_publishing/**` |

Every rule takes any method unless the table says otherwise; a `WEBSOCKET`
rule names a socket route, whose socket protocol mints nothing
(`docs/design/websocket.md` §9). Each deny rule
covers a route that returns a credential, mints a token usable without the
proxy process, grants another account access, or manages keys, members, billing or the
organization. A route that mints a client secret for a short, bounded time
stays allowed: under the lifetime cap where the request names the lifetime
(OpenAI's and xAI's `client_secrets`, ElevenLabs' `convai/realtime/client_secrets`),
or with a mint note where the provider fixes it at 15 minutes (ElevenLabs'
signed URL and single-use token). OpenAI's WebRTC calls,
`POST /v1/realtime/calls` and `POST /v1/live/sessions`, stay allowed with a
mint note of kind `call`, while the SIP call check refuses a session over SIP;
SIP's call routes stay denied. `GET /v1/presets` serves each preset's mint
notes as `mint_notes`; its deny notes, which the vault page never reads,
are not served (`docs/design/websocket.md` §7, §8). Hetzner Cloud's also cover the server actions that copy a disk,
and Tailscale's those that delete a device or expire its key, change what a
device may reach, or send the tailnet's events out. Vultr's deny sub-users,
API keys, organizations, IAM, OIDC, sub-accounts, key-minting and console
routes, and password-returning OS reinstalls with C536 deny notes, while its
ask rules gate destructive deletes, halts and restores through the generic
gate (C545). E2B's allow only the verified `ApiKeyAuth` management routes on
`api.e2b.app`, deny team API keys, project secrets (whose reads return
resolvable E2B secret placeholders), event webhooks, template visibility publishing
(`PATCH /templates/*` and `/v2/templates/*`), existing-sandbox network
replacement (`PUT /sandboxes/*/network`), and admin/cluster/node routes
with C536 deny notes, inspect `POST /sandboxes` and `POST /v2/sandboxes`
fail-closed (`internal/e2b`) to refuse `iam`, `network.rules` and
`network.egressProxy` while allowing ordinary sandbox creation, and ask
through the generic gate on `DELETE` of
sandboxes, templates, template tags and volumes (C-e2b-preset); per-sandbox
`envd` traffic on `sandbox.e2b.app` and `<port>-<id>.e2b.app` is
blind-tunneled with its own `X-Access-Token`, and
`/volumecontent/{volumeID}/(path|dir|file)` with query `path` passes
uncredentialed with its volume token through `internal/passroute`. DeepInfra's also cover the
SSH keys installed on its hosted agents, each of which holds a DeepInfra key
of its own. Mistral's rules on `console.mistral.ai` and `chat.mistral.ai` name
only the routes Mistral Vibe sends the key to there. `claude-code` holds the
token `claude setup-token` makes, which Claude Code sends as its bearer from
`CLAUDE_CODE_OAUTH_TOKEN`: its rules name only the Messages API routes Claude
Code sends inference to, and deny `/api/oauth/**`, where a subscription
token reads the account and mints an API key. The provider doc for each
is linked in `internal/presets/llm.go` and `internal/presets/services.go`.
"None" means neither the API reference nor the SDK names such a route under the
allowed paths. The LLM
presets have no gate (D144, D156, C4). Of the service presets
`cloudflare` has one, the gate `cloudflare`, so its deny rules are the floor:
the routes the gate locks or denies, while it decides reads and removals
(C355, `docs/design/cloudflare.md` §7.2). `cloudflare-r2` carries the same
gate (§7.8 there). Both Railway presets carry the gate
`railway`, and their floor is their two allow rules: Railway's GraphQL API
carries reads, secret reads, deploys and credential mints on one path, so no
deny rule tells them apart, and the gate decides inside both, while the
WebSocket subscriptions, `/graphql/internal` and the login flow have no
allow rule (`docs/design/railway.md` §6, §7.1). A machine token may hold
several Railway credentials, each under placeholder names of its own, since
the placeholder a request carries picks one; Railway's two presets are told
apart by their injection (`presets.Naming`). The preset `fly`
carries the gate `fly`; its floor is the routes that answer a credential,
logins, an app's deploy token, a Machine's OIDC and KMS tokens and a Managed
Postgres user's password, while GraphQL's mints sit behind one path the gate
alone tells apart (`docs/design/fly.md` §5.2). The preset `hetzner-cloud`
carries the gate `hetzner`; its floor is the server actions that reset
passwords, open consoles, copy disks or enable rescue/rebuild/backups, while
the gate asks on server creates (`POST /v1/servers`), resolves server names
through read-through fetch (`GET /v1/servers/*`), and asks on server deletes
and renames. The presets `slack`, a bot token, and `slack-user`, a user
token, carry the gate `slack`; their floor is the Web API methods that answer
a token, an app's secrets or a WebSocket address, and those that manage the
organization. They share every rule and injection, so a credential's
placeholder, `xoxb-scro-…` or `xoxp-scro-…`, tells which preset it is of
(`presets.Of`), and a credential stores only a token of that kind, of an app
with token rotation off (`slack.CheckToken`). `www.slack.com`,
`api.slack.com`, a workspace's own host and `hooks.slack.com` are in neither
preset. The preset `ss-broker` carries the gate `ssbroker`
(C-session-syncer-broker). Each broker runs on a host of its own, so the
person names that host when they store the key, and the gate of the credential,
not its host, tells that a request needs the gate. A credential with this gate
names one host, covers only `/v1/admin/` and sends a bearer token
(`checkSSBroker`).

The preset `polar` carries the gate `polar` (C-polar-gate), which reads each
write's body and looks up the order, subscription or customer it changes. The
preset names each write the gate classifies; a route that no allow or deny
rule names is refused. `polar-sandbox` has no gate and no ask or deny rule
(C-polar-preset).

Clients that do not go through the proxy process (D165, D166): `xai_sdk`, which
pydantic-ai's `XaiProvider` uses, speaks gRPC over HTTP/2 and ignores an
`https://` proxy URL, so it reaches xAI directly with the placeholder and
fails; the `xai` preset serves the OpenAI and Anthropic SDKs pointed at
`https://api.x.ai/v1`. The pinecone SDK reads no proxy from the environment;
the agent passes `Pinecone(proxy_url=os.environ["HTTPS_PROXY"],
ssl_ca_certs=os.environ["SSL_CERT_FILE"])`. On Node.js 22.19+, the E2B JS SDK
(`e2b`) builds an `undici.Agent` that ignores `HTTPS_PROXY` and
`NODE_USE_ENV_PROXY=1` unless the caller passes
`proxy: process.env.HTTPS_PROXY`; `@e2b/cli` passes no `proxy` option and its
shebang runs under Node unless forced, so `scro setup e2b` installs a managed
`e2b` shim on `PATH` that resolves the real installed CLI's JavaScript entry
point and runs it under Bun through `scro run` (requiring Bun, with no direct
fallback), where `e2b` uses `globalThis.fetch` and honors `HTTPS_PROXY`, as
the Python SDK (`pyqwest`) also does (C-e2b-preset). Pinecone's data plane is one host
per index (`{index}-{project}.svc.{environment}.pinecone.io`); the allowlist
has no wildcard hosts, so the `pinecone` preset holds the control plane,
inference and Assistant control, and the person adds each index host to the
credential with Edit secret, with an `Api-Key` injection.

Z.ai binds a key's billing to its type, not the endpoint, so each Z.ai preset
holds the routes its tools send that key to: `zai` a standard key's,
`zai-coding-plan` the Coding Plan's, plus `/api/paas/v4`, where Z.ai's Vision
MCP sends a plan key. A token that holds both picks by the request's
placeholder there (C94). ElevenLabs' residency hosts belong to separate
accounts. Its socket routes take the key in `xi-api-key` only: a key in the
first `stream-input` message stays a placeholder upstream. Cloudflare's token deny rules
name methods so that `GET /user/tokens/verify`, which `wrangler whoami`
calls, stays open; the global API key, `CLOUDFLARE_API_KEY`, has no preset
(C99).

Hetzner Cloud's `POST /v1/servers` returns `root_password` when the request
names no SSH key, and a server created from an existing snapshot or backup
copies that disk. No proxy route rule tells either from a plain create, so
the `hetzner` gate asks on `POST /v1/servers` and shows the image and SSH
keys on the approval screen (pre-upgrade credentials without the `hetzner`
gate still skip the gate until upgraded). A Tailscale API access token holds every permission of its
user, so the `tailscale` deny rules are its only limit. They include
`POST /tailnet/*/keys`, which mints auth keys and trust credentials, and
`POST /tailnet/*/acl`, which replaces the policy file. A credential that needs
one drops that deny rule with Edit rules (C205).

The `.env` import refuses `XAI_MANAGEMENT_KEY`: the xAI Management API creates
and rotates API keys and manages billing. It refuses `CLOUDFLARE_API_KEY`, the
global API key, which holds every permission of its user, and takes a name
ending `_ACCOUNT_ID` for a local setting. A preset may carry `host_env`,
environment variable names, first one wins, whose base URL the SDK sends to:
`pydantic-ai-gateway` has `PYDANTIC_AI_GATEWAY_BASE_URL` and `PAIG_BASE_URL`,
`typesafe` `TYPESAFE_BASE_URL`, `orcarouter` `ORCAROUTER_BASE_URL`. When the file sets one to an `https` URL whose host is a DNS name on port 443,
the import puts that one host in place of the preset's hosts in the allow
rules, deny rules and injection, shows it on the key's row, marks a host the
preset does not name, and offers the preset's hosts instead; the name itself is
a local setting. The proxy process never reads `host_env`; `credential.put_many`
checks the rehosted rules like any other (D168). A key name with a suffix,
`{name}_{SUFFIX}` for a key name the import maps, maps to the same preset and
reads the base URL names with the same suffix:
`PYDANTIC_AI_GATEWAY_API_KEY_STAGING` reads
`PYDANTIC_AI_GATEWAY_BASE_URL_STAGING`. With no base URL set, a Pydantic AI
Gateway key goes to the host its region names, as pydantic-ai's
`_infer_base_url` reads it: `pylf_v{n}_staging…_` to `gateway.pydantic.info`,
`pylf_v{n}_{region}_` to `gateway-{region}.pydantic.dev`
(`assets/dotenv.js` `gatewayKeyHost`).

The preset `aws` (`internal/presets/aws.go`, `design/aws-proxy.md` §6) holds
host templates: hosts with a host param as a whole label, `{r}` for a region
and `{b}` for a bucket name, whose patterns `host_params` serves
(`sigv4.RegionPattern`, `sigv4.BucketPattern`). The vault page fills them in
(`assets/dotenv.js` `fillPreset`, as `presets.Preset.Fill`, pinned by
`testdata/host_templates.json`): per region, Bedrock runtime and control
plane, STS, Secrets Manager, SSM, EC2, Service Quotas and S3, IAM once, S3's global hosts only
with `us-east-1`, and per bucket its virtual-hosted host. `credential.put`
sees only real hosts. It allows `* /**` on the Bedrock and S3 hosts and
`POST /` on IAM, STS, Secrets Manager, SSM, EC2 and Service Quotas, and denies
`* /model/*/invoke-with-bidirectional-stream` on the runtime host, whose
events are signed one by one. Every host signs with `sigv4` and carries the
AWS gate, and its secret is the key pair `{access key id}:{secret access key}`, which
the form takes as two fields, and the `.env` import and the intake join from
one source. Its setup lines are `AWS_CA_BUNDLE="$SSL_CERT_FILE"`,
`AWS_DEFAULT_REGION={r}`, `AWS_REGION={r}`,
`AWS_REQUEST_CHECKSUM_CALCULATION=when_required` and
`AWS_STS_REGIONAL_ENDPOINTS=regional` (`design/aws-proxy.md` §7). A setup
line may hold `{r}`: it is filled when the credential's
hosts name one region and left out with several. `presets.Naming` names the
preset `aws` for every host of the sigv4 host table. S3 path style comes from
`scro setup aws` on the machine, not a setup line (`docs/deploy.md`,
"Running the preset `aws`").

The preset `cloudflare-r2` (`internal/presets/cloudflarer2.go`) holds host
templates too: `{a}`, a Cloudflare account ID, in its three S3 hosts. Its setup
lines are `AWS_CA_BUNDLE="$SSL_CERT_FILE"`,
`AWS_REQUEST_CHECKSUM_CALCULATION=when_required` and `R2_ACCOUNT_ID={a}`.

The Hugging Face hub is read-only (D137, D157). A download of a Xet or LFS file
answers `302` to a URL signed for that file on a CDN host; the client follows
it through a blind tunnel. `huggingface_hub` with `hf_xet` first asks for a Xet
read token, which the preset denies, so the machine sets
`HF_HUB_DISABLE_XET=1`. `InferenceClient` sends to the router only a token that
starts with `hf_`, so the `HF_TOKEN` placeholder starts with `hf_`.

Every preset also carries `env`, the environment variable names its CLI or SDK
reads the key from, which a credential from it starts with as placeholder
names (D160): `github` `GH_TOKEN`, `aws` `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY`, `openai` `OPENAI_API_KEY`, `anthropic`
`ANTHROPIC_API_KEY`, `claude-code` `CLAUDE_CODE_OAUTH_TOKEN` (Claude Code),
`google-workspace` `GOG_ACCESS_TOKEN` (gog) and `GOOGLE_WORKSPACE_CLI_TOKEN`
(gws), `gemini` `GEMINI_API_KEY` and `GOOGLE_API_KEY`
(google-genai reads either and prefers `GOOGLE_API_KEY`), `groq`
`GROQ_API_KEY`, `mistral` `MISTRAL_API_KEY`, `cohere` `COHERE_API_KEY` (cohere
SDK) and `CO_API_KEY` (pydantic-ai), `openrouter` `OPENROUTER_API_KEY`,
`huggingface` `HF_TOKEN` and `HUGGING_FACE_HUB_TOKEN`, `deepseek`
`DEEPSEEK_API_KEY`, `cerebras` `CEREBRAS_API_KEY`, `fireworks`
`FIREWORKS_API_KEY`, `together` `TOGETHER_API_KEY`, `deepinfra`
`DEEPINFRA_API_KEY` (DeepInfra's docs and SDKs, LiteLLM) and
`DEEPINFRA_API_TOKEN` (langchain-deepinfra), `moonshotai`
`MOONSHOTAI_API_KEY` (pydantic-ai) and `MOONSHOT_API_KEY` (Moonshot's docs),
`xai` `XAI_API_KEY`, `zai` `ZAI_API_KEY`, `zai-coding-plan`
`ZAI_CODING_PLAN_API_KEY` (Goose), `minimax` `MINIMAX_API_KEY`, `typesafe`
`TYPESAFE_API_KEY`,
`pydantic-ai-gateway` `PYDANTIC_AI_GATEWAY_API_KEY`, `refuseless`
`REFUSELESS_API_KEY`, `orcarouter` `ORCAROUTER_API_KEY`, `meta` `META_API_KEY`,
`google-search-console` `GOOGLE_SEARCH_CONSOLE_ACCESS_TOKEN`, `fishaudio` `FISH_API_KEY`,
`scaleway` `SCW_SECRET_KEY`, `logfire`
`LOGFIRE_TOKEN`, `logfire-read` `LOGFIRE_READ_TOKEN` (logfire-mcp), `tavily`
`TAVILY_API_KEY`, `tinify` `TINIFY_KEY` (its README; the SDK reads none),
`pinecone` `PINECONE_API_KEY`, `elevenlabs` `ELEVENLABS_API_KEY`,
`cloudflare` `CF_API_TOKEN` and `CLOUDFLARE_API_TOKEN` (wrangler),
`cloudflare-r2` `R2_ACCESS_KEY_ID` and `R2_SECRET_ACCESS_KEY`, apart from the
AWS CLI's names so that an AWS credential keeps those,
`hetzner-cloud` `HCLOUD_TOKEN` (hcloud), `tailscale` `TS_API_KEY`,
`azure` `AZURE_CLIENT_SECRET` (azure-identity; `scro setup azure` logs `az`
in with it), `railway` `RAILWAY_API_TOKEN` and `railway-project` `RAILWAY_TOKEN` (the
Railway CLI), `fly` `FLY_ACCESS_TOKEN` and `FLY_API_TOKEN` (flyctl), `slack`
`SLACK_BOT_TOKEN` (Bolt), `slack-user` `SLACK_USER_TOKEN`, `ss-broker`
`SS_BROKER_ADMIN_TOKEN`, `vultr`
`VULTR_API_KEY` (vultr-cli and terraform-provider-vultr), `e2b` `E2B_API_KEY`
(E2B CLI and JS/Python SDKs), `npm` `NODE_AUTH_TOKEN` (`actions/setup-node`),
`NPM_CONFIG_TOKEN` (`bun publish`) and `NPM_TOKEN` (npm's docs), each of which
npm and pnpm read only through a line in `.npmrc`, `pypi` and `testpypi`
`TWINE_PASSWORD` (twine) and `UV_PUBLISH_TOKEN` (uv), and `crates-io`
`CARGO_REGISTRY_TOKEN` (Cargo). A preset may also carry `placeholder`, the value its
placeholder names get, and `setup`, its own setup lines (D163): GitHub's
`setup` is the three git lines; Hugging Face's is `HF_HUB_DISABLE_XET=1` and
its placeholder `hf_scro`; `pypi`'s and `testpypi`'s are
`TWINE_USERNAME=__token__`; `claude-code`'s placeholder is
`sk-ant-oat01-scro`, in the setup token's shape; `e2b`'s placeholder is
`e2b_scro`, preserving the `e2b_` prefix; `slack`'s is `xoxb-scro` and
`slack-user`'s `xoxp-scro`, each in its token's shape; both Railway presets' are `RAILWAY_NO_TELEMETRY=1`,
since the CLI sends each error it printed, scro's messages with their
approval URLs among them, to Railway's analytics, and
`RAILWAY_HTTP_TIMEOUT=300`, since its 90 s per request must cover a
tarball's upload, the gate's hold and the upload to Railway; `fly`'s are
`FLY_SEND_METRICS=0`, since flyctl posts usage metrics with the token to a
host no credential names, and `FLY_NO_UPDATE_CHECK=1`. The gateway's placeholder is
`pylf_v1_us_scro`: with no base URL set, pydantic-ai infers one from
the region in the key and raises for a key with none, so it routes to the US
host. The vault page gives a credential whose hosts are one region's gateway
host `pylf_v1_{region}_scro` instead, so pydantic-ai infers that host
(`gatewayPlaceholder`); a credential on both preset hosts, and an EU Logfire
project, set `PYDANTIC_AI_GATEWAY_BASE_URL` or `LOGFIRE_BASE_URL` on the
machine.

## Network guard

- A blind tunnel dials only public unicast addresses. Loopback, private,
  link-local, CGNAT, multicast and unspecified addresses are refused. It counts
  as non-public the addresses in public space that Azure and IBM Cloud answer
  only inside their own clouds.
- The guard resolves the name once and dials the address it checked. A DNS answer
  cannot change between the check and the dial.
- A credentialed host is dialed wherever it resolves. A passkey-signed allowlist
  named it, so a private GitHub Enterprise host works. With
  `SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS=1` it does not: any name with a
  non-public local address is refused.
- With `SCRO_PROXY_UPSTREAM_PROXY_REMOTE_DNS=1`, a name local DNS cannot answer
  goes to the corporate upstream proxy as a hostname `CONNECT` (`proxy.RemoteDNS`,
  `deploy.md` "Let the corporate proxy resolve names"). The guard cannot check
  the address the upstream proxy picks. Off by default.
- The proxy never tunnels to its own listeners or to the gate process. It
  reaches the gate process only through the agent host (see Agent identity).
- A blind tunnel never reaches a self address (`SCRO_PROXY_SELF_ADDRS`) or an
  interface address, on any port (D57, D100). Behind NAT the VM's public address
  is not an interface address, so the person names it. `serve` warns at start
  when `SCRO_PROXY_SELF_ADDRS` is empty. The vault origin host is not resolved: behind
  a CDN its addresses are the CDN's, not the VM's.
- Each machine token has a per-caller rate limit on blind-tunnel `CONNECT`
  attempts (`DefaultTunnelRatePerMin` = 120/min sustained, `DefaultTunnelBurst`
  = 40 burst, enforced while the vault is locked too) that returns
  `429 Too Many Requests` with `Retry-After` before any DNS lookup
  (C-blind-tunnel-connect-limit). Persistent machine tokens and their forwarder
  sessions and subsessions key on token ID (`tok:<token_id>`); ephemeral tokens
  minted via JWT exchange key on verified `InstanceID` (`eph:<instance_id>`,
  falling back to `eph-trust:<trust_id>` or `tok:<token_id>`), so re-exchanging
  a JWT does not reset the budget. Wildcard unnamed Azure Key Vault hosts
  (`*.vault.azure.net` not named by any credential the token may use) and
  pending MCP OAuth enrollment hosts share this budget; named credentialed
  hosts, the agent host, and `pg.scro.agent` do not. Any pre-dial blind-tunnel
  host check (`Config.CheckTunnelHost`) also runs before TLS termination or DNS
  resolution on blind tunnels and unnamed Azure Key Vault hosts, so refused
  hostnames emit zero DNS queries.

## Vault

States and transitions (`internal/vault`):

```
uninitialized ──setup──▶ locked ──unlock(duration)──▶ unlocked ◀─┐
                           ▲                              │      │
                           │                              ├──────┘ extend(duration)
                           └──────────────────────────────┘
                       expiry | lock | local lock | error lock
```

- `setup` stores the first passkey, its PRF salt, the wrapped vault key, and the
  vault check. The browser generates the vault key. The proxy process never sees the key
  at setup.
- `unlock` verifies an assertion whose challenge names `vault.unlock` and the
  duration. The request carries the vault key, which the browser unwrapped with
  the PRF output of that same assertion. The proxy process accepts the key only if it
  opens the vault check.
- In `unlocked` the vault key lives in memory. Expiry or `lock` overwrites it with
  zeros and drops it. A process restart starts in `locked`.
- `extend` verifies an assertion whose challenge names `vault.extend` and the
  duration, from a passkey that unlocks, and sets the window's end to now plus
  the duration; the key stays in memory, so requests in flight go on. A window
  whose end has passed has locked and is not extended. Offers and intakes keep
  their own ends.
- `duration_s` of `vault.unlock` and `vault.extend` is capped by
  `SCRO_PROXY_MAX_WINDOW` (default 7 days); the vault page starts both at 24 h.
- `scro-proxy lock` on the VM sends `SIGUSR1` to `serve`, found through
  `scro-proxy.pid` in the data directory, only when `/proc/{pid}/cmdline`
  names `scro-proxy serve`; without `/proc` it refuses (D102). `serve`
  handles `SIGUSR1` before it writes the pid file. `serve` calls the admin handler's
  local lock, which takes the admin mutation lock, locks with no assertion and
  appends a `vault.lock` record with no passkey id (the vault locks even when
  the append fails); a vault that is not unlocked is left alone. A local lock
  that arrives during an admin unlock applies after it. The admin API lock
  still needs an assertion.
- `error lock` is the proxy process's own lock after a failed write: an audit
  append (D52), or the state commit after an unlock.
- The vault keeps when it entered its state and what locked it: the process
  start, a planned upgrade (`upgrade`, with `upgrade_version` from
  `planned-restart.json`), `setup`, a passkey's `lock`, the local lock, the
  window's end, or an error lock. An extend changes neither. Both `GET /v1/status`
  and the vault state read serve them (`docs/seam.md` §7).
- Every transition not listed is rejected.
- Credential, token and passkey records carry a record MAC under a key derived
  from the vault key (`docs/formats.md`). A credential whose MAC fails is never
  opened. A token whose MAC fails is rejected while unlocked; while locked a
  token reaches only blind tunnels and own logins (step 4).
- `state.json` carries `state_seq`, one more on every write but the append to
  `signed_while_locked` (C-cancel-while-locked), and a state MAC
  over it, the vault check and every record MAC (`docs/formats.md`, "State
  MAC"). Unlock checks every record MAC and the state MAC with the vault key
  from the request before the window opens; a failure refuses the unlock. While
  unlocked, every admin action checks them again before it applies. The proxy
  and fetch listener read the in-memory state, which only start-up (then
  locked) and admin writes change, so the unlock check covers it. While
  locked, `signed_while_locked` takes a removed passkey that approves only
  off the passkey read; the unlock verifies each entry again.
- A whole older `state.json` is consistent under the vault key, so the proxy process
  cannot tell it from the current one. `GET /v1/status` reports `state_seq`; the
  vault page remembers the highest it saw and warns on a decrease (D82).

## Passkeys and challenges

- Every admin mutation but `POST /v1/blocks` (see "Blocks") needs a fresh
  assertion from a registered passkey. The
  challenge is derived from the canonical action and a single-use nonce
  (`docs/formats.md`). An assertion for one action cannot authorize another.
- The vault page shows the action before the person taps.
- Nonces are stateless (`docs/formats.md`): issuing one stores nothing, so no
  flood of challenges blocks another request. A nonce is recorded as used only
  after the assertion over it verifies, so the used set grows only with real
  taps.
- On a self-hosted vault, the first passkey needs the setup code: 128 bits, logged at start while the
  vault is `uninitialized`, valid 15 minutes, then a new code is logged at the
  next status read or setup attempt. Wrong attempts do not replace it. Whoever
  reaches the vault page first cannot take the vault.
- While unlocked, a signer whose passkey record MAC fails is refused. While
  locked no record can be checked, so only `vault.unlock` (which brings the
  vault key and checks every record before opening), `vault.lock`,
  `vault.read`, `security.cancel` and the `passkey.remove` of a passkey that
  approves only are accepted; every other action needs an unlocked vault
  (D76). A `vault.read` from an unverified record reads only what a
  `state.json` writer reads already (C302). A cancel or removal signed while
  locked waits in `state.json` with its signed action and assertion. Once
  the unlock verified every record, it verifies each assertion again against
  the signer's record and applies the action before any other admin change
  (C-cancel-while-locked). At start the proxy process drops each such entry
  whose assertion does not verify against the record `state.json` holds. A
  passkey removed while locked signs and approves nothing from then on, and
  its read cookie reads nothing.
- Each passkey has a kind (C2). One with a PRF salt and a wrapped vault key
  `unlocks`; one with neither `approves only`, which needs no PRF extension.
  A passkey that approves only signs every action but `vault.unlock`,
  `vault.extend`, `passkey.add`, `passkey.remove`, `ca.replace` and the kinds that widen
  what an agent can do with the stored credentials: `token.mint`,
  `token.renew`, `token.replace`, `token.set_credentials` that adds a
  credential, `credential.set_tokens` that gives one, `token.set_cidrs`,
  `credential.put`, `credential.put_many`, `credential.add`, `credential.add_many`,
  `credential.replace`, `credential.set_rules`, `jwt_trust.put`,
  `jwt_trust.remove` (C275) and `block.lift`. These get `403 approves_only` once its
  assertion verifies, and the vault page offers only the passkeys that unlock
  for their taps. While locked its record is unverified; a record changed
  to look like one that unlocks fails the unlock's record MAC check. The
  first passkey, from `vault.setup`, unlocks.
- `vault.setup` and `passkey.add` carry a registration and a proof-of-possession
  assertion by the new passkey over the action's challenge. A registration with
  attestation `none` signs nothing, so the assertion is the proof. The
  registration's own challenge is the page's choice (`docs/formats.md`).
- Each passkey record keeps `backup_eligible`, the BE flag of its
  registration, which its possession assertion must repeat (C280):
  `true` for a passkey that can sync, `false` for one on this device only.
  An assertion whose BE differs gets `403 backup_eligibility`, and any
  authenticator data with BS set and BE clear is refused (WebAuthn L3 §6.1.3,
  §7.1 step 17). A record stored before has none and skips the comparison.
  The passkeys view labels each passkey "can sync" or "this device only", and
  warns when every passkey that unlocks can sync.
- `SCRO_PROXY_VAULT_ORIGIN` is `https`, and the RP ID is exactly its host. The vault
  host serves nothing else: any page on the same RP ID could request assertions.
- Adding a passkey happens in one page session on the approver device. The page
  creates the new passkey, evaluates its PRF, re-wraps the vault key under it,
  then asserts with an existing passkey over a `passkey.add` action that names
  the new public key, PRF salt and wrapped vault key. For a passkey that
  approves only it skips the vault key: create, possession, and the assertion
  of a passkey that unlocks, over an action without PRF salt and wrapped vault
  key. The proxy process stores nothing until that one request arrives.
- Removing the last passkey is rejected, and so is removing the last passkey
  that unlocks (`409 last_unlocks_passkey`): the vault would never open again.
- The security delay (C289, `docs/formats.md`, "Security changes"). An add
  applies at once while its signer is the only passkey that unlocks, and a
  remove when a passkey removes itself or one that unlocks removes one that
  approves only. Other adds and removals are pending changes in
  `state.json`: the passkey it adds signs nothing, the one it removes still
  signs, any passkey on the list may cancel it (`security.cancel`), even
  while the vault is locked (C-cancel-while-locked), and after
  24 h its signer finishes it (`security.finish`) within 7 days, after every
  check of its kind again. So a thief with one passkey that unlocks evicts
  nobody before the person's other devices are told and can cancel. One
  pending change per signer, none for 24 h after a cancel, and a signer that
  leaves the list takes its change with it. `GET /v1/status` and the vault
  state read list the changes that wait; the vault page shows each in a
  banner with Cancel, signed by any passkey, and Finish, offered to the
  signer's passkey only. Until an add finishes, the page shows the name of
  the passkey it adds only as text scro did not check, and the gate's
  notices leave that name out.
- Turning the recovery role on or off requires a passkey that unlocks, a
  24 h delay and a finish challenge issued at or after the end of the delay.
  Enrollment requires a PRF passkey with signed `backup_eligible: false`.
  An enrolled passkey keeps ordinary authority. A role change preserves the
  passkey's pending changes, offers and cancellation cooldown. Any passkey
  on the list can cancel a waiting role change, including while locked.
- The test-only locked recovery check uses a fresh WebAuthn challenge for
  the exact vault, enrollment attempt and installation. It compares the
  live state MAC with a trusted current-state witness, then uses a transient
  vault key to verify the vault check and the record and state MACs. It
  verifies the assertion against a current recovery passkey whose role was
  active before the attempt. The check clears the candidate key, sets no
  cookie and opens no window. Enrollment must supply the witness from a
  freshness fence outside the restorable vault state and hold authorization
  and enrollment in the same mutation order. Locked enrollment remains
  unavailable pending that integration.
- A passkey offer adds a passkey from the device that holds its key. The scro
  app's offer carries its unwrap key and adds a passkey that unlocks
  (`docs/design/native-app.md` §3.5), on every proxy process. An offer
  without one, from a machine such as the canary box, adds a passkey that
  approves only with one tap (`docs/design/ui-merge.md` §8), only with
  `SCRO_PROXY_PASSKEY_OFFERS=on`, never in production.
  The proxy process keeps one offer, in memory only, as a state type with a
  transition function (`internal/admin` `offerTransition`):

  ```
  pending ──possess──▶ possessed ──add──▶ added
     │                     │
     └────── close ────────┴──▶ closed
  ```

  `POST /v1/passkey-offers` checks the registration as `passkey.add` does and
  opens the offer, only while unlocked and while no other offer is open
  (`409 offer_open`): a new offer never replaces an open one. The offered
  passkey's assertion over the offer
  challenge (`docs/formats.md`, "Passkey offers") makes it possessed; one that
  does not verify closes it. A `passkey.add` that names a possessed offer, by
  a passkey that unlocks over the action's own challenge, adds the offer's
  passkey, as one that unlocks when the action carries the offer's unwrap key
  and the sealed vault key, else as one that approves only; the offer is
  added on commit. The
  offer closes 10 minutes after it opened, when the vault locks or its
  window expires (an offer lives in the window it opened in, so the next
  unlock closes it too), and on restart. Native possession stores its scoped
  binding under the state MAC. Immediate admission, delayed changes and
  terminal receipts update that binding in the same durable state update.
  The offer routes log no key, offer id or challenge. The
  vault page's dismiss hides an offer on that page only.
- The admin handler keeps the passkey list as last verified under the vault
  key: unset at start and after `vault.setup`, set by every committed change
  (the first unlock included), each of which follows the check of every
  record MAC and the state MAC. The passkey read serves it (`docs/seam.md`
  §4): while locked the last verified list, without a passkey removed while
  locked, before the first unlock `503`.

## Intake

`scro key import` on the machine carries credentials to the vault page,
sealed to a key the page made (`docs/intake.md`, C6). `internal/intake` `Box`
holds the one intake, in memory only: a state type with a transition function
(`Transition`) that refuses every move not drawn here.

```
— ──intake.open──▶ open ──upload──▶ uploaded ──seal──▶ sealed
                    │                  │                 │
                    └─── 10 min, intake.cancel, five wrong codes, lock ──▶ closed
```

- `intake.open` and `intake.cancel` are changes: an assertion over their own
  challenge, by either passkey kind, on an unlocked vault. Neither writes an
  audit record or anything of the intake to `state.json`; the commit stores
  the signer's sign count and `state_seq` only. `intake.open` takes the
  page's public key, an uncompressed P-256 point the box checks is on the
  curve, and answers `{intake_id, code, expires_at}`: 16 random bytes, 10
  characters of Crockford base32 (5 bits of a random byte each), 10 minutes.
  A second one while an intake is not closed → `409 intake_open`.
- The intake closes 10 minutes after it opened, at `intake.cancel`, at the
  fifth wrong code in all, when the vault locks (the admin lock, the local
  lock, the window's end: the box asks the vault at every access, and each
  unlock closes an intake from before it), and at a restart. Closing drops
  the upload and the seal.
- The agent host serves `POST /v1/intake/key`, `/upload` and `/result` itself,
  after the machine token and the unlocked vault every agent host request
  needs (D58), and forwards nothing under `/v1/intake/`. A query string, even
  a bare `?` → `400 bad_request`; another path under the prefix → `404
  not_found`; another method → `405 method_not_allowed`. A body is strict
  JSON with exactly the route's members (`intake.DecodeStrict`, the
  canonical-action parser's rules) → else `400`, and at most 1 KiB, 96 KiB
  for an upload → else `413 too_large`. The code is compared in Crockford's
  canonical form in constant time; a wrong one, of any route, and the code of
  a closed intake → `404 not_found`, counted toward the five while an intake
  is open. `upload` checks that `enc` is a P-256 point and the ciphertext 17
  bytes to 64 KiB (`400` otherwise, counting no code), takes the first upload
  with the token's machine name and agent addr (`202 {}`), and answers a second
  `409 already_uploaded`. `key` answers in every state but closed. `result`
  answers `{state, entries, setup}`, the last two `[]` unless sealed, and
  reading it changes nothing.
- `GET /v1/intakes/{intake_id}` on the vault listener serves `{state,
  agent_id, agent_addr, uploaded_at, enc, ciphertext}` with a read cookie,
  every member but `state` `null` before the upload; a closed or unknown id
  → `404 not_found`.
- The seal is a `credential.put_many` with `intake` (`docs/formats.md`). Its
  stateless refusals (a `credential_id` not in the items, an index twice or
  out of order, an `env_name` not in the item's `env`) come with the action's
  other checks, at the challenge; one naming an intake that is not uploaded
  → `409 intake_not_uploaded`, a closed or unknown one → `404 not_found`, at
  the challenge and again under the mutation lock. A host that carries a gate
  stays refused (D134), but a new credential with gate `aws` (C31). After the
  commit the box moves the intake to
  `sealed` with, per entry, its credential, `env_name` and a placeholder: the
  credential's own placeholder when it has one in D163's shape (C93), else
  that of the first preset naming the credential that sets one
  (`presets.Naming`: a preset names a credential whose hosts it names and,
  when it has no gate, that injects as it does there, so `anthropic` and
  `claude-code` on one host stay apart), and
  the setup lines: each such preset's `setup` lines once, a host param in
  one filled with the one value the sealed credentials' hosts give it and the
  line left out with several, then `export NAME=placeholder` per `env_name`,
  in D163's shapes, without a name the setup lines set themselves or a name
  no placeholder may take (C204). An intake that closed between the check and
  the commit stays closed: the credentials are stored and `scro key import`
  rewrites nothing.
- Without an agent host the vault listener has no intake: `intake.open`,
  `intake.cancel`, a `put_many` with `intake` and the read → `404
  intakes_off`.
- Nothing logs a code, a public key, an intake id, `enc` or a ciphertext. The
  box logs only why an intake closed; the request log shows the route.

## Keys from a machine

A key made on a computer reaches the vault sealed to a seal key
(`docs/formats.md`, "Seal key"), and one tap stores it
(`docs/design/key-onboarding.md`, C221). `internal/keybox` `Box` holds the
credential offers and credential requests in memory only.

```
— ──send──▶ waiting ──credential.add / add_many / replace──▶ stored
               │ └──reject (a batch offer)──▶ rejected
               │                          │
               └── 10 min after send, lock, restart ──▶ closed
```

- The agent host serves, after the machine token and the unlocked vault
  every agent host request needs (D58), the intake's rules applied (a query
  string → `400`, strict JSON bodies of at most 1 KiB, 32 KiB for an offer →
  else `400` or `413`, another method → `405`): `GET /v1/seal-key`
  (`{seal_key, seal_key_mlkem768_x25519}`, C219, C501); `GET /v1/setup-lines` (`{lines, credentials}`, the setup
  lines and `[{id, preset, label, env}]` of the token's credentials as
  stored, every line but `HTTPS_PROXY`); `GET /v1/token`
  (`{token, credentials}`, the calling token's metadata and each of its
  credentials in order — stored with preset, gate, group, label, placeholder
  names and value, hosts only, updated time, and in-memory last upstream
  status/time and last 401 time, or `status: "deleted"` when removed; never
  secrets, rules, paths or other tokens);
  `GET /v1/agents` (`{agents, vault_origin?}`, the stored tokens' machine names,
  sorted and unique, and `SCRO_PROXY_VAULT_ORIGIN` when set, for
  `scro key add --for` to check against and build mint requests, and
  `scro key add --wizard` to list, C543, C564);
  `POST /v1/credential-releases`, which older CLIs call, answers
  `409 approval_required` and changes nothing (C-key-release-approval);
  `POST /v1/credential-offers`,
  `POST /v1/credential-offers/check` and
  `POST /v1/credential-offers/result`.
  `POST /v1/credential-requests` takes `{preset, secret_page?, env?}` for a
  preset key, `{credential, env}` for a names request, `{credential, rules}`
  for a rules request (`scro key rules propose`),
  `{custom, env}` for a key of a service with no preset (`scro key request
  custom`), `{delete, reason}` for a delete request (`scro key delete`), or
  `{credentials?, release?}` for a credential change request naming stored
  credential ids to add, to remove or both (`403 action_off` when
  `SCRO_PROXY_TOKEN_SET_CREDENTIALS=off`, `409 not_used` when the token uses
  none of the names to release). A signed release stays in memory for 1 h so
  a later refusal names it. One open change request per token: an
  identical ask returns the existing id, a different one replaces it. Its
  `/result` returns `state: "decided"` with `credentials`, `matched`, and
  `agent_id` once applied. A person rejects a change, custom or delete request
  with `DELETE /v1/credential-requests/{id}` on the vault listener, which takes
  a reader and no assertion; the result then carries `rejected`, with
  the state `decided` for a change request and `rejected` for the others. With `env`, a preset request asks under those
  placeholder names in place of the preset's,
  which a token that has a key of the preset may ask too: answered once
  the token uses a credential of the preset whose names hold them, `409
  has_credential` when it already does, and `409 name_taken` when another
  credential of the token holds one of them. An offer answers an open
  request of its preset only with the request's names. A names request,
  `{credential, env}` in place of a preset, asks for new placeholder
  names of a credential the token uses: `404 unknown_credential` for one it
  does not use, `409 has_names` when it has them, `409 name_taken` as above;
  one open per token and credential, the latest ask naming the names;
  answered once the credential has exactly them. A rules request,
  `{credential, rules}` (`rules` holding optional `replace`, `allow`, `ask`,
  `deny`, `remove_allow`, `remove_ask`, `remove_deny`, and for `custom`
  credentials `hosts` and `inject`), asks for new route rules on a credential
  the token uses: `404 unknown_credential` for one it does not use, `409
  has_rules` when its rules already match, and `400 bad_request` when
  validation or `CheckSetRules` refuses it; one open per token and credential,
  the latest ask replacing its proposal; its `/result` returns `state:
  "answered"` with `credential_id` and `matched` once `credential.set_rules`
  commits or the credential's rules match while the token uses it. Every ask
  answers `{request_id, expires_at, url, title}`, `url` the vault page's
  `#request=` link (opening Edit placeholders for a names request and Edit
  rules prefilled with the proposed diff and widening warnings for a rules
  request), and `title` the preset's title, which `scro key request` prints,
  empty for a names, rules, change or delete request.
- An offer is `{offer_id, preset, label, folder, for, regions, allow,
  drop_deny, enc, ciphertext}`: 16 random bytes, a preset, a label and folder
  by the store's rules, the machine names it proposes, regions only for `aws`,
  which needs one, `gcp`, its Google Cloud locations, `azure`, its Key Vault
  names, and `ss-broker`, its one admin host, allow rules on the preset's hosts and the preset's deny
  rules it proposes to drop (`scro key add --allow` and `--drop-deny`), and
  the sealed key. A replace offer (`scro key replace <credential id>`)
  instead carries `{offer_id, preset, replaces,
  google_root?, azure_root?, enc, ciphertext}`, naming a stored credential id to rotate in
  place, and never claims an open credential request. An offer of `azure` carries
  `azure_root`, `{type, tenant_id, client_id}`: `type` is `client_secret` or
  `certificate`, and both ids are lowercase GUIDs, none a secret. The vault
  page shows them, and the tap stores the key only if it is that service
  principal's. A Custom offer (preset `custom`, C297) names no preset:
  it carries `hosts`, `deny`, `inject`, `env` and `fields` too, each absent when
  empty, and `admin.CheckCustomOffer` checks them by the credential form's
  rules (`400 bad_request`, "this custom key is refused: …"); `check` takes
  the same members without the key and answers `200 {}`, so `scro key add
  custom` refuses before it reads the key. A preset's offer may carry
  `env` alone, its own placeholder names in place of the preset's,
  checked by D150 and C204; `check` with `preset` takes those names
  (`400 bad_request`, "these placeholder names are refused: …"), so
  `scro key add PRESET --env` refuses before it reads the key too. Either add
  `check` may also carry `for`: when any named agent's token already holds one
  of the placeholder names (except where the gate picks between credentials,
  such as GitHub or AWS), `check` answers
  `409 name_taken` with `credential_id` so the CLI
  points the person to `scro key replace <id>` before reading a key. A `check`
  carrying `{replace}` verifies that the credential id is stored (`404
  not_found` otherwise) and answers `200 {id, preset, label, secret_kind}`
  (`aws`, `gcp`, `google-workspace`, `azure`, `fly`, `r2`, or `secret`). The box records the sender's machine name, token id and label
  and agent addr, and answers `201 {offer_id, code, for, expires_at,
  answers}`. At most 8 wait (`409 offers_full`); an id sent before → `409
  offer_exists`. A batch offer (`scro key add-batch`, C-batch-key-add) is
  `POST /v1/credential-offers/batch` with `{offer_id, values, credentials}`:
  `values` is 1 to 32 sealed keys, each `{enc, ciphertext}`; `credentials` is
  2 to 32 entries, each `value`, the index of the key it stores, and the
  members of a credential offer but the sealed key. Values are numbered by
  first use, and entries that share one have the same kind of key: `aws`
  shares only with `aws`, and `fly` only with `fly`. It takes a body of at
  most 640 KiB, no `gcp`, `google-workspace`, `google-search-console`, `azure` or `mcp`
  entry (`400 bad_request`, naming the entry), and answers `201 {offer_id,
  code, expires_at}`. `POST /v1/credential-offers/batch/check` takes
  `{credentials}` alone, at most 128 KiB, and answers `200 {}`, so the CLI refuses before it
  reads a key. A batch answers no credential request. Its `result` adds
  `credentials`, `[{credential_id, agents, env}]` in the entries' order once
  stored, and its `state` may be `rejected`. `result`, by the sending token only, answers `{state,
  credential_id, agents, env}`; a closed or unknown offer → `404`.
- The vault listener serves `GET /v1/credential-offers` (the waiting ones,
  to a browser with a read cookie, C302)
  and `GET /v1/credential-offers/{offer_id}` with a read cookie: everything but
  the sealed bytes, plus
  `sealed_sha256` and the key's length; a batch offer has `batch`, its entries
  as such offers, each with its `value`. `DELETE
  /v1/credential-offers/{offer_id}` with a read cookie rejects a batch offer
  that waits and wipes its sealed bytes (`404` for another offer). `seal_key` is in `GET /v1/status`
  while unlocked. `POST /v1/check-key` (with a read cookie, while unlocked)
  opens a waiting offer (filling `env` from the stored credential for a replace
  offer) or a key the vault page sealed to a seal key, runs
  the preset's read-only service check (`internal/keycheck`, never following
  redirects and never logging the secret or response body), and returns `ok`,
  `failed` or `not_checked` before the store tap; for a single-account
  Cloudflare key, it also reads the account's active Cloudflare policy state
  from the gate (`docs/seam.md`, "Cloudflare store-choice policy read") when
  available. For a batch offer it checks every entry and answers `{entries}`,
  one result per entry; the box keeps each, and `credential.add_many` reads
  them.
- `credential.add` (`docs/formats.md`) stores the credential and adds it to
  the tokens it names with one commit and one audit record; `credential.replace`
  rotates a stored credential's secret in place, keeping its id, rules,
  placeholder names, tokens and policies; either one naming an offer moves the
  offer to `stored` with its result. `credential.add_many` stores a batch
  offer's credentials with one commit and one audit record, or none of them.
- Every offer closes at a lock and at an unlock, since it lives in the window
  it was sent in, and at a restart. A closed offer's sealed bytes are wiped.
  Without an agent host, the reads and an action naming an offer → `404
  keys_off`; `credential.add` and `credential.replace` without `offer` still work.
- Nothing logs a sealed key, `enc`, an offer id or a code.

## Vault page

- Plain HTML, CSS and JavaScript modules embedded in `internal/admin/assets`;
  no build step, nothing from another origin. `assets/vault.js` holds the vault
  crypto, canonical action and challenge, `credential.put_many` included;
  `make test-js` runs it against `docs/testdata/vectors.json`.
  `assets/dotenv.js` holds the `.env` import's pure logic: the parser (grammar
  in D150), the mapper from environment variable names to presets, which
  sends GitHub names to the single-credential flow (D134), the join of an AWS
  key pair (`pairAws`), and the fill of a preset's host templates
  (`fillPreset`, `paramValues`, `fillSetup`), which `make test-js` checks
  against `docs/testdata/host_templates.json`. It keeps values as bytes for
  the page to zero, and no diagnostic carries a value. `make test-js` runs its
  tests too.
- `index.html` preloads every module `app.js` imports (`modulepreload`), so
  the browser fetches them beside `app.js`, not one round trip after it;
  `TestPagePreloadsEveryModule` fails when one is missing. The vault listener
  sends the page and its assets gzipped to a browser that takes gzip,
  compressed once at startup. They are the same bytes for everyone and hold
  no secret; API answers go out uncompressed (C235).
- The page shows one view at a time, named by the URL hash: `#vault` (unlock,
  lock, overview), `#proxy-ca` (Proxy CA replacement and CA command), `#credentials`, `#tokens` (machines), `#cloud-jobs`, `#passkeys`,
  `#audit`. Setup
  replaces them until the vault exists. A hand-off from the UI origin
  (`#approval=`, `#approvals=`, `#policy=`, `#unfreeze=`,
  `#signin=`) shows its
  gate ceremony alone, without the tabs (see "Gate ceremonies"), and so does
  an unlock hand-off, `#unlock=<return path>`. While a hand-off is on screen
  the page reads the vault state and leaves the views' lists until a view
  shows, so on a slow link they do not share the line with the ceremony's
  begin (C235). The header shows the vault state
  on every view; the warning for a lower `state_seq` sits above every view. Each tab's explanation sits in an info fold beside its
  title (`details.about`), closed until the person opens it. A fixed strip,
  `.top-edge`, covers the top edge, so iOS 26 fills the status bar with its
  color instead of showing the content that scrolled under it blurred and
  dimmed (C215).
- Each passkey tap starts from a dialog that shows the action in plain words,
  binary members as SHA-256. The page recomputes the challenge from its own
  action and refuses one the proxy process returns for anything else. A flow with
  several taps, each of them required, numbers them in each dialog ("Passkey
  tap 1 of 2"), lists them by name with the done ones marked done, names the
  approve button after its own tap ("Read the vault key", "Store the
  credential") and says why the next one is needed (C176). A passkey button
  appears only after the person chose to act: an optional change, such as
  revoking the token "New token like this" replaces, is first a plain
  choice with no passkey button.
- The page sends registrations and assertions in the flat shapes of
  `docs/formats.md`, never `toJSON()`. It holds the vault key and PRF outputs
  only for the flow that needs them, then zeroes them.
- At setup the page computes the first passkey's record MAC with the vault key
  it generated and sends it as `passkey_mac`.
- The `credential.put` dialog compares the action with the stored credential:
  a gate removed or changed, a credential group changed, deny rules removed and
  allow rules added are shown in red at the top of the dialog, above the full
  action, and the approve button stays disabled until the person ticks the
  second confirmation directly below them. A `credential.put` under a stored
  id carries `replaces: true`, shown as "Replaces", and shows a "Stored now"
  row before the action's members: the stored credential's label and id,
  gate, last update and the tokens that use it (C129, C149).
- The credential form shows the credential's gate, not editable: the chosen
  preset's, or the replaced credential's; Custom has none (C4). While the
  allow rules name a host of a preset with a gate the credential does not
  carry, the form says why the proxy process refuses it, and storing stops
  before the first tap. Whether a gate is configured does not change what can
  be stored; the form says when the credential's gate is not configured.
- The credentials, machines and passkeys views list what is stored, with one
  plus ("Add credential", "Add machine" or "Add cloud job", "Add passkey") that
  opens the form in a dialog; a passkey tap's dialog opens on top of it, and
  errors of the flow show inside the form's dialog. The vault view keeps its
  unlock form inline (D151).
- The vault view has the sub-tabs Status and Proxy CA, the machines view
  Machines and Cloud jobs (`SUB_TABS` in `assets/app.js`,
  C-vault-sub-tabs-and-icons). Each is a hash of its own, so a link opens it.
  Status holds the unlock card, what the vault holds and the view's warnings,
  the proxy CA's included; the header's Unlock shows on every other view and
  sub-tab while the vault is locked. The
  sub-tabs sit above the page's messages, so a message never moves them. A
  notice floats over the page and leaves after 8 s; one that offers a next step
  stays until the person closes it, acts or leaves the view.
- The vault page and the docs say machine token, machine and cloud job
  (C-machine-names, C-machine-words). The wire and the code keep `token` and `jwt_trust`.
- A machine's card shows its name, expiry, label and credentials, and its
  actions as icons: Renew, where it shows (C176), opens the renew dial; the
  pencil holds the edits; the trash can signs `token.revoke`. "Added …" shows only when two tokens share the name. A tap
  on the card shows its details.
- The lock icon on a machine's and a cloud job's card blocks it for an hour,
  or lifts its block (see "Blocks"). A block of a whole machine starts after
  one confirm, and a lift goes straight to the passkey; for a cloud job with
  connected, recently signed-in, blocked, or linked runs, `openBlockDialog`
  asks which and preselects a linked run. While a
  block is in force the icon is filled, in the warning color, and the card
  shows a badge, such as "Blocked 58 min". On a phone that badge takes the
  place of the text before it, so the card keeps its height. The page reads
  the blocks with its lists and every 15 s.
- `#machine=<machine name>[&instance=<instance id>][&return=<return path>]`,
  the gate app's link,
  opens the machine's or the cloud job's card, marked, with the focus on its
  lock icon. It blocks nothing by itself. The notice after a block or a lift
  links back to the return path.
- The renew dial is a clock face over the page, around the renew icon
  (`openRenewDial`), with the machine's name above it. Its ticks are the
  lifetimes, clockwise from the shortest, with "…" at the top for any other.
  Its ring is filled to the time the token has left, on the same scale. A tick
  goes straight to the tap that signs `token.renew`, and the icon at the center
  to the marked tick's. Escape, back or a click outside closes it.
- The approve button of a tap that deletes for good is red: `token.revoke`,
  `jwt_trust.remove`, `credential.delete` and `passkey.remove`.
- Adding a credential starts from a choice: each preset in `GET /v1/presets`,
  rendered from the list with its allowed hosts and the kinds of route it
  denies, then Custom, then "Paste a .env file". A preset fills the form and
  every field but the gate and the credential id stays editable. The page
  assigns the id, shown read-only: the preset's name (`custom` for Custom),
  `-` and 8 random characters of `a-z` and `2-9` without `l`, `o`, `0` and
  `1`, never one stored or retired (`assignCredentialId` in
  `assets/vault.js`; C129, C149). An optional display label follows. A
  credential with a gate gets its credential group by itself, shown, not
  editable (`credentialGroup`): an Edit secret keeps the stored group; else the
  group the stored credentials with that gate share; else the gate id, e.g.
  `github`. The form names each stored credential with that gate outside the
  group, since a token that holds it and the new one is refused (D106), and
  says that an Edit secret puts it in the group. The rule
  editor holds one rule per line as the tap dialog shows it
  (`GET POST api.example.com/v1/**`) and one injection per line
  (`api.anthropic.com header x-api-key`). For Custom, a Fields box takes one
  credential field per line, `app_key secret env=EXAMPLE_APP_KEY` or
  `client_id identifier VALUE`, and the form then shows one secret input per
  secret field and takes one placement per injection line
  (`api.example.com header X-App-Key <- app_key`, `basic user:password`,
  `query key <- app_key`). A query placement needs the second confirmation.
  The credential carries the preset's
  gate: `github` for the GitHub preset, the one its preset names, or none
  (C4, D144). A preset with `host_params` adds its fields: for
  `aws`, the regions, the services and optional bucket names, which fill the
  rule editor, and the access key ID and secret access key in place of the
  secret, joined with `:` before sealing; an `ASIA` key ID is refused next to
  its field before any tap. For `azure`: the service principal's JSON in place
  of the secret, and optional Key Vault names. For `ss-broker`: the broker's
  one admin host. For `cloudflare-r2`: the account ID, which fills its three
  hosts, and the access key ID and secret access key.
- A preset's `secret_page`, an `https` URL, is linked under the secret field in
  a new tab with `noopener noreferrer`. The GitHub preset's opens GitHub's new
  fine-grained token page with the name, the description and write on
  contents, pull requests and issues filled in, never workflows; the hint says
  to pick the resource owner and the repositories there (C47, C135). The preset `aws`'s opens the IAM console, which
  prefills nothing, and says where to create the access key.
- "Paste a .env file" opens the import in the same dialog (D155): paste the
  text, or pick or drop the file, read in the browser and the file input
  cleared at once. The review lists, by name and line and never a value (only
  its length), each provider key with its preset and "Store as": a new
  credential under an id the page assigns, with an optional display label, or
  Edit secret of a stored credential of that preset without a gate (C149), under
  the new folder `folder-{n}` the import stores them in, shown, with its
  checkbox (C108); two keys that map to one preset with different values as
  two rows (`planImport`, C109): the key under the preset's own name gets no
  label, another the label of its name (`keyNameId`:
  `ZAI_CODING_PLAN_BACKUP_KEY` → `zai-coding-plan-backup`); GitHub and
  Cloudflare names with a button to their preset's single-key flow (D134,
  C357);
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` as one AWS credential with
  its regions from `AWS_REGION` and `AWS_DEFAULT_REGION`, stored only as a new
  one (C31), or not imported, with the reason, when the file also sets
  `AWS_SESSION_TOKEN`, lacks a key or holds an `ASIA` key ID;
  management keys under "Not for agents" with a warning and no button; the
  other names `classifyEnv` deems secrets as not imported, each with a button
  to Custom and one to ignore it; local settings in a collapsed "Ignored"
  section, each with a button back to not imported, a move that lasts for
  the review (D164); the parser's
  line diagnostics; and per imported provider the rotation advice with a
  link, in a new tab with `noopener noreferrer`, to the provider's key page
  (D136). These links and the help's link to `docs/how-it-works.md` on
  `https://github.com` (D170) are the only other origins the assets name;
  nothing is loaded from them. Storing re-parses the source after tap 1, seals each
  picked key, wipes the values and signs one `credential.put_many`, each item
  with its placeholder and the new folder, a replaced credential's too; its tap
  dialog shows each item with its "new" or "replaces" label, every member,
  its rules folded per D131, and the red rows of each replaced credential
  first. A refusal names the credential the proxy process refused and marks its
  row. The import keeps no draft; closing the dialog, leaving the import or
  success drops the text and zeroes the file's bytes.
- The gate field explains in plain words what a gate is, under a
  "What is a gate?" disclosure, which ends with the gates in `/v1/status`.
  The vault overview has a row with the same gates. The page links to no gate
  dashboard: one UI needs none (C4).
- A form dialog keeps its non-secret fields as a draft in `localStorage` for
  24 h: closing it, a failed flow or a reload loses only the secret. Reopening
  restores the draft and says the secret was not kept, with "Start over"; each
  view offers to resume or discard a draft; a stored change clears it. A draft
  never holds a secret, a machine token, the setup code, the vault key or
  a PRF output (D154).
- The look and the views (C462). A white page with hairline cards; "Confirm
  sign-in" for a new device is green, a tap that deletes for good or stops a new device's sign-in red, and every other passkey tap blue,
  or black with the device's "Black passkey buttons" (`localStorage`). A dialog taller than about half
  the screen is a full-screen view, whose top left goes back and names the
  view below; `label-dialog` and a short passkey tap are sheets over a
  blurred page, which a tap on the blur leaves. Each open view, and an open
  "Everything the passkey signs", holds one history entry (`syncHistory` in
  `app.js`), so the browser's back and the iOS edge swipe leave it as
  Escape does; no view has a Cancel button. The passkey button is held at
  the bottom of the screen. A credential row and a token card open their
  details on a tap, and each row's edits sit under its pencil.
- A view's error shows in its footer, just above its Save button (C473). A
  Save with nothing changed opens no tap: the view stays open and says
  what is already so, such as "Not done: The credential already has this
  label." A required field left empty says "Fill in the … first" there and
  takes the focus, in place of the browser's bubble.
- Below the red rows, the `credential.put` dialog folds the allow and deny
  rules identical to a preset (D131). Each list keeps one sentence that names
  the count, the preset and the topics of the folded rules, derived from their
  paths, e.g. "35 rules, identical to the GitHub preset: GitHub App
  credentials, OAuth tokens, …". Rules added, changed or removed against the
  preset stay listed and marked. "Show all" expands one list in place; the
  "Summary" / "Every field" switch expands every list and is kept per device
  in `localStorage`. A preset matches when its identical rules are at least as
  many as the rules that differ from it; with no match every rule is listed.
  The fold changes only the display, never the action or the challenge check.
- "Import from a machine" in the credential choice opens the intake
  (`docs/intake.md`) in the same dialog. The page makes a P-256 key pair with
  WebCrypto, the private key not extractable, signs `intake.open` and shows
  the code as two groups of five with its expiry. It reads `GET
  /v1/intakes/{id}` every 2 s until `uploaded`, opens the ciphertext with the
  HPKE `assets/vault.js` builds from WebCrypto, and runs
  `parseIntakePlaintext`, `ParsePlaintext`'s checks over the bytes, so a
  value stays bytes. The review (D155) shows the uploading machine name and agent
  addr, and per entry its source, name and value length, never a character:
  per preset (`classifyEnv`) the entries holding one key as one credential
  row with an editable id, placeholder names, which must keep each entry's
  name, and "new" or "replaces"; different keys for one preset as a choice;
  GitHub and Cloudflare names with a button to their preset's single-key
  flow, prefilled with the value, outside the intake (D134, C357); each AWS key pair, the two keys of one
  profile or `.env` file, as one row of the preset `aws` with a regions field
  (`pairAws`), and one with a session token, a missing key or an `ASIA` key
  ID, a Pydantic AI Gateway key whose region names a host the preset lacks,
  and names with no preset, as not sealed; management keys under "Not for agents"; settings collapsed.
  The values are zeroed once the review has names and lengths. Sealing reads
  the vault key (tap 1), opens the upload again, seals each kept key, zeroes
  the values and signs the `put_many` with `intake` (tap 2), whose dialog
  lists the entries it seals. Then the page shows the rotation links (D136),
  a button to add the new credentials to each token of the uploading machine name
  that lacks them (`token.set_credentials`, D162), or to mint one, the GitHub
  entries still to store, what stays on the machine, and "Close the
  intake". Cancel is one tap in every phase. Closing the dialog drops the key
  pair and the flow; the intake id stays in `sessionStorage`, so the page
  offers to cancel an intake it lost the key to. No draft is kept.
- Each tap dialog's "What this tap signs" heading carries a muted note that the
  rows are there to check what the tap approves, not to copy or save (C47).
- After a `credential.put` that no token names, the notice offers "Add a
  machine for <id>"; the `.env` import's and the intake's done steps lead with
  their token step. Each mint button opens the mint dialog with the stored
  credentials ticked (C47).
- The mint form's "Where it works from" starts at "The address of its first
  use", which signs `bind_first_use` with `source_cidrs: []` (C159), unless a
  form draft or a mint request names CIDRs. "These source CIDRs" shows the
  field, empty, with the red unbound warning while it names any address
  (C46). Inline quick-pick chips under the field list this machine only, private
  networks, Tailscale and any address; a chip replaces the field (C531).
- The mint form checks the machine name itself, by the lowercase machine name rule
  (`^[a-z0-9][a-z0-9._-]{0,63}$`), and says that rule
  next to the field instead of the browser's pattern message, with a valid id
  to click: text is lowercased, each run of characters outside `a-z0-9._-`
  becomes `-`, leading characters that are not a lowercase letter or digit are
  dropped, and the rest is cut to 64 (`suggestAgentId` in `assets/vault.js`).
  It opens no tap for an id the proxy process refuses.
- The mint form's machine name field suggests the machine names the stored tokens
  carry, as stored and sorted, through a `datalist` (C489).
- In each list of checkboxes, the mint form's, a token's credential editor's,
  the folder dialog's and the import reviews', a shift-click on a box or its
  label ticks or clears every box from the one clicked before it, as the
  clicked one now is. A folder checkbox and the boxes of a hidden folder are
  outside every range.
- Folders (C108). The credentials screen lists each folder, by name with
  numbers in order, collapsed, with its count, a chevron that shows it and a pencil that
  renames it, then the credentials in no folder. The mint form, a token's credential editor and
  the folder dialog group their checkboxes the same way, each folder with a
  checkbox that ticks or clears its credentials and is mixed for a partial
  pick; the folder dialog's reads "Every one in" its folder on screen.
  Moving credentials and Rename are each one `credential.set_folder` tap
  with a D154 draft. A `credential.put`, Edit secret included, resends the
  stored credential's folder, and an intake seal keeps a replaced
  credential's (C95).
- Moving credentials to a folder (C549). Each move names its destination
  under "Move to", before the credentials: an existing folder, No folder or
  New folder, which takes a name under it; Move stays off until it names one
  and then names it ("Move to folder-2"), and an empty name never means no
  folder. A credential's folder icon opens Move for
  that credential alone, with its own place off and no checkbox on screen;
  Pick more credentials shows the list with it ticked. Rename moves every
  credential of a folder to a name that may not be empty. The tap states the
  destination in its title and its first row, and its Credentials row marks
  each credential that leaves another folder ("leaves folder-1").
- After `token.mint` the page shows the setup line once (under **Setup line**),
  with the machine token marked in it, and keeps no copy. Under "Without the
  scro CLI" sits the fallback setup command: one shell command — a heredoc of
  `/v1/ca.pem` that writes the proxy CA to
  `~/.config/scro/ca.pem`; a heredoc that writes the setup lines to the
  token's env file under `umask 077`, so mode `0600`: `~/.config/scro/env`,
  or `~/.config/scro/env.<machine name>` when that has another agent's
  `HTTPS_PROXY` line (`pickEnvFile`, C426); then, by
  variant (C137), either a `printf` of how
  to load the env file in one shell, start one agent or an MCP server with it
  through `scro run` (C151), or start one agent without the CLI (**Env file
  only**, the default), or the line `. "$HOME/.config/scro/env"` added once to
  `~/.$(basename "$SHELL")rc` and that line, so the shell that runs it has the
  lines too (**Every shell**); for `env.<machine name>` both variants print the
  hints with `scro run --agent`. The page writes the
  CA only when the PEM holds nothing but certificates. The page shows one setup line, the same
  for every way to set the machine up (C-one-setup-line). Above **Copy setup
  line** it names the default command, `sudo scro setup forwarder --user NAME`
  from an admin terminal, which keeps the machine token under its own OS user.
  Under "Other ways to set it up" it folds `scro setup env --connect` (**Env
  file only**) and `scro setup env --connect --every-shell` (**Every shell**),
  each with its hint and, under "Without the scro CLI", its setup command with
  its line count and copy icon. **Copy setup line** copies
  `https://AGENT:TOKEN@HOST:PORT ca-sha256=HEX`, the SHA-256 of the CA's DER (C497),
  to paste at the command's hidden prompt, and waits for the verified CA read;
  if the read fails, the page withholds the line and the commands and offers a
  retry. The line folds under "Show the setup line". "Copied" shows inside the
  button, which keeps its width; on a touch screen an info hint beside it
  says the copy reaches a Mac only with Handoff on, which the page cannot
  check (C261).
- Every code box but the proxy line with a `<machine token>` slot, and
  the mint result's folded setup line, has a copy icon in its top-right corner, with an accessible name such as "Copy the setup
  command", that copies the box's exact text and shows "Copied" (C47).
- The page checks `state_seq` on every status read. It keeps the highest value it saw in
  `localStorage` and shows a red warning when the proxy process reports a lower one,
  with a button to accept a deliberate restore. Without storage the check
  covers only the page load.
- Renew, revoke, remove and delete buttons are disabled while the vault is
  locked, except Remove on a passkey that approves only
  (C-cancel-while-locked).
- A machine's Renew icon shows only when renewing adds time that matters: on a
  token that expired or has less than half of `max_token_ttl_s` left, so a
  renewal at the longest adds at least half of it (C176).
- The credential form has a "Placeholder names" field: a preset fills it from
  the preset's `env`, Edit secret from the stored credential, and every name stays
  editable; the `.env` import fills each row from the names it read the key
  under, also editable (D160). The page sorts the names and refuses, next to
  the field and before any tap, a name outside the D150 rule, a repeat, more
  than 8, and a name the setup lines set themselves (`HTTPS_PROXY`, `NO_PROXY`,
  `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`,
  `NODE_EXTRA_CA_CERTS`, `NODE_USE_ENV_PROXY` and every name
  a preset's `setup` line sets, in any case), and a name no placeholder may
  take, in any case: one that can turn a TLS check off, point trust at a
  file, or make a shell, git, the dynamic loader or an interpreter run a file
  or a command, such as `GIT_SSL_NO_VERIFY`, `NODE_TLS_REJECT_UNAUTHORIZED`,
  `PATH`, `BASH_ENV`, `GIT_SSH_COMMAND`, `LD_PRELOAD`, `NODE_OPTIONS`, or any
  name that starts with `DYLD_` or `GIT_CONFIG` (`refusedEnvName` in
  `assets/vault.js`; the whole list is `docs/testdata/refused_env_names.json`,
  C204). The proxy process refuses such a name too, in every action that
  gives placeholder names, at the challenge already (C208). Names are shown
  as text in a monospace list, never as markup.
- The setup lines (`setupLines` in `app.js`, D161, D163) come from the
  token's credentials as stored: the CA bundle, the optional system roots
  (`/etc/ssl/certs/ca-certificates.crt`, else macOS's `/etc/ssl/cert.pem`)
  plus the proxy CA. Each load uses `mktemp` in the bundle's directory and
  renames the completed file into place with mode 0644 (C-atomic-ca-bundle).
  A failed write leaves the existing bundle in place. `GET /v1/setup-lines`
  keeps the bundle line released CLIs accept and omits
  `release-assets.githubusercontent.com` from `NO_PROXY` unless the client sends
  `X-Scro-No-Proxy-Hosts: 1` (C-public-github-release-assets). The updated CLI
  uses the atomic form when loading an older env file, even offline, sends
  `X-Scro-No-Proxy-Hosts: 1`, and saves it when a refresh succeeds. The lines
  also set `SSL_CERT_FILE`, which gh and httpx read; `SSL_CERT_DIR`, the link
  `~/.config/scro/certs`, which curl checks the proxy listener against, with
  `GET /v1/status`'s `ca_hash` (C202); `REQUESTS_CA_BUNDLE`, which
  Python `requests` and botocore read; `NODE_EXTRA_CA_CERTS`; and
  `NODE_USE_ENV_PROXY="${NODE_USE_ENV_PROXY:-1}"`, so Node's `fetch` and
  `https` module use `HTTPS_PROXY` unless a value is already set (C203),
  always; `NO_PROXY` and `no_proxy` from
  `GET /v1/status`'s `no_proxy` (`localhost`, `::1`, IPv4 prefixes, and
  `release-assets.githubusercontent.com` unless any stored credential overlaps
  it under curl's `NO_PROXY` suffix rules), less a prefix that holds an IPv4
  host of one of the token's credentials, less
  `release-assets.githubusercontent.com` when any host of one of the token's
  credentials overlaps it, and `127.0.0.1` after `::1` while `127.0.0.0/8`
  stays, since Node matches no prefix (`noProxyEntries` in `assets/vault.js`);
  the `setup`
  lines of each preset that names the credential (`presetsNaming`: one of
  its allow hosts, and for a preset without a gate its injection there; GitHub's
  git lines, Hugging Face's `HF_HUB_DISABLE_XET=1`); then `export NAME=VALUE`
  once per `env` name, `VALUE` being the credential's own placeholder, or
  for one stored before placeholders that preset's `placeholder`
  (`hf_scro` for Hugging Face, else `scro`), and a comment
  for a credential with no names. The page prints a name only by the D150
  rule, and never one the form refuses, which a credential stored before
  the refusal may hold; a value only as `[A-Za-z0-9_.-]{1,256}` and a preset line only as
  `export NAME=word` or `export NAME="$NAME"`, so a pasted line is one
  assignment; the setup command leaves out a line that could end its heredoc.
  After mint they follow the `HTTPS_PROXY` line with the token in the env file,
  on the port `GET /v1/status` serves as `proxy_port` (C98, C111).
- The page gives each credential it stores, by `credential.put`, an Edit
  secret included, or `credential.put_many`, a placeholder (C107):
  `{preset placeholder}-{credential id}`, the preset part being a gateway
  region's (`pylf_v1_{region}_scro`) or the preset's `placeholder`, else
  `scro` (`credentialPlaceholder` in `assets/dotenv.js`; after a gateway
  region the id's dots become dashes). The person never types one. The page
  refuses before any tap an id whose placeholder another stored credential
  holds, and words a `409 placeholder_taken` the same way: store under
  another credential id.
- With `ca_hash`, the setup command copies the proxy CA to
  `~/.config/scro/certs.{hash}/{hash}.0` and points the link
  `~/.config/scro/certs` there with `ln -sfn` (`hashCommand` in `app.js`):
  after the CA command, and in place of it when the page has no CA yet. A
  proxy CA replaced under another subject keeps its copy in a directory
  nothing names any more, so `SSL_CERT_DIR` stops trusting it, and nothing
  is deleted.
- "Show setup lines" under each token's pencil shows the `HTTPS_PROXY` line with a
  marked `<machine token>` slot, since the page never keeps a token, and a
  setup command that writes the token's env file again with the lines as
  stored now: `~/.config/scro/env` when its `HTTPS_PROXY` line names the
  token's machine name, else `~/.config/scro/env.<machine name>`. It keeps that
  file's own `HTTPS_PROXY` line, which holds the token, by
  `grep` into `.env.new` and `mv` over the file, then, in the **Env file
  only** and **Every shell** variants, prints how to load it or adds the rc
  line once and loads the file. Below it, for after the proxy CA changed, such as a
  rotate, which keeps the vault and so every token, the dialog prints the
  CA's heredoc and its hashed copy (`caCommand`) for direct machines and the
  token forwarder refresh command (`sudo scro setup forwarder --user NAME --refresh-ca <sha256> --agent <agent_id>`)
  pinned to the fetched CA's DER SHA-256 (`caSha256`) bound to the fresh
  authenticated `ca_sha256` from `/v1/status` (redirects refused on both
  fetches), both from the vault origin: neither touches the env file
  nor its `HTTPS_PROXY` line (C140, C-forwarder-ca-refresh). **Proxy CA
  replaced** and **CA command** show the same commands (without `--agent`).
  Until verified against `/v1/status`, both commands and any raw download are
  withheld, leaving only a retry button.
- A credential may carry a display label (C149), a note of up to 100
  characters, such as the GitHub owner a token covers. A credential's row
  shows it beside the service, under the credential id, and each page that
  shows a label shows the id beside it. "Edit label" ("Add a label" for none)
  signs `credential.set_label`, empty to clear, which needs an unlocked vault
  and changes nothing else of the credential.
- "Edit rules" under a credential's pencil opens its allow rules, deny rules and
  injections, one per line as the credential form writes them, and signs
  `credential.set_rules` with one tap; the secret is not pasted again
  (C205). The page refuses before any tap rules that do not parse, no allow
  rule or no injection, a host of a preset with a gate the credential does
  not carry, and rules the same as the stored ones. For a credential stored
  before its preset gained a gate it opens on the preset's current rules,
  says it adds the gate, and signs the gate and the group a new credential
  with it gets, as an Edit secret of it does; the tap shows the group change in
  red too (C368, C367, D110). The tap lists hosts and
  allow rules added and deny rules removed in red with the second
  confirmation, and allow rules removed, deny rules added and changed
  injections as plain rows; it folds the rules against the matching preset
  as for `credential.put`. It keeps a D154 draft per credential.
- "Machines that use it" under a credential's pencil opens a dialog of the
  stored tokens, ticked where the token uses the credential, and signs
  `credential.set_tokens` with one tap however many tokens change. The tap
  names the machines that gain the credential in red with the second
  confirmation, since that widens what they reach (D92), and those that lose
  it as a plain row; a change that only takes it away opens as a sheet, and
  any passkey signs it. Each token goes with the token stamp the page read:
  when one changed meanwhile, the proxy process refuses the whole change, and
  the dialog shows the tokens read again with the person's ticks kept. It
  keeps a D154 draft per credential, and warns before a second GitHub
  credential on a token. Under the list it names the cloud jobs that use the
  credential, which are changed under Cloud jobs; with no token stored it
  offers to add a machine. With `token_set_credentials` `"off"` the menu has
  no such item. The credential's details list the machines and cloud jobs
  that use it.
- "Edit placeholders" under a credential's pencil opens its placeholder names in one field
  and signs `credential.set_env` with one tap and no secret (C209). The page
  refuses before any tap, next to the field, what `parseEnv` refuses for the
  credential form, C204's names included, and the same names as stored. The
  tap shows the names before and the machines that use it, which need
  their setup lines again. Edit secret is then only for rotating a secret.
- A new credential from the credential form is one `credential.add` (C219):
  the page seals the secret to `seal_key` and the tap signs the action, with
  "Machines that use it", a checkbox per stored token, above the button, which
  names its reach ("Store for laptop with passkey"). An Edit secret stays
  `credential.put`'s two taps. With token.set_credentials off the form has
  no machines.
- The Credentials view lists the credential offers that wait under
  "Waiting", each with its sender, time and code and Review. Review and
  `#offer=<id>` open the store screen, the `addKey` flow of `ui-flows.js`
  (`docs/design/key-onboarding.md` §5.3): the sender and the key's length,
  the code the page derives from the offer id and `sealed_sha256`, "Machines
  that use it" with the offer's proposed ones ticked (any unknown `--for`
  machine name shows a warning pick list of known ones, closest match first,
  plus Skip, and holds Store disabled until resolved, C484), a label and folder
  under More, the offer's allow rules added and deny rules dropped in red
  with the second confirmation, the fold "Everything the passkey signs",
  which opens as its own view, and the button, held at the bottom of the
  screen. Leaving the screen leaves the offer under Waiting. The button calls the passkey prompt from
  the click with a challenge the screen holds for the action as it stands.
- Edit credentials' done dialog says when the machine picks the change
  up, at its next `scro run` or with `scro setup env` there, the setup
  command folded for an older CLI.
- The mint form takes an optional token label (C110), trimmed and sent as
  `label` only when set; the page refuses one over 100 characters or with a
  control character next to the field. A machine's card shows the label after
  its expiry, under the name. "Edit label" ("Add a label" for none) signs
  `token.set_label`, empty to clear; "Edit source CIDRs" signs
  `token.set_cidrs` from the token's list, with the mint form's "Common
  choices" and unbound warning. A list with an address the token's did not
  cover (`widenedCidrs` in `assets/vault.js`; a token with none, or one that
  waits for its first use, works from any address) shows the prefixes that
  add one in red with the second confirmation (D92, C97). "The address of
  its next use" signs `bind_first_use`, which the second confirmation guards
  too, since whichever machine uses the token next binds it (C159). A machine's
  details say "the address of its first use, once it connects", or its
  bound prefix with when its first use bound it; its card says where it works
  from only when that is any address. Each keeps a D154 draft per
  token.
- "New token like this" under each machine's pencil opens the mint form prefilled
  from that token in the page's own `GET /v1/tokens` list (C142): machine name,
  label, source CIDRs (the first use for a token that waits for it or was
  bound by it, C159) and the credentials still stored. The lifetime starts as
  in any mint: the one last used for those credentials, else
  `max_token_ttl_s` (C176). A note names the token and what the new one gets
  as prefilled; every field stays editable, and the unbound warning works as
  in any mint. "The old token", at the end of the form, asks "Revoke it with
  the same tap" or "Keep it", with neither picked, and the form opens no tap
  until one is. Revoke makes the one tap a `token.replace` that revokes the
  old token, and both the submit and the approve button say "Add and revoke
  the old token"; Keep signs a plain `token.mint`, and the new token's
  steps end with a line, not a button, to revoke the old one from its row
  once the machine uses the new one.
- Expiry alerts (C179). The mint form's "Alerts before it expires" offers
  3 d, 1 d, 4 h and 1 h, each shorter than the lifetime picked; until the
  person ticks or clears one, it holds 1 d for a lifetime of 3 days or more
  and none for a shorter one, and the mint signs the ticked ones as
  `alerts_s`. "New token like this" starts from the old token's alerts. A
  token's details say its alerts, or none; "Edit alerts" opens the
  same choices, up to `max_token_ttl_s`, and signs `token.set_alerts`.
- Three links fill a form (C150, C179). `parseLinkFragment` in `assets/vault.js`
  reads the fragment, and the page replaces it in the address bar and the
  history with `history.replaceState` before any other code of the page
  runs. A link opened in a page already open, by a `hashchange`, is taken the
  same way; the page reads the lists again before it acts on it, and waits for
  a flow in progress, such as a passkey tap, to end. `#setup=<code>`, which `scro-host setup-code --qr` draws, fills
  **Setup code** while the vault needs setup. `#mint=<machine name>&cidr=<IPv4>/32&host=<proxy host>`,
  the mint request `scro token request` prints, opens the mint form once the
  vault is set up and unlocked, after the unlock while it is locked, with
  those three fields filled, no credential ticked, the default lifetime and
  no label; the form draft stays unread. Anyone who gets the person to open
  a link writes it, so each value keeps its rule: the machine name lowercase
  (`^[a-z0-9][a-z0-9._-]{0,63}$`), the source CIDR one IPv4 address with `/32`,
  the proxy host a lower-case host name without a port. Another key, a repeated
  one, or a value that breaks
  its rule refuses the whole link, and the page names why and fills
  nothing. A note at the top lists each proposed value; it says when the
  request has no source CIDR, when a stored token has the machine name, and when
  the proxy host is not the page's own; the source CIDR field says the mint
  request proposed it. `token.mint` keeps its tap. `#renew=<token id>`, the
  link of an expiry alert, shows the machines view with that token's renew
  dial open, whatever time it has left, after the unlock while the vault is
  locked; a token no longer stored, or anything but one token id,
  is named as an error. Renew keeps its tap.
  `docs/testdata/link_fragments.json` pins both sides.
- "Edit credentials" under each token's pencil opens a dialog of the stored
  credentials, ticked as the token uses them, with a D154 draft per token. Its
  tap shows the credentials added in red with the second confirmation (D92),
  since adding one widens access, and the ones removed in plain text; a list
  equal to the token's is refused before any tap. After the change, when the
  setup lines differ, a dialog shows the same command as "Show setup lines"
  for the new list. With
  `token_set_credentials` `"off"` the menu has no such item and the view says
  why.
- The unlock window and the mint lifetime are each a select, and a renewal's
  lifetime the renew dial, of quick choices up to the cap in `/v1/status` plus
  "Custom…" ("…" on the dial, which opens it in a sheet), which shows a
  text field for any duration from 1 min to that cap: whole numbers each
  followed by `d`, `h` or `m` (or `day`, `hours`, `min` and the like), spaces
  optional, e.g. `90m`, `2h30m`, `1d 4h`. The page checks the text, ties its
  error to the field with `aria-describedby` and says the cap in words ("The
  proxy process allows at most 7 d"); a refused value stops the flow before any
  tap. Below each field the page says when the duration would end, and the
  unlock button names it ("Unlock for 2 h 30 min") (D147). A
  renewal's tap says when it would end.
- While unlocked, the header keeps Extend and Lock buttons on every tab (C531);
  Extend opens the extend sheet with the unlock's duration choices, the tap
  signs `vault.extend` and asks only the passkeys that unlock (C49).
- The mint lifetime's hint says a token works only while the vault is
  unlocked. While a stored token expires after the open window ends, the
  window card and the machines view show when the vault locks and that it comes
  before the tokens expire (C50); the machines view, and the fold on the
  Vault view, say that agents get `vault_locked` until the next unlock.
- The mint lifetime select starts at, and the renew dial marks, the longest
  offered lifetime (C159): renewing keeps the secret, so a shorter one replaces
  nothing. The lifetime used to mint or renew, a custom one included,
  is kept in `localStorage` per sorted set of credential ids, offered as a
  quick choice and preselected (on the mint form with "Last used for these
  credentials"), when that set is picked again, if it is within
  `max_token_ttl_s` (D132, D147). The dial does not mark one that would shorten
  the token, and the tap that renews to a shorter one warns of it.
- The key L opens the lock dialog while the vault is unlocked, except while
  focus is in a field, a dialog is open, or Ctrl, Alt or Meta is held. The Lock
  buttons carry `aria-keyshortcuts="L"` and show the key on wide screens with a
  fine pointer (D133).
- Taps per flow: setup 2 (create, possession; 3 when the authenticator does not
  evaluate PRF at create), unlock 1, each gate ceremony 1, a new credential 1
  (`credential.add`, its tokens with it), a credential offer 1, a batch offer 1
  for up to 32 credentials, Edit secret 2 (read the vault key,
  sign), `credential.put_many` 2 for up to 32 credentials (read the vault key
  and seal every secret, sign), `passkey.add` 4–5 for a passkey that unlocks
  (read the vault key, create, PRF if needed, possession, assertion) and 3 for
  one that approves only (create, possession, assertion), 1 for a testkit passkey
  offer's (assertion), 2 for the scro app's (read the vault key, assertion), the intake 3 (`intake.open`, then the seal's two),
  "New token like this" 1 (`token.replace` or `token.mint`), every other
  kind 1.
- With `passkey_offers` in `/v1/status`, the passkeys view says offers are
  on. The view lists the possessed offer below the passkeys: first the code
  the page derives from the offer id, public key and unwrap key
  (`docs/formats.md`, "Passkey offers"), then its kind, and its name, marked here
  and in its add's tap as text scro did not check. "Dismiss" hides it on this
  page only. A testkit offer's add is "Add with one tap", a
  `passkey.add` that names the offer, signed by a passkey that unlocks. The
  scro app's is "Add with two taps": one reads the vault key and the page
  seals it to the unwrap key, one signs the `passkey.add`. It reads
  `GET /v1/passkey-offers` with each status read.
- "Add the scro app", below the passkeys, shows the link
  `scro://pair?vault=<vault origin>` and its QR code (`assets/qr.js`). The
  page leaves the scro app's passkeys out of its own unlock: their vault key
  opens only in the app.
- The passkeys view marks each passkey's kind with a badge and a line of what
  it can do. The add form picks the kind, "Unlock and approve" or "Approve
  only", each with a line below it, a "Which one should I pick?" disclosure
  in the gate help's pattern, and the numbered taps of the kind picked.
- The unlock tap, the tap that reads the vault key, and the approving tap of
  a passkey add or remove offer only the passkeys that unlock. When none
  answers, the page says that only a passkey that unlocks can do it and names
  them. The unlock card names them too once a passkey that approves only
  exists. The single-passkey warning, on the Passkeys tab, and the
  Vault tab's Passkeys row count the passkeys that unlock (D124), and the last
  of them has no Remove. While one unlocks, an approval's "Approved" screen asks for a
  second and links the Passkeys tab (C155).

### Gate ceremonies

Every approval, policy version, frozen-branch lift and UI
sign-in taps here (C3). The UI origin hands off the object's id in the URL
fragment (`docs/design/ui-merge.md` §3); the page runs the ceremony through
the relay (`docs/vault-relay.md`). `assets/render-model.js` holds its pure
logic: the render model validator, the rows, the grant, the digest, the
hand-offs and the checks; `make test-js` runs it against
`docs/testdata/render-model.json`.

- **Unlock first.** Until the first unlock since the proxy process started,
  `GET /v1/status` says `passkeys_verified` false and the gate process can
  check no tap. A hand-off then shows the unlock step first: what the lock
  stops, the window field and its button. Once that tap unlocks, the page
  begins the hand-off on the same view, under "The vault is unlocked for …".
  A finish refused with `passkeys_unavailable` reads the status again and,
  when the list is still unverified, shows the unlock step instead of the
  refusal (C178).
- **Unlock hand-off.** `#unlock=<return path>` runs the unlock step alone,
  then goes to `{SCRO_PROXY_UI_ORIGIN}<return path>`; with the vault already
  unlocked it goes there at once. A return path is `/` or segments of
  letters, digits, `_` and `-`; any other fragment, and a page without
  `SCRO_PROXY_UI_ORIGIN`, goes nowhere (`render-model.js` `returnHref`).
- **Begin.** The page posts the hand-off's object to `{kind}.begin`, takes
  only `{ceremony_id, model}`, and validates the model as `vault-relay.md`
  §5.4 says. A model that fails, any status but `200`, or a body that is not
  JSON shows no tap and, of the body, only the refusal's `message`, as text.
  The model's ceremony must be the hand-off's, and a lift's signed change must
  name the hand-off's freeze.
- **What it shows.** The rows of §5.5: each view section's items from the
  signed change through their JSON Pointers, then every leaf no item covers
  under "Also signed", then, with a grant, the built grant's rows. Gate text
  goes through `reveal`, as text nodes only (Trusted Types). The context and a
  policy version's summary sit in a dashed box titled "From the gate, not
  signed" in the fold; an approval's warning lines also stand above the
  button under the same title, with an icon and no box.
- **Approval.** The page reads `GET /v1/requests/{request_id}` and checks the
  intent against it: machine name, gate, method, `sentUrl` byte for byte, body
  SHA-256 and truncation, and the credential among the candidates. A record
  that is gone or a fact that differs refuses the tap. It shows when the call
  arrived, whether the agent still waits, the forwarded headers, and the
  same-address warning of gate D222 from `agent_addr` and `viewer_addr`. The
  grant control shows the grant picked on the approval page, the offer's
  `chosen`, and no other width: the gate writes its lines for that grant
  alone (gate C287). The time in the sentence is a `<select>` of the
  policy's durations, or the default ones, up to the choice's cap, with "another time…" to type one; the
  page adds the limit to the choice's scope and signs the RFC 8785 text.
  With none chosen the page approves once. Under the grant's sentence it
  lists, one line each, the gate's "Replaces" and "Stays denied" lines: the
  agent's yeses the grant ends and its denies that stay (gate C243, C286).
- **Approval group** (C487). `#approvals=<id>,<id>[,…]` names 2 to 10
  approvals. The page takes only `{ceremony_id, members}`, one member per
  id in the hand-off's order, validates each model as an approval to
  approve once, checks that all share the group key (`render-model.js`
  `groupKey`), and checks each against its request record as an approval
  does. It shows common facts once. Each request shows its material changes
  and risks and has its own Details. One button, "Approve all N with passkey", signs
  the approval group challenge (`approvalGroupChallenge`,
  `vault-relay.md` §3).
- **Policy version.** The page posts the base's SHA-256 and stored assertion
  to `POST /v1/verify-assertion`. It shows the effective changes before the
  confirmation and keeps the structural diff against a verified base in
  Policy details. The full signed policy opens before the confirmation if
  the base cannot be verified or the comparison is incomplete. The loosening
  confirm is required when the summary loosens or is too
  large to compare, when the base does not verify, and always for a first
  version (C17); `policy.finish` carries it.
- **Sign-in.** The signed `origin` must equal `SCRO_PROXY_UI_ORIGIN` byte for
  byte. After the tap the page goes to `{SCRO_PROXY_UI_ORIGIN}/signin#code=…`.
- **The tap.** The page computes the digest itself, gate D50 for an approval,
  `SHA-256` of the change otherwise, and builds the assertion options from it:
  the vault host as RP ID, every passkey in `/v1/status`, user verification
  required. The button comes after everything it signs. Finish carries the
  assertion as `AuthenticationResponseJSON`, never `toJSON()`. A refused
  finish offers a new begin; one refused with `intent_changed` begins again
  at once, and the page says above the new screen that the agent changed
  the request (C-tap-covers-shown-request). After a ceremony the page's only link goes back
  to `SCRO_PROXY_UI_ORIGIN`.

## Admin API

`internal/admin` on the vault listener. JSON in and out; binary values are
base64url without padding. Every response has `Cache-Control: no-store`.
Request bodies are at most 64 KiB, or 512 KiB for a challenge or action
request whose action is `credential.put_many` or `credential.add_many`, and decoded strictly: unknown
members and trailing data → `400`. Errors are `{"error": code, "message": text}`; the
message never echoes request data. Every response, page, API and relay alike, carries
`Content-Security-Policy` (`default-src 'self'`, no inline script or style,
`worker-src 'none'`, `frame-ancestors 'none'`), `Referrer-Policy: no-referrer` and
`X-Content-Type-Options: nosniff`. `worker-src 'none'` keeps any page on the
vault's RP ID from registering a service worker, and the vault listener serves
no `/.well-known/webauthn` (`404`), so no other origin can claim the RP ID (C3).

| Route | Body | Response |
|---|---|---|
| `GET /v1/status` | — | `{vault, window_ends_at, locked_by, locked_since, upgrade_version, version, build, started_at, setup_needed, max_window_s, max_token_ttl_s, gates, passkeys: [{credential_id, name, alg, kind, backup_eligible, sign_count, created_at, app, recovery}], security_changes: [{id, kind, target, target_name, signer, signer_name, started_at, earliest_finish_at, latest_finish_at}], passkeys_verified, state_seq, token_set_credentials, ui_origin, passkey_offers, breach_canaries_enabled, proxy_port, ca_hash, ca_curve, ca_sha256, no_proxy, egress_ips}` (`locked_by` and `locked_since`: omitted unless locked; `upgrade_version`: present only while `locked_by` is `"upgrade"`; `version`, `build` and `started_at`: release version, binary build id and UTC start time, included only with a read cookie; `gates`: the gate ids some preset names while a gate process is configured, sorted, else `[]`; `kind`: `"unlocks"` or `"approves only"`; `backup_eligible`: the BE flag, absent for a passkey stored before it was read; `app`: `true` for a scro app passkey, else absent; `recovery`: the optional verified activation time (`docs/formats.md`, "Record MAC"); `passkeys_verified`: whether the passkey read serves a list, false from the start and after `vault.setup` until the first unlock, C178; `token_set_credentials`: `"on"` or `"off"`, D135; `ui_origin`: `SCRO_PROXY_UI_ORIGIN`, `""` when unset; `passkey_offers`: `true` with `SCRO_PROXY_PASSKEY_OFFERS=on`, else `false`; `breach_canaries_enabled`: `true` with `SCRO_PROXY_BREACH_CANARIES=on`, else `false`; `proxy_port`: the port of `SCRO_PROXY_PROXY_ADDR`, which the setup lines print, C98; `ca_hash`: the proxy CA's subject hash as OpenSSL names it in a certificate directory, 8 lowercase hex digits, which the setup command names its copy by, `""` for none, C202; `ca_curve` and `ca_sha256`: the active proxy CA's ECDSA curve (`"P-384"` or `"P-256"`) and lowercase hex DER SHA-256, C521; `no_proxy`: `localhost`, `::1`, every IPv4 address the network guard refuses as prefixes, and `release-assets.githubusercontent.com` (omitted when any stored credential overlaps it under curl's `NO_PROXY` suffix rules), which the setup lines put in `NO_PROXY`, C137, C-public-github-release-assets; `egress_ips`: the vault egress IPs, included only with a read cookie and omitted when unknown, C-vault-egress-ips) |
| `GET /v1/wrapped-vault-keys` | — | `{wrapped_vault_keys: [{credential_id, prf_salt, unwrap_key, wrapped_vault_key}]}`, one per passkey that unlocks; `prf_salt` for a PRF passkey, `unwrap_key` for a scro app passkey, whose `wrapped_vault_key` is the sealed vault key |
| `GET /v1/credentials` | — | read cookie; `{credentials: [{id, allow, deny, inject, gate, group, env, placeholder, folder, label, hint, azure, fields, updated_at}], retired_credential_ids: [...]}` (`gate`, `placeholder`, `folder` and `label` are `""` and `env` and `retired_credential_ids` are `[]` for none; `hint` is the key hint, `{last4, provider_id}`, each absent for none, C472; `azure` is `{tenant_id, client_id}`, which the setup lines print, or `null`; `fields` is absent for a single secret, and a secret field has no `value`) |
| `GET /v1/tokens` | — | read cookie; `{tokens: [{id, agent_id, label, credentials, source_cidrs, bind_first_use, bound_at, alerts_s, created_at, expires_at, stamp}]}` (`stamp` is the token stamp, which `credential.set_tokens` names the token with; `label` is `""` for none; `bound_at` only once a first use bound the token, C159; `alerts_s` `[]` for none, C179) |
| `GET /v1/audit?limit=n&fetch=f&before=b` | — | read cookie; `{records: [...], next_before: idx \| null}`, up to `n` (default 100, at most 1000) matching records, oldest first; `fetch=exclude` counts every record but `fetch.get` and `fetch.call`, `fetch=only` only those, no `fetch` all records (D127); `before` is a non-negative 0-based line index (`0` returns `[]` and `next_before: null`), and `next_before` is the oldest returned record's 0-based index when an older matching record exists |
| `GET /v1/ca.pem` | — | the proxy CA certificate, PEM |
| `GET /v1/presets` | — | `{presets: [{name, title, allow, ask, deny, inject, env, placeholder, setup, host_env, gate, secret_page, host_params, mint_notes?}]}` (`gate` and `secret_page` are `""` for none, `host_params` `{}`; `mint_notes`, each `{method, host, path, kind, seconds}`, is absent for none, `docs/design/websocket.md` §8.3) |
| `GET /`, `GET /assets/{name}` | — | the vault page (HTML, CSS, JavaScript modules), gzipped when the request takes gzip |
| `POST /v1/challenges` | `{action}` | `{nonce, challenge, expires_at}` |
| `POST /v1/actions` | `{action, nonce, …}` | `{ok: true}`; `ca.replace` returns `{ok: true, ca_hash, ca_curve, ca_sha256}`, `token.mint` returns `{token, id, agent_id, expires_at}`, `token.replace` the same and `revoked`, `token.renew` `{id, agent_id, expires_at}`, `token.set_credentials` `{id, agent_id, credentials}`, `token.set_label` `{id, agent_id, label}`, `token.set_alerts` `{id, agent_id, alerts_s}`, `credential.set_label` `{id, label}`, `token.set_cidrs` `{id, agent_id, source_cidrs}`, `intake.open` `{intake_id, code, expires_at}`, `jwt_trust.put` `{ok: true, jwt_trust}` |
| `GET /v1/jwt-trusts` | — | `{jwt_trusts: [...], presets: [...]}` (read-cookie protected); each cloud job's `runs` are `[{instance_id, display_hint, connected_at, connected}]`, listing live runs and disconnected runs that signed in within `RecentRunWindow` (1 h, up to 64 per trust in memory), connected first and newest first |
| `GET /v1/blocks` | — | read cookie; `{blocks: [{agent_id, instance_id, started_at, ends_at}]}`, those in force (`instance_id` is absent for a block of a whole machine or cloud job; see "Blocks") |
| `POST /v1/blocks` | `{agent_id, instance_id?}` | read cookie; the block, started or started again for an hour; `404` when no machine token or cloud job has the machine name, `415` for a content type but `application/json` |
| `POST /v1/jwt-trusts/check` | `{id, ...}` | `{ok, jwks_uri, key_count, control_status?, foreign_status?, error?}`: setup-time JWKS and optional control/foreign JWT check in an isolated verifier (read-cookie protected, requires unlocked vault) |
| `POST /v1/relay/{name}` | the vault page's JSON, at most 64 KiB | the gate process's status and JSON body (`docs/seam.md` §5) for the names of `docs/vault-relay.md` §1; any other name gets `404` |
| `GET /v1/requests/{request_id}` | — | the request record of one authorize call: `{request_id, gate, agent_id, agent_addr, credential_ids, method, url, headers, body_hmac, body_truncated, signing, arrived_at, held, viewer_addr}`, `404` when gone (`docs/seam.md` §5) |
| `POST /v1/verify-assertion` | `{challenge, assertion}` | `{verified, credential_id, kind}`; checks a stored assertion against the passkey list as last verified, no sign count, changes nothing (`docs/seam.md` §5) |
| `POST /v1/passkey-offers` | `{name, registration, unwrap_key, status_key_sha256}` (`unwrap_key` and `status_key_sha256` only from the scro app) | `{offer_id, challenge, code, expires_at}`: opens the one passkey offer, for 10 minutes. `expires_at` is present for a native offer |
| `POST /v1/passkey-offers/{offer_id}/possession` | `{possession}` | `{ok: true}`: the offered passkey's assertion over the offer challenge |
| `POST /v1/passkey-offers/status` | `{offer_id, status_key}` | The activated offer's scoped status or `404 offer_status_unavailable` (`formats.md`, "Native offer status") |
| `GET /v1/passkey-offers` | — | `{offers: [{offer_id, credential_id, name, public_key, alg, unwrap_key, expires_at}]}` (`unwrap_key` only for the scro app's): the open offer once possessed, else `[]` |
| `GET /v1/intakes/{intake_id}` | — | `{state, agent_id, agent_addr, uploaded_at, enc, ciphertext}`, all but `state` `null` before the upload; `404` for a closed or unknown intake (see "Intake") |

Members of `POST /v1/actions` besides `action` and `nonce`, exactly these:

| kind | Members |
|---|---|
| `vault.setup` | `registration`, `possession`, `setup_code`, `passkey_mac` |
| `vault.unlock` | `assertion`, `vault_key` |
| `credential.put` | `assertion`, `ciphertext` |
| `credential.put_many` | `assertion`, `ciphertexts` (one per item, in the action's order) |
| `credential.add`, `credential.replace` | `assertion`, `sealed`; with `offer`, `assertion` only |
| `credential.add_many` | `assertion` |
| `passkey.add` | `assertion`, `registration`, `possession`; with `offer`, `assertion` only |
| every other kind | `assertion` |

- Reads need no assertion (D9) and return no secret, vault key, PRF output,
  credential ciphertext, token, token hash or setup code. Audit records show
  `wrapped_vault_key` and `vault_check` as `…_sha256`.
- Without a read cookie, `GET /v1/status` serves `vault` and `setup_needed`
  for setup and unlock. It serves `passkeys_verified` to detect when the gate
  needs the first unlock, `max_window_s` for the unlock window picker, `ui_origin` for
  the gate hand-off and `passkeys` with credential IDs for the WebAuthn
  allow list. `passkey_offer_status_v1` advertises scoped native offer
  support. If a lock needs investigation, `unlock_warning` tells the
  browser to show a warning before the unlock tap.
  The page, wrapped vault keys, CA certificate and static presets are public.
- Protected reads answer `401 read_tap_needed` without a read cookie.
  This includes the lists, credential offers and requests by id, intakes,
  passkey offers, stored-assertion checks, the relay and request records.
  The gate sign-in relay establishes a read cookie after its own passkey
  tap. For other gate ceremonies and request records, the proxy process
  also requires the passkey list to have verified during an unlock.
  An explicit private approval range permits only direct TLS peers
  in that range to use the approval relay and request record reads without a
  cookie after the vault has verified its passkeys. The gate app session is
  scoped to the UI origin.
- Anonymous challenges validate the action's shape and issue the nonce.
  A read cookie also enables state-dependent checks at challenge time.
  Action processing checks current state after verifying the signature.
- The read cookie is `__Host-scro-read`: `Secure`, `HttpOnly`,
  `SameSite=Strict`, path `/`, no domain, 30 days. Its value is
  `<passkey id>.<end>.<MAC>`, the id and the MAC base64url, the end in Unix
  seconds, the MAC HMAC-SHA256 under `read-cookie.key` over
  `scro/v2/read-cookie`, a zero byte, the end as 8 bytes big-endian, the
  passkey id and the SHA-256 of the passkey's public key. It reads while its
  MAC verifies, its end has not passed and its
  passkey is on the list, so removing a passkey ends its cookies, and a new
  `read-cookie.key` ends them all. The key is 32 random bytes, mode 0600,
  written at the first start; a looser mode or another size stops startup,
  as for `ca.key` (D33).
- Every action that applies sets the read cookie for its signer. A successful
  relay finish sets it after the proxy process checks the assertion against
  the listed key. `vault.read` sets it and does nothing else: no audit
  record, no `state.json` write, no sign count. A cookie set by a tap lasts
  30 days from that tap, and a read does not extend it.
- `/v1/wrapped-vault-keys` is the one read that returns wrapped vault keys: the
  page needs the PRF salt before an assertion and the wrapped vault key after
  it, to unwrap the vault key for unlock, `credential.put`,
  `credential.put_many` and `passkey.add`; the scro app needs its sealed
  vault key to unlock.
  The route remains outside known-device enforcement. Unwrapping a browser
  passkey's vault key requires the authenticator's WebAuthn PRF output.
- Every mutation but `POST /v1/blocks`, which takes no assertion (see
  "Blocks"), runs one at a time, and so does the local lock: redeem the
  nonce for the exact action, verify the assertion against the stored passkey
  (and, while unlocked, its record MAC and the state), check the vault state and
  the content, append the audit record, then apply, store the new sign count,
  add 1 to `state_seq` and recompute the state MAC. A `security.cancel`, or
  the removal of a passkey that approves only, while locked is appended to
  `signed_while_locked` instead, with no seal (C-cancel-while-locked).
- `vault.unlock` needs `locked`; `vault.read` takes any state after setup;
  `security.cancel` and the removal of a passkey that approves only take
  `locked` or `unlocked`; `vault.lock` and every other action need
  `unlocked`.
- `credential.put_many` applies all its items or none (D148): every item's
  checks, the group invariant over the result and every record MAC come before
  the one audit record, then one `state.json` write stores them all with one
  `state_seq` step and one state MAC. A refused item refuses the action, and
  the error message names the item by index (`credentials[2]: …`).
- A credential may carry a placeholder and a folder, each absent for none
  (`docs/formats.md`). `credential.put` and `credential.put_many` refuse a
  placeholder another stored credential would still hold (`409
  placeholder_taken`), and `put_many` one that two of its items hold (`400`).
  A change that gives a machine token a placeholder name another of its
  credentials holds is refused with `409 name_taken`, since the setup
  lines give the name only the first holder's placeholder: `token.mint`,
  `token.replace`, `token.set_credentials`, `credential.set_tokens`,
  `credential.add`, `credential.add_many`, `credential.put` and `credential.set_env` at the challenge, and
  `credential.put_many` at the action. Two credentials for GitHub or AWS may
  share a name. Every other gate and ungated credential requires a distinct
  placeholder name for each holder on one machine token
  (`docs/design/credential-selection.md`) (C-placeholder-selection-default,
  C348, C331, C-several-railway-tokens, C-aws-placeholder-selection). A name
  two credentials shared before this stays until a change touches one of
  them.
  `credential.set_folder` (`ids`, `folder`) moves stored credentials into a
  folder, or out of every folder with `""`, and keeps the rest of each
  record; every id must be stored (`400`). A folder is display only: the
  proxy process never reads it (C95).
- Credential ids are never reused (C149). A put over a stored id needs
  `replaces: true` (`409 credential_exists`), and `replaces: true` needs a
  stored id (`404`). `credential.delete` retires the id into `state.json`'s
  `retired_credential_ids`, under the state MAC, and a new put of a retired
  id gets `409 credential_id_retired`. It also drops the id from every token
  that lists it, each with its record MAC sealed again (C463); a token from
  before C463 may still list it, and the page marks it deleted there. The proxy process checks only the id
  rule: the vault page assigns ids.
- A credential stored by `credential.put`, `put_many`, `credential.add`, `add_many` or
  `credential.replace` carries a key hint (C472), so the person can find the key on its
  provider's page. The proxy process sets it from the opened secret: the
  last 4 characters of a secret of at least 20 printable ASCII characters
  without a space, and the provider's own id: an AWS key pair's access key
  id, a Google service account's email, an Azure service principal's client
  id, or, read with the key, a GitHub
  login (`GET /user`) or a Cloudflare token id (`GET /user/tokens/verify`,
  else, for an account token, `GET /accounts/{account_id}/tokens/verify` of
  the one account `GET /accounts` lists). It sends a read only where the
  credential's own rules allow it, within 5 s per action under the mutation
  lock, and stores no id when a read fails. The hint is in the record, so
  the record MAC covers it; a credential stored before it has none, and
  Edit secret adds one. Only `GET /v1/credentials` on the vault listener
  returns it.
- A credential of the preset `google-workspace` stored by the same actions
  also records its `google_grant`: the account and the scopes Google named
  when the proxy process exchanged the sealed Google root, once, before the
  store. The store is refused (`400`) when Google refuses the root, names no
  verified email address or grants a `cloud-platform` scope, when the account
  or scopes are not those of the offer, and when a replacement is of another
  account. The record MAC covers the grant. Each access token is asked for
  exactly those scopes, and one that grants another is never attached. Only
  `GET /v1/credentials` on the vault listener returns it.
- A credential may carry a display label, 0 to 100 characters with no
  control character, set by a new `credential.put` or `put_many` item
  (`label`, refused with `replaces`) and changed with `credential.set_label`
  (`id`, `label`, `""` to clear). An Edit secret keeps it. It is not part of the
  credential record: the record MAC leaves it out and the state MAC covers it
  (`docs/formats.md`), so `credential.set_label` neither re-seals nor re-MACs
  the record, and the proxy process never reads it for a request, a rule, a
  placeholder or an env name (C149).
- `credential.set_rules` (`id`, `allow`, `deny`, `inject`) replaces a stored
  credential's rules under `credential.put`'s rule checks, against the gate
  the credential carries, at the challenge already and again at the action
  (C205). It keeps the sealed secret, so the credential stamp, and the gate,
  group, `env`, placeholder, folder and label; it recomputes the record MAC
  and sets `updated_at`. A gate stays a fact of the credential: rules that
  name a host of a preset with another gate are refused. A credential stored
  before its preset gained a gate is the one exception: the change may carry
  `gate`, only the gate its new hosts carry, and `group`, and so add the
  gate, never change or remove one (C366).
- `credential.set_env` (`id`, `env`) replaces a stored credential's
  placeholder names under `credential.put`'s `env` rule, C204's refused names
  included, at the challenge already and again at the action (C209). It keeps
  the sealed secret, the rules, gate, group, placeholder, folder, label and
  `updated_at`, and recomputes the record MAC.
- `credential.set_tokens` (`id`, `add`, `remove`) gives a stored credential to
  some tokens and takes it from others, all of them or none, with one record
  and one `state_seq` step (`docs/formats.md`). It names each token with its
  token stamp, and checks the stamps, records and changes the state in one
  store update, so a token that changed, expired or was revoked since the
  page read it refuses the whole change (`409 token_changed`). A token that
  gains the credential gets `token.set_credentials`'s check for a
  placeholder name held twice. When
  `add` is absent, a passkey that approves only may sign it.
- `credential.add` (`id`, `sealed_sha256`, the rules, `gate`, `group`,
  `env`, `placeholder`, `folder`, `label`, `tokens`, `offer`) stores a new
  credential from a secret sealed to a seal key and adds it to the tokens
  it names (C219, "Keys from a machine"). The proxy process opens the sealed
  secret with the matching seal key, checks it as the intake checks a value and as an
  AWS key pair for `sigv4`, seals it under the vault key, and commits the
  credential and each token's list with its record MAC at once.
- `credential.add_many` (`offer`, `credentials`) stores every credential of a
  batch offer under `credential.add`'s checks, all or none ("Keys from a
  machine", C-batch-key-add).
- `credential.replace` (`id`, `sealed_sha256`, `offer`) rotates a stored
  credential's secret in place from a secret sealed to a seal key.
  It opens the sealed secret, checks its shape
  against the stored credential's injection, refreshes its key hint (`hint`),
  seals it under the vault key, recomputes its record MAC, and keeps its id,
  rules, gate, group, `env`, placeholder, folder, label and tokens.
- `ca.replace` (no extra members, C521) replaces the proxy CA in place:
  requires an unlocked vault and a passkey that unlocks, appends a `ca.replace`
  audit record, generates a new ECDSA P-384 CA, stages and fsyncs both `ca.key`
  and `ca.pem` before renaming them into place, clears the cached leaves so
  every new TLS handshake chains to the new CA without restarting, updates
  `/v1/ca.pem`, `/v1/status` and `/v1/setup-lines`, and keeps all stored
  credentials and machine tokens intact.
- Without `SCRO_PROXY_PASSKEY_OFFERS=on`, opening an offer without an
  unwrap key answers `404 offers_off`, and so do a challenge and an action
  whose `passkey.add` names an offer and carries no unwrap key. The scro
  app's offer, its possession and the offer list work either way.
- Status codes: `400` invalid request or content, `401` nonce, assertion,
  registration or possession fails, `403` wrong setup code or vault key,
  `token.set_credentials`, `credential.set_tokens`, or a `credential.add` or `credential.add_many` with
  `tokens` turned off (`action_off`), a signer that approves
  only for an action that needs a passkey that unlocks (`approves_only`), or a
  passkey record MAC (`passkey_mac`) or the state (`state_mac`) does not verify,
  `404` unknown id (also a `credential.put_many` item whose `replaces` names no
  stored credential, `no_offer` for an offer id that is not open, `not_found`
  for an intake that is closed or unknown, and `intakes_off` without an agent
  host), `409`
  wrong vault state, existing passkey, last passkey,
  last passkey that unlocks (`last_unlocks_passkey`), an open offer
  (`offer_open`), a possession of an offer already possessed
  (`offer_not_pending`), an add of an offer not yet possessed
  (`offer_not_possessed`),
  or a stored credential id in a `credential.put_many` item without `replaces`
  (`credential_exists`), a placeholder another stored credential holds
  (`placeholder_taken`), a token with two credentials of one placeholder name
  (`name_taken`), a
  token that changed, expired or was revoked since a `credential.set_tokens`
  read it (`token_changed`), an intake not closed at `intake.open`
  (`intake_open`), a seal of an intake not uploaded (`intake_not_uploaded`),
  `413` body too large, `500` internal or audit failure.
  The relay adds `415`, `502` and `503` (`docs/seam.md` §5); the assertion
  check adds `503 passkeys_unverified` before the first unlock.

## Machine tokens

- A token is `scro_{id}_{secret}`. The store keeps `SHA-256(secret)`, never the
  secret. For a bearer mint the admin API shows the token once; for a
  key-bound `machine_offer` enrollment, the machine generates `secret` locally
  and sends only `secret_sha256` and its P-256 `public_key` (`key_tier` in
  `secure_enclave`, `tpm2`, or `forwarder`), so the secret never crosses the
  wire (`docs/design/hardware-machine-identity.md`).
- A token carries a machine name, the credential ids it may use, an expiry,
  optional hardware key binding (`public_key`, `key_tier`), and optional source
  CIDRs or `bind_first_use` (C159; key-bound tokens allow `source_cidrs: []`
  and refuse `bind_first_use`).
- Minting, renewing and revoking a token are access changes. All need an
  unlocked vault: minting and renewing compute a record MAC, and while locked no
  signer can be verified (D76).
- `source_cidrs` is required at mint for bearer tokens (`0.0.0.0/0` must be
  explicit); key-bound tokens require a verified TLS 1.3 EKM `Scro-Key-Proof`
  on every `CONNECT` and allow `source_cidrs: []`. `ttl_s` is capped by
  `SCRO_PROXY_MAX_TOKEN_TTL` (default 30 days), at mint and at renewal.
- First use (C159): `token.mint` and `token.set_cidrs` with
  `"bind_first_use": true` and `"source_cidrs": []` store a token that waits
  for its first use. The first CONNECT on the proxy listener whose
  Proxy-Authorization carries its machine name and secret before its expiry,
  while the vault is unlocked and its record verifies, binds it:
  `BindFirstUse` in `internal/admin` sets its source CIDRs to the peer's `/32`,
  or the `/64` of an IPv6 peer, sets `bound_at`, writes its record MAC and the
  state MAC again, and appends a `token.bind` record with no passkey before
  the change; a failed append binds nothing and locks the vault (D52). The
  bind is a compare-and-set in the store's update, so of two first
  connections one binds and the other is checked against what it bound.
  While locked such a token gets `407` "waits for its first use"; one bound
  elsewhere gets `407` "not valid from this address". `GET /v1/tokens` shows
  `bind_first_use` and, once bound, `bound_at`.
- `token.replace` is a `token.mint` that also names `revokes`, a stored
  token's id: one commit stores the new token and removes that one, under
  one audit record, and a `revokes` that names no stored token refuses the
  whole change with `404` before the record (C176). For a direct bearer
  replacement, the new token need not share the old one's machine name; for a
  machine-offer replacement (`offer` set), `agent_id` must match the revoked
  token's machine name (`400` otherwise) and `revokes` must match the offer's
  `replace_token_id` when set.
- `token.renew` sets a stored token's expiry to now + `ttl_s` and changes
  nothing else, so the machine keeps its token. An expired token may be
  renewed; a revoked token is no longer stored, so renewing it → `404` (D122).
- `token.set_credentials` replaces a stored token's credential list and keeps
  its id, secret hash, machine name, source CIDRs and expiry (D135): the
  machine adds only placeholder lines. Every named credential must be stored
  (`400`); an expired token takes it like renew, and it does not revive one; a
  revoked token → `404`. When the new list adds no credential (narrowing
  only), an approves-only passkey may sign it; widening requires a passkey
  that unlocks. An optional `request` id ties the tap to a credential change
  request and marks it decided on commit (`409 request_decided` if already
  decided). It is on unless `SCRO_PROXY_TOKEN_SET_CREDENTIALS=off`,
  set in the VM's environment where no agent reaches; then the challenge and
  the action → `403 action_off`, as for `credential.set_tokens`, and `GET /v1/status` says
  `"token_set_credentials": "off"`. Any other value stops `serve`.
- Ask rules: a credential with no service gate may carry `ask` rules
  (`allowlist.MatchWithAsk`, `deny > ask > allow`). A request that matches an
  ask rule is held and sent to the generic gate (`"route"`) with `ask_rule`
  set on the authorize call; read-through lookups for that credential use the
  `"route"` gate's fetch paths and budget.
- A token may carry a token label, 0 to 100 characters with no control
  character, set at mint (`label`, absent for none) and changed with
  `token.set_label` (`id`, `label`, `""` to clear). The machine name stays the
  token's identity and proxy URL username (C96).
- A token may carry expiry alerts (C179): up to 4, each how many seconds
  before its expiry the gate process notifies the person, at least 300 and at
  most `max_token_ttl_s`, longest first. They are set at mint and
  `token.replace` (`alerts_s`, absent for none) and changed with
  `token.set_alerts` (`id`, `alerts_s`, `[]` for none), which needs an
  unlocked vault and one tap like every admin mutation (D7), and keeps the
  rest of the record. The record MAC covers them; renewal keeps them. They
  grant nothing: the gate process reads them from the token expiry read.
- `token.set_cidrs` (`id`, `source_cidrs`) replaces a stored token's source
  CIDRs under mint's checks and keeps the rest of the record, its secret hash
  included. The listener checks them on every request, so a narrower list
  applies to the next one; widening extends a secret that may have been
  copied, as renew does, and the vault page asks a second confirmation for it
  (C97). Both need an unlocked vault, like renew, and take an expired token.
- The proxy URL username must match the token's machine name ignoring case
  (so tokens stored before lowercasing keep working), or `407`; the proxy
  emits the machine name in lower case everywhere else.
- The machine puts the token in the proxy URL:
  `HTTPS_PROXY=https://{machine name}:{token}@{proxy host}:{port}`.

## Blocks

A block stops a machine, a cloud job, one session group
(`fw:<token_id>:g_<group>/*`), one forwarder session member, or one cloud-job
run for an hour (C-machine-block, C-hardware-machine-identity).
`internal/blocks` keeps them.

- The proxy process refuses each request that would use a credential under
  the blocked machine name, group, member, signed ancestor suffix, or run with
  the `403` of "Refusals". It checks at the start of a request and again right
  before it attaches the credential, so a request that waited for an approval
  is refused too. An open socket of the blocked machine/session closes within
  30 s (or when its session expiry passes). The refusal names the block's end
  in UTC, rounded up to the minute, so an agent that retries at that time is
  past it.
- The agent host still answers a blocked agent, so it can read why. Requests
  that use no credential are not scro's to stop, as under a vault lock.
- `POST /v1/blocks` on the vault listener starts one, locked or not. It takes
  no assertion: it only narrows, and stopping an agent must be quick. The read
  cookie and the `application/json` content type keep other pages out: a page
  of a sibling host sends the cookie, but can send that content type only
  after a preflight, which nothing answers.
- A block ends by itself after an hour; starting it again starts a new hour.
  The action `block.lift` ends one early, with a passkey that unlocks, while
  the vault is unlocked: a token can do more again. A lifted block's start
  episode stays in `recent` for 2 hours and is served in `recent_blocks` on
  `/v1/vault-state` so a rapid block-and-lift between polls still revokes
  pre-block grants.
- `blocks.json` in the data directory holds active and recent blocks, through a
  restart too. A file that does not parse stops startup. It is not part of
  `state.json`: a block starts with no passkey, so nothing vouches for it, and
  an earlier build still opens `state.json` (C492).
- The vault state read lists active `blocks` and `recent_blocks`
  (`docs/seam.md` §7). Within a minute of a block's start the gate process
  denies the pending approvals under it and ends what it is allowed for now
  (C226).

## Proxy listener transport

- By default the proxy listener speaks TLS with a certificate from the proxy CA,
  so the machine token never crosses the network in clear text. The
  machine already trusts that CA for MITM. New proxy CAs and every minted leaf
  certificate use ECDSA P-384 (C501); existing P-256 CAs still load on startup
  until replaced from the vault page (`ca.replace`, C521) or with `scro-host
  rotate`.
- A client that sends a server name gets a leaf for that name. One that sends
  none, such as Node's `https` module through a TLS proxy, gets a leaf for
  the address the connection arrived on and every proxy host
  (`ca.CA.GetCertificate`, C203): `SCRO_PROXY_PROXY_HOSTS`, else the vault
  origin's host. Node checks that leaf against the host in `HTTPS_PROXY`.
  The CA already mints a leaf for any server name a client sends, so this
  trusts nothing new.
- `SCRO_PROXY_PROXY_TLS=false` serves plain TCP. Use it only behind a private
  network or tunnel.

## Gate and read-through fetch

The wire format is `docs/seam.md`. That file owns the format. Change it only
together with the gate PM.

- A credential carries the gate of its preset in its record, under the
  record MAC (C4; `docs/formats.md` "Actions and challenges"). One gate
  process runs every gate: `SCRO_PROXY_GATE_URL` is its base URL. The proxy
  process reads the seam secret, at least 32 bytes, from
  `SCRO_PROXY_SEAM_SECRET` or `SCRO_PROXY_SEAM_SECRET_FILE`. The authorize
  call names the gate. Without a gate process a credential with a gate is
  still stored, and a request that would use it fails closed with `503`.
- Per gate, `SCRO_PROXY_GATE_{ID}_FETCH_QUERIES`, `_FETCH_PATHS` and
  `_FETCH_GET_PER_MINUTE` set the read-through fetch, `{ID}` the gate id in
  uppercase; the gate `aws` takes `_FETCH_OPERATIONS` and
  `_FETCH_SUBRESOURCES` instead of `_FETCH_QUERIES` (below). Those variables
  can instead live in a file named by `SCRO_PROXY_GATES_FILE` (mutually
  exclusive with `SCRO_PROXY_GATE_*` in the environment), which `SIGHUP`
  reloads live without restarting the proxy process (C484). A
  `SCRO_PROXY_GATE_{ID}_*` for a gate no preset names stops
  `serve` (D32). `SCRO_PROXY_GATE_{ID}_URL`, `_SECRET`, `_AGENT_HOST` and
  `_DASHBOARD_URL` stop `serve` too, with an error that names what to set
  instead.
- A credential may name a credential group (D106). A group needs a gate, and
  every member carries the same one; `credential.put` rejects a put that would
  break this, including a member changing its gate. When several members
  match a request, the gate picks one per request.
- `/v1/fetch` lives on the fetch listener (`SCRO_PROXY_FETCH_ADDR`). It
  authenticates with the seam secret and serves only a credential that
  carries a gate, with that gate's fetch settings. It accepts `GET` and `POST`, applies the
  credential's allow and deny rules to the method and URL, attaches the same
  injection as the proxy, and never follows redirects. A credential fits its
  host as on the proxy listener (`proxy.FitsHost`): a host of the sigv4 host
  table takes only one with the gate `aws` whose every injection is `sigv4`,
  and no other host takes one with the gate `aws`, else `403`. A `sigv4`
  injection off the table gets `403` too.
- A fetch `GET` path must match the gate's `SCRO_PROXY_GATE_{ID}_FETCH_PATHS`
  (path globs, comma-separated) as well as the allowlist. When the variable
  is unset, `hetzner` defaults to `/v1/servers/*`, `polar` to
  `polar.DefaultFetchPaths` and `route` defaults to
  `/api/v2/device/*,/v1/servers/*` and the Polar item paths in
  `route.DefaultFetchPaths`, and `azure` to `azure.DefaultFetchPaths`; for any other gate an empty list denies
  every fetch `GET`. `GET /graphql` is refused, and so is a fetch `GET` URL
  with any query string, a bare `?` included (D116): the globs match the path
  alone. There are four exceptions. One is the S3 subresource `GET` below.
  Two are the gates `googleworkspace` and `slack`: neither has fetch paths or
  queries to set, and the proxy process checks each one's lookups as whole
  URLs, arguments included (`internal/workspace` `Lookup`, `internal/slack`
  `IsLookup`, `docs/seam.md` §2). `serve` stops when either variable is set
  for `slack`. The fourth is the gate `azure`:
  its `GET` goes only to `management.azure.com`, its path must also
  be one `azure.FetchAllowed` names (a subscription, a role definition at any
  scope, or a resource group's resources), and its
  query is exactly one `api-version`. The fetch exchanges the stored root for
  an access token as a request does, and scrubs both from the answer.
- On a host of the sigv4 host table the shape follows the host's row
  (`docs/design/aws-proxy.md` §9, `checkAWS` in `internal/fetch`), and each
  shape names its service model. The URL names the host in lower case with
  no port, and its path and query must have one canonical form
  (`sigv4.CheckTarget`):
  - query and json rows (IAM, STS, Secrets Manager, SSM, Service Quotas): an operation fetch,
    `POST /` with no query string. A query body is a strict form: `&`-separated
    `name=value` pairs, each name raw `A-Z a-z 0-9 - . _ ~` with no escape and
    once in any case, each value those and `%XX` escapes, one `Action` and one
    `Version` equal to the row's API version. A json fetch carries `x_amz_target`,
    `{target prefix}.{Operation}`, and a strict JSON object body. The
    operation, `{service model}:{Operation}`, must be on
    `SCRO_PROXY_GATE_AWS_FETCH_OPERATIONS`;
  - rest-json rows (Bedrock): `GET` with no query string, whose path matches
    an entry `{service model}:{glob}` of `SCRO_PROXY_GATE_AWS_FETCH_PATHS` for
    the row's service model;
  - S3 rows: `GET` whose query is exactly one bare key of
    `SCRO_PROXY_GATE_AWS_FETCH_SUBRESOURCES`, path style or virtual-hosted,
    naming a bucket without a reserved suffix, and an object key only for
    `acl`.
- The floor (`internal/sigv4` `CheckFetchOperation`, `CheckFetchPathModel`,
  `CheckFetchSubresource`) stops `serve` on an operation that is not a
  `Get`, `List` or `Describe` read or is on `sigv4.NeverFetch`, which
  `TestNeverFetchFile` pins to `never_fetch` in
  `docs/testdata/aws_floor.json`; on a subresource outside `acl`, `policy`,
  `policyStatus`, `publicAccessBlock` and `ownershipControls`; on a path
  entry without a rest-json service model; on a `_FETCH_QUERIES` for the
  gate `aws`; and on `_FETCH_OPERATIONS` or `_FETCH_SUBRESOURCES` for another
  gate. Each fetch checks the operation and the subresource against it
  again.
- Each gate has a fetch budget (D117): a token bucket that holds
  `SCRO_PROXY_GATE_{ID}_FETCH_GET_PER_MINUTE` fetch `GET`s (default 60, the
  gate `cloudflare`'s too, C356; the gate `railway`'s 20) and
  refills at that many a minute. It lives in memory and is full after a
  restart. A fetch `GET` is charged one token after authentication and every
  policy check pass, before the secret is opened. An empty bucket → `429` with
  `Retry-After` (whole seconds until one token, at least 1) and no secret
  opened. Fetch `POST` off the sigv4 host table is not charged: it reaches
  only allowlisted GraphQL documents that return no file contents. Every AWS
  fetch is charged, an operation fetch included, since it reads account
  configuration, and so is every fetch of the gate `railway`, `POST`
  included: its lookups are all `POST`s against Railway's hourly limit,
  which the person's own CLI and dashboard share, and one reads a staged
  patch (`docs/design/railway.md` §8.3).
- Railway's limit is the person's: when a fetch of the gate `railway` gets
  a `429`, or an `X-RateLimit-Remaining` under 50, that answer goes back and
  the gate's fetches stop for `Retry-After` seconds, else until
  `X-RateLimit-Reset` (Unix seconds or milliseconds, seconds from now, an
  HTTP date or RFC 3339), else a minute, at most an hour
  (`internal/railway` `Pause`). A fetch while stopped → `429` "fetch paused:
  the upstream rate limit is under the floor" with `Retry-After`, before the
  charge.
- After the charge and before the secret is opened, the fetch `GET` appends a
  `fetch.get` audit record (D118), with `subresource` for the S3 shape, an
  operation fetch a `fetch.call` record, and a `POST` of the gate `railway`
  a `fetch.call` record whose operation is `graphql:` and the SHA-256 of its
  query. A failed append → `503`, and
  nothing goes upstream. The record is written even when the vault then turns
  out to be locked.
- A fetch `POST` body is decoded with the strict canonical-action parser: a JSON
  object with exactly the case-sensitive keys `query` (string, required),
  `variables` (object or null) and `operationName` (string or null), both
  optional, no duplicate keys at any depth. The lowercase hex SHA-256 of `query` must be in
  the gate's `SCRO_PROXY_GATE_{ID}_FETCH_QUERIES` (comma-separated). Variables are not
  checked. The proxy process does not parse GraphQL. An empty set rejects every `POST`.
- The gate may name a separate read-only credential.
- A fetch `POST` goes only to the gate's GraphQL path on an allowlisted host,
  with no query string: `/graphql/v2` for the gate `railway`, `/graphql` for
  every other gate. A fetch `GET` goes to neither.

Request and response (`internal/fetch`):

```
POST /v1/fetch
Authorization: Bearer {seam secret}
{"credential_id": "github-main", "method": "GET" | "POST", "url": "https://…", "body_b64": "…"}
→ 200 {"status": 302, "headers": {"location": "…"}, "body_b64": "…", "credential_stamp": "…"}
```

- The envelope is decoded strictly: exactly these keys, all strings,
  `body_b64` optional and base64url without padding, at most 1 MiB, plus
  `x_amz_target` and `expected_bucket_owner` on the sigv4 host table. A `GET`
  carries no body.
- `expected_bucket_owner`, 12 ASCII digits, goes only on an S3 subresource
  `GET`, else `400`. It is sent as `X-Amz-Expected-Bucket-Owner` and signed
  with the other headers, and is neither logged nor audited.
- `url` is an absolute `https` URL that re-serializes to exactly itself.
- The bearer value is compared in constant time with the seam secret. No
  match, or no gate process → `401` (`{"error": "unauthorized"}`, no detail).
  Authenticated refusals carry `{"error": "…", "code": "…"}`:
  `credential_unknown`, `credential_retired`,
  `credential_without_gate`, `gate_not_configured`, `fetch_path_refused`,
  `fetch_query_refused`, `allowlist_refused`, `budget_spent`, `vault_locked`.
- The upstream request carries `User-Agent: scro`, `Content-Type:
  application/json` on a `POST` off the sigv4 host table, and the injection.
  On the table it carries the content type the row's protocol fixes
  (`application/x-www-form-urlencoded; charset=utf-8` for query,
  `application/x-amz-json-1.1` for json), `X-Amz-Target` from the envelope on
  a json row, `X-Amz-Expected-Bucket-Owner` when the envelope names one, and
  the signer's headers, signed by `sigv4.Sign` as the proxy listener signs.
  Nothing else from the caller.
- The `200` answer carries the upstream status, 3xx included, and
  `credential_stamp`, the credential stamp of the record whose secret it
  opened. `headers` holds
  only `content-type`, `etag`, `last-modified`, `link`, `location`,
  `retry-after`, `x-amz-request-id`, `x-amzn-errortype`, `x-amzn-requestid`,
  `x-github-request-id` and `x-ratelimit-*`, lowercase, repeated
  fields joined with `, `. The body is at most 8 MiB after decompression, else
  `502`. The secret, the injected wire forms, and their multi-encoding variants
  are scrubbed from both with `internal/redact`, using the same Aho-Corasick
  rules as step 9 ("Scrub"). An
  upstream response that still carries a `Content-Encoding` → `502`.
- The mint guard applies to fetch answers on the IAM, STS and SSM rows: an
  answer with status `206` or a `Content-Range`, or whose body carries a
  marker, gets `502` "upstream answer withheld", no byte of it, and a log
  line that names the marker, never a value.
- Errors are `{"error": "…"}`: `400` malformed, `403` refused by policy, `429`
  fetch budget exhausted, `503` vault locked, credential unavailable or audit
  log unavailable, `502` upstream failed. No error names the URL, the body or
  the secret.
- One log line per request: gate, credential id, method, host, path without
  query, status. Never an operation fetch's operation, which comes from the
  body or `x_amz_target`, nor an S3 `GET`'s subresource, its query string:
  the audit record holds both.

## Passkey read, vault state read, credential read, token expiry read, notice read, request record read, counter read, relay and the vault page's checks

The wire format is `docs/seam.md` §4, §5, §7, §8, §9, §10 and §11.

- `GET /v1/passkeys` on the fetch listener authenticates with the seam secret
  as `/v1/fetch` does and serves the passkey list as last verified under the
  vault key (see "Passkeys and challenges"): `credential_id`, `public_key`
  (SPKI), `alg`, `kind` and `created_at` per passkey, `503` before the first
  unlock since start. It spends no fetch budget, writes no audit record and
  logs one line without key material.
- `GET /v1/vault-state` on the fetch listener authenticates the same way and
  serves the vault state, since when, the window's end, what locked it and
  the blocks in force, from `internal/vault` and `internal/blocks` through
  the server's adapter. It reads no record, so
  it answers while locked and before the first unlock. It spends no fetch
  budget, writes no audit record, and logs only a refused read, since the
  gate process polls it every minute for lock alerts.
- `GET /v1/credentials` on the fetch listener authenticates the same way and
  serves the id, gate, credential group, display label, and (for `aws`
  credentials) permitted regional `sts_regions`, `stamp` and holding `agents`
  of each stored credential with a gate, only while unlocked (`503` otherwise), so the gate process reads
  GitHub with the one GitHub credential when no id is configured (C149) and
  prefills AWS STS account-check regions, and the AWS gate checks a proposed
  first account (C-aws-initial-map-proposal). It spends no fetch budget, writes no
  audit record, and logs only a refused read.
- `GET /v1/token-expiries` on the fetch listener authenticates the same way
  and serves the id, machine name, label, expiry and expiry alerts of each stored
  token with an alert, only while unlocked (`503` otherwise), for the gate's
  expiry alerts (C179, `docs/seam.md` §9). It spends no fetch budget, writes
  no audit record, and logs only a refused bearer or method, since the gate
  process polls it every minute.
- `GET /v1/notices` on the fetch listener authenticates the same way and
  serves the passkey offer the vault page shows (C412), each credential offer
  that waits and each open credential request no credential of the asking
  token answers, only while unlocked (`503` otherwise), for the gate's key
  notices (C221, `docs/seam.md` §10). It
  spends no fetch budget, writes no audit record, and logs only a refused
  bearer or method, since the gate process polls it every 3 s.
- `GET /v1/request-records/{request_id}` on the fetch listener authenticates
  the same way and answers whether the request table holds that record,
  `{"kept": true}` or `{"kept": false}`, and no member of it, only while
  unlocked (`503` otherwise), for the gate's restart check (C442,
  `docs/seam.md` §11). It spends no fetch budget, writes no audit record,
  and logs only a refused bearer, method or id, since the gate process reads
  it for every pending approval every 15 s.
- `GET /v1/counters` on the fetch listener authenticates the same way and
  serves telemetry's counts under closed names (`docs/seam.md`, "Counter
  read"): the vault's inventory, `null` while locked, the vault audit log's
  records in the range the gate asks for, and the counts since the start. It
  spends no fetch budget, writes no audit record, and logs only a refused or
  failed read. The gate process reads it once an hour, and only while
  telemetry is on.
- `POST /v1/relay/{name}` on the vault listener forwards a vault page call to
  `{SCRO_PROXY_GATE_URL}/v1/vault/{name}` through the gate transport (2 s
  idle timeout), with the seam secret, `X-Scro-Vault-Origin` and the
  browser's `Content-Type` only. Its name list is `admin.RelayNames`, the
  names of `docs/vault-relay.md` §1. It forwards the bodies unchanged and
  answers under the vault page's headers. After a successful finish it
  verifies the assertion with the listed key before setting a read cookie
  (C302). It answers `413` over 64 KiB, `415` for a body that is not JSON, `502` for
  a gate answer that is not JSON, over 1 MiB, late past 30 s or absent, and
  `503` without a gate process.
- The gate client hands each authorize call to the request record table
  (`internal/requests`) as it goes out, held until it returns. An allowed
  call leaves the table then, and a deny with `pending_approval: true` stays
  pending. The table keeps each record 1 h plus `SCRO_PROXY_GATE_TIMEOUT`, at
  most 16 384 records and 32 MiB, the oldest record neither held nor pending
  out first, and never logs one. `GET /v1/requests/{request_id}` serves a record with no
  assertion, plus `viewer_addr`: the peer address, or from the peer
  `SCRO_PROXY_VAULT_TRUSTED_PROXY` names the rightmost `X-Forwarded-For`
  entry.
- `POST /v1/verify-assertion` checks a stored assertion, which the vault page
  passes on unread, with `webauthn.RelyingParty.CheckAssertion`: everything
  `VerifyAssertion` checks but the sign count, against the passkey list as
  last verified. It stores and changes nothing.

## Agent identity

- `SCRO_PROXY_AGENT_HOST` names the one agent host the machine reaches
  through the proxy, e.g. `scro.agent`. It needs a gate process. The proxy
  terminates TLS for it like a credentialed host. The agent API belongs to the
  gate process, not to one gate.
- A request to the agent host normally needs a valid machine token (or
  ephemeral token) and reaches `/v1/agent/` (with `serveAgent` intercepting
  `POST /v1/agent/mcp/authorize` into `POST /v1/authorize` so the proxy
  records the request record), `/v1/intake/` (tokens from `token.mint` only),
  the key routes including `POST /v1/mcp/enroll-intent` (in `serveKeys`;
  tokens from `token.mint` only for writes), or `DELETE /v1/oidc/exchange`
  (self-revoke for an ephemeral token); any other path → `403`. In addition, `CONNECT` to the agent host with a password
  prefixed `oidc:` or `jwt:` admits only `POST /v1/oidc/exchange`, which
  verifies the JWT against stored `jwt_trust` records and mints an in-memory
  ephemeral token (`docs/design/jwt-trust.md`).
- The proxy drops every client `X-Scro-*` header, adds the machine name, the
  agent address (`X-Scro-Agent-Addr`, the connection's peer IP), the
  machine token's stored credentials with a gate plus `route:id` for stored
  ungated credentials with ask rules
  (`X-Scro-Agent-Credentials`, sorted `gate:id` pairs), for an ephemeral
  token its instance id (`X-Scro-Instance-Id`), a timestamp and an
  HMAC signature keyed with the seam secret over all of them
  (`docs/formats.md`, C480), and sends the request to `SCRO_PROXY_GATE_URL`
  with the same path and query.
- The gate process trusts the machine name and the instance id only when the
  signature verifies. Agents that share one machine token share one machine
  name; the instances of one cloud job share its machine name and differ by
  instance id.

## Audit

- `audit.jsonl` gets one record per setup, unlock, extend, lock, expiry and access
  change: time, passkey id, action, duration, nonce, assertion, and the previous
  record's hash. `audit verify` re-checks each assertion against the passkey
  public keys the way the live path checked it: type, challenge, origin, RP ID
  hash, UP and UV (not the sign count). The origin and RP ID hash are taken from
  the `vault.setup` record's possession assertion, which the setup passkey
  signed. Passkey keys come only from the log: the `vault.setup` record, then
  each `passkey.add`; a key stops verifying at its `passkey.remove` record. A
  passkey in `state.json` that the log never added, or already removed, fails
  `audit verify` (D101): `state.json` cannot be checked without the vault key.
- The record is appended before the change applies. An append failure rejects
  the change and locks the vault.
- Each fetch `GET` charged to the fetch budget appends a `fetch.get` record
  (D118): time, kind and an action `{"credential_id", "gate", "host",
  "kind": "fetch.get", "path"}` with the escaped path and the credential's
  gate, plus `"subresource"` for an S3 subresource `GET` alone. An operation
  fetch appends a `fetch.call` record, its action `{"credential_id", "gate",
  "host", "kind": "fetch.call", "operation"}` with the operation as
  `{service model}:{Operation}`, and so does a fetch `POST` of the gate
  `railway`, its operation `graphql:{SHA-256 of the query}`. Neither has a passkey id,
  nonce, assertion or duration; `audit verify` rejects one that has any, or
  whose action lacks a field, carries another, or holds a subresource that is
  not a name of letters. The fetch budget bounds how
  fast these records grow; another gate's fetch `POST` off the sigv4 host table writes none. The vault page shows one
  as "Fetch GET {host}{path} by {gate} with {credential id}", with
  `?{subresource}` after the path, or "Fetch call {host} {operation} by
  {gate} with {credential id}".
- A token's first use appends a `token.bind` record (C159): time, kind and an
  action `{"id", "kind": "token.bind", "source_cidrs"}` with the one prefix
  it bound, no passkey id, nonce, assertion or duration; `audit verify`
  rejects one that has any, a second prefix, or one that is not canonical.
  The vault page shows "Machine bound at its first use" by the proxy process.
- `credential.put_many` appends one record of that kind for all its
  credentials, its action holding each id, `ciphertext_sha256` and rules, never
  a ciphertext. `audit verify` checks its assertion like any signed record and
  also rejects one with a duration, or whose action does not hold 1 to 32
  credentials sorted by unique id, each with exactly the item members and a
  64-hex-digit `ciphertext_sha256`. An item's `env` may be absent (records
  written before `env` existed); when present it must pass the `env` rule.
  An item's `placeholder` and `folder` are absent for none; when present they
  must pass their rules (`docs/formats.md`).
- A `credential.put_many` that seals an intake carries `intake` in its
  record's action; `audit verify` accepts it only with a 16-byte id and 1 to
  64 entries sorted by unique index from 0 to 63, each naming one of the
  record's credentials and a placeholder name. `intake.open` and
  `intake.cancel` append no record: an intake is never written to disk.
- `token.set_credentials` appends one record of that kind. `audit verify`
  rejects one with a duration, or whose action is not exactly `kind`, a
  non-empty `id` and `credentials`, a list of non-empty ids, none twice, `[]`
  for none (C138). The vault page shows it as "Machine credentials changed ·
  {id} · now {credentials}", "now none" for `[]`.
- `credential.set_tokens` appends one record of that kind. `audit verify`
  rejects one with a duration, or whose action is not exactly `kind`, a
  non-empty `id`, and `add` or `remove` or both: each at least one token,
  sorted by unique non-empty id, each with exactly its `id` and a 32-hex-digit
  `stamp`, and no token in both. The vault page shows it as "Credential
  machines changed · {id} · given to {machines} · taken from {machines}".
- `credential.set_folder`, `token.set_label`, `credential.set_label`,
  `token.set_cidrs`, `token.set_alerts`, `credential.set_rules` and
  `credential.set_env` append one record of their kind.
  `audit verify` rejects one with a duration, or whose action is not exactly
  its members: `ids`, at least one, sorted by unique non-empty id, and a
  `folder` by the folder rule; a non-empty `id` and a `label` by the label
  rule (both set_label kinds); a non-empty `id` and `source_cidrs`, at least
  one canonical prefix; a non-empty `id` and `alerts_s` by the alerts rule
  (C179); a non-empty `id`, an `allow` list and an optional `ask` list with
  at least one allow or ask rule between them, a deny list and at least one
  injection, unchecked against the allowlist rules (C205). The
  vault page shows it as "Credential rules changed · {id} · now {n}
  allow rules, {n} deny rules, {n} injections"; a non-empty `id` and `env` by
  the D150 rule, sorted and unique, where a name C204 refuses in an action
  stays valid (C209), shown as "Credential placeholder names changed · {id}
  · now {names}".
- `vault.extend` appends one record of that kind with the new window's
  duration, like `vault.unlock`. `audit verify` rejects one signed by a passkey
  the log added without a wrapped vault key, one whose action is not exactly
  `kind` and a positive `duration_s`, and one whose duration differs from it.
  The vault page shows it as "Window extended".
- `ca.replace` appends one record of that kind (C521). `audit verify` rejects
  one signed by a passkey the log added without a wrapped vault key, one whose
  action carries any member other than `kind`, or one with a duration. The
  vault page shows it as "Proxy CA replaced".
- `jwt_trust.put` and `jwt_trust.remove` append one signed record each. `audit
  verify` rejects one signed by a passkey the log added without a wrapped vault
  key, one with a duration, or one whose action fails `jwt_trust` validation.
  Each verified `POST /v1/oidc/exchange` mint appends a `jwt_trust.exchange`
  record (no passkey id, nonce, assertion or duration; carrying `trust_id`,
  `issuer`, `sub`, `instance_id`, `agent_id`, `token_id`, `agent_addr`,
  `ttl_s`). The vault page shows them as "Cloud job saved", "Cloud job
  removed" and "JWT exchanged".
- A block's start appends a `block.start` record: time, kind and an action
  `{"agent_id", "instance_id", "kind": "block.start"}`, `instance_id` absent
  for a whole machine or cloud job, no passkey id, nonce, assertion or
  duration; `audit verify` rejects one that has any. A failed append starts
  the block anyway. `block.lift` appends one signed record of that kind.
  `audit verify` rejects one signed by a passkey the log added without a
  wrapped vault key, one with a duration, or one whose action is not exactly
  `kind`, a non-empty `agent_id` and an optional `instance_id`. The vault page
  shows them as "Block started" and "Block lifted".
- The vault page reads 50 records at a time of one view: vault and access
  changes (`fetch=exclude`, the default) or read-through fetches
  (`fetch=only`: `fetch.get` and `fetch.call`), so fetch records never push
  an access change out of view (D127), and loads older records with `Show older`
  via `before=<next_before>`.
- `scro-proxy audit verify` re-checks the chain.

## Deployment

- One static binary in a distroless image. `/data` is a volume. Proxy port 8080,
  vault port 8081, fetch port 8082.
- The vault listener terminates TLS when `SCRO_PROXY_VAULT_TLS_CERT` and
  `SCRO_PROXY_VAULT_TLS_KEY` are set. Otherwise it serves plain HTTP for a reverse
  proxy and logs a warning: the unlock body carries the vault key. Plain HTTP
  needs a loopback `SCRO_PROXY_VAULT_ADDR`, or `SCRO_PROXY_VAULT_PLAINTEXT=private-network`
  when the reverse proxy reaches it over a private (compose) network; otherwise
  `serve` refuses to start (D81). In plain-HTTP mode it answers only private
  peers; any other peer gets `403` and the connection closes (D98).
- The fetch listener answers only private peers (D99). `SCRO_PROXY_FETCH_ADDR`
  defaults to `127.0.0.1:8082`; a compose file sets `:8082`.
- Configuration is environment variables (`internal/config`), plus the optional
  fetch-lists file named by `SCRO_PROXY_GATES_FILE`, reloaded on `SIGHUP`.
- The vault page is served on its own `https` DNS name (D41). `localhost` and IP
  origins are refused, so an SSH tunnel needs a real name and certificate too.
- `SCRO_PROXY_UI_ORIGIN`, optional, is the gate process's UI origin: `https`,
  or `http` on a loopback host. `serve` stops when its host is the vault host
  or a name below it, since a page there could claim the vault's RP ID.
  `GET /v1/status` reports it. After a gate ceremony the vault page's only
  link goes back to it, and a sign-in returns to its `/signin`.
- `SCRO_PROXY_VAULT_TRUSTED_PROXY`, optional, is the reverse proxy in front of
  the vault listener, one loopback or private address. Only from that peer
  does the vault listener read the client address from the rightmost
  `X-Forwarded-For` entry, for the approver's address on the vault page.

## MCP OAuth 2.1 broker

The proxy process hosts a two-leg federated OAuth 2.1 broker
(`internal/mcpoauth/`, `internal/oauthcache/`, `C-mcp-oauth-custody`):

- `POST /v1/mcp/enroll-intent` on the agent host (non-ephemeral machine token,
  unlocked vault, 15-minute TTL, capped at 16 active hosts per token) marks an
  unenrolled HTTPS MCP host for TLS termination for that machine token only.
- Leg 1 serves RFC 9728 Protected Resource Metadata, RFC 8414 Authorization
  Server Metadata, `/register` (accepting only loopback or
  `https://antigravity.google/oauth-callback` redirect URIs), `/authorize`, and
  `/token` (PKCE `S256`, `scro-mcp-<cred_id>` placeholders, HTTP `503` while
  locked, never `401`).
- Leg 2 discovers upstream PRM/AS metadata and exchanges/refreshes tokens
  inside proxy RAM through `dialPublic` (the network guard SSRF checks),
  sealing the immutable enrollment root as a `keybox` credential offer and
  persisting rotated tokens to `oauth_sessions.json` before attaching.


## Breach canaries and security incidents

Gated behind `SCRO_PROXY_BREACH_CANARIES=on` (default `off`). When `off`, the
server does not open `internal/canaries`, creates no `canary-meta.key`,
`canaries.json`, or `security-incidents.json`, leaves canary interfaces untyped
`nil`, returns `404 breach_canaries_disabled` on `/v1/canaries`, canary admin
actions, and `/v1/forwarder/canary-*`, and returns `200 {"events":[]}` on
`GET /v1/canary-events`.

When `on`, `internal/canaries` persists `security-incidents.json` and `canaries.json`
sealed under `canary-meta.key` (separate from `device-meta.key` and
`vault_key`), usable while the vault is locked. `Proxy.handleConnect` checks
enrolled proxy-token decoy HMACs before token lookup (returning exact `407`
`tokenRefusal`) and records calibrated `anomaly.key_proof` /
`anomaly.source_cidr` alerts after bearer authentication. `Proxy.serveRequest`
checks decrypted auth headers for placeholder decoy HMACs before credential
matching (returning mundane `401 Unauthorized` with zero gate or upstream call)
and serves root-key-authenticated `POST /v1/forwarder/canary-*` routes, which
also require per-request ECDSA P-256 `X-Scro-Forwarder-Timestamp`,
`X-Scro-Forwarder-Nonce`, and `X-Scro-Forwarder-Signature` headers (±300 s
skew, bounded replay cache).

## Named PostgreSQL operations (`internal/pgbroker`)

`pg.scro.agent` is permanently reserved on the proxy listener. With
`SCRO_PROXY_PG_BROKER=off` (default), requests fail closed with
`503 SCRO_PG_UNAVAILABLE`. With `on`, `internal/pgbroker` serves Streamable
HTTP MCP calls against passkey-enrolled `pg.target.v1` records stored in
`state.json`. Every call uses a fresh `pgx.ConnectConfig` connection (no
`pgxpool`), verifies role separation and `pg_catalog` view/function SHA-256
digests, refuses blocked local endpoints, dials through the
corporate upstream proxy when one is configured, closes preflight connections before calling `POST /v1/authorize-action`,
and clears in-memory rate/semaphore state on `Vault.OnClose`.

## SSH logins (`internal/sshbroker`, `internal/sshkey`)

`ssh.scro.agent` is permanently reserved on the proxy listener. With
`SCRO_PROXY_SSH_BROKER=off` its routes answer `503 ssh_broker_disabled`. With
`on` (default), `internal/sshbroker` signs SSH logins as
`../../docs/design/ssh-keys.md` describes. Waiting logins, their nonces and
verified grants live in memory. `Vault.OnClose` clears them. The start of a
machine's block clears that machine's, and a session group's block that group's;
a block of one session ends its waiting logins and no grant. `internal/sshkey` parses and signs with the
standard library alone.

A blind tunnel refuses SSH, on port 22 and on an `SSH-` version string on any
port, for a token that may use an SSH key, and for every token with
`SCRO_PROXY_BLOCK_BLIND_SSH=on` (default `off`).
