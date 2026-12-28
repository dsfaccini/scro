# WebSockets on socket routes

The proxy process carries a WebSocket on a route that a rule opts in, for a
credential without a gate. It attaches the credential to the handshake and
then carries frames it does not judge. This design also opens the routes that
mint short-lived client secrets, under a lifetime cap or a warning, and
OpenAI's WebRTC calls, with SIP phone calls refused. Issue
[#20](https://github.com/dsfaccini/scro/issues/20) has the cause, the probes
and the decisions this design starts from. The decisions are C533 (carried
sockets), C534 (the lifetime cap and mint notes), C535 (calls and the SIP
call check) and C536 (deny notes).

Sources for every provider fact below: §12.

## 1. Terms

- **socket route**: a route that an allow rule with the method `WEBSOCKET`
  names. The proxy process carries a WebSocket only there.
- **carried socket**: one WebSocket the proxy process carries, from its
  handshake to its close.
- **lifetime cap**: the longest lifetime the proxy process lets a request ask
  for on a route that mints a client secret (§8).
- **mint note**: what a preset says about a route that mints a secret which
  works without scro, or starts a call whose audio flows outside scro
  (§8.3, §8.4). The vault page shows it as a warning.
- **SIP call check**: the check that refuses a request whose body may ask the
  provider to place a phone call over SIP (§8.4).
- **deny note**: what a preset says about one of its deny rules: why it
  denies the route, and what to do instead. The refusal prints it (§7).

"Relay" stays the vault listener's `POST /v1/relay/{name}`. Nothing here
uses that word.

## 2. What a carried socket changes

On every other request the credential rides one request, and the rules judge
that request. On a carried socket the credential rides the handshake only.
One allowed handshake opens a session, and the rules never see a frame of it.

So a route qualifies as a socket route only when its socket protocol carries
no operation that the credential's deny rules cover over HTTP: no key or
secret mint, no admin call. §9 checks each preset row against that test. A
credential with a gate never qualifies, because its gate decides each
operation and a socket would carry operations past it. Railway's
`graphql-transport-ws` socket takes a mutation in a `subscribe` message; Fly's
WireGuard socket hands over the org's private network.

## 3. Rules

A request is an upgrade when it carries an `Upgrade` header, whatever its
value. `allowlist.Request` gets a `WebSocket` flag; its method stays `GET`.

| Rule | Matches an upgrade when |
|---|---|
| allow | its methods name `WEBSOCKET`. `*` and `GET` never do. |
| deny | its host and path match, whatever its methods. |
| ask | as a deny rule matches. The upgrade is refused, not held: a client gives the whole opening 10 s (§11). |

A deny or ask rule ignores its methods for an upgrade because the socket
carries the operations of every method on its path: a `deny POST` on a route
forbids what a socket there would carry.

- A request that is not an upgrade never matches the method `WEBSOCKET`.
- Stores need no change. `allowlist.validateMethods` accepts the word, the
  record MAC covers it, and a proxy process without this design never matches
  it.
- The vault page's rule editor refuses a method outside `GET HEAD POST PUT
  PATCH DELETE OPTIONS WEBSOCKET *`, so a typo cannot be stored as a rule
  that never matches.
- A credential stored before this design keeps its rules (C317). It opts in
  through a visible change: the vault page offers the preset's new rules on
  the credential's row.

## 4. Handshake

`serveRequest` sends every upgrade to `serveUpgrade` after the token check,
on any host, so no upgrade goes upstream as a plain request. Steps, in order;
each refusal names its reason (§7). All but item 10's dial nothing.

1. **Well formed.** `GET`, HTTP/1.1; exactly one `Upgrade` value, `websocket`
   in any case, so an empty `Upgrade` is refused here; `Connection` holds the
   token `upgrade` and not `close`; exactly one `Sec-WebSocket-Version`, `13`;
   exactly one `Sec-WebSocket-Key`, 16 bytes in base64; no
   `Transfer-Encoding` and no `Content-Length` but 0; a query string that
   percent-decodes; a `Sec-WebSocket-Protocol` that is a list of tokens. A
   `Content-Type` alone is not a body: openai-python sends one.
2. **Exact target.** The target reproduces exactly, as on any request.
3. **A host that carries sockets.** The proxy process carries no socket on
   the agent host, a host of the sigv4 host table or the Google host table,
   a Google Workspace host, Google's token host, a host of the Azure host
   table, Entra's token host, `api.cloudflare.com`,
   `backboard.railway.com`, a host of the gate `fly`, `api.hetzner.cloud`,
   a host of the gate `slack`, a host a credential of the gate `ssbroker`
   names, any host a preset with a gate
   names (`presets.GatedHosts`, GitHub's among them), a git smart HTTP path
   or a pass route. The credentials of those hosts carry a gate, and the
   agent host and pass routes attach none. A host no preset names, such as a
   GitHub Enterprise instance's, passes here; step 5 refuses its gated
   credential.
4. **Match**, with `WebSocket` set. No socket route: refused, or the
   released-credential message replaces the refusal as on any request. A
   matching deny rule gives the deny-rule refusal, with its deny note where
   the preset has one (§7), and several credentials no placeholder picks the
   several-credentials refusal. This also ends today's
   silent downgrade, where an upgrade on a `GET` route went upstream as a
   plain `GET` and came back as the provider's 404.
5. **No gate, no ask rule.** A candidate credential with a gate, or a
   matching ask rule, refuses the upgrade.
6. **Injection.** The credential's injection on the host must put the secret
   in a header: `bearer`, `token`, `key`, `basic`, `header`, or `fields`
   with no query placement. `sigv4` signs one
   request and `google_oauth`, `azure_oauth` and `flyv1` attach what only a gated host takes,
   so each gets the existing no-injection refusal.
7. **Key position.** The placeholder of a credential the token may use,
   standing as a word in the query string, as sent or percent-decoded, or in
   `Sec-WebSocket-Protocol`, refuses the upgrade with a message that names the
   header the injection writes. A word is bordered by no letter or digit, so
   `openai-insecure-api-key.scro` holds the placeholder `scro` and `scroll`
   does not. The proxy process injects into headers only; without this check
   the placeholder reaches the provider and fails there with no `scro:`
   reason.
8. **Limits** (§6). The socket takes its slot here.
9. **The vault and the headers.** A locked vault refuses as on any request,
   and so do a forwarded or provider header sent twice and a proxy process
   that is stopping.
10. **Upstream request.** The forwarded and provider headers as today, plus
    `Upgrade: websocket`, `Connection: Upgrade`, and the client's
    `Sec-WebSocket-Key`, `Sec-WebSocket-Version` and `Sec-WebSocket-Protocol`.
    `Sec-WebSocket-Extensions` is left out, so no compression is negotiated:
    the scrub cannot read a compressed frame (D84), and every client tested
    goes on uncompressed. Then `Inject`. The request goes through
    `p.upstream`, which speaks HTTP/1.1 only. Once the connection is ready,
    the re-check of §6 runs, and a failure sends nothing on it (C-recheck-before-attach).
11. **Secret.** The opened secret is cleared when the round trip returns. Its
    wire forms stay for the scrub until the socket closes, and are cleared
    then.

### The answer

- **Not 101.** It goes to the client through `writeUpstream`, scrubbed, with
  its body, and the connection keeps serving. A provider's 401 reaches the
  client and the health record as on any request.
- **101.** Refused, and both connections closed, unless it carries `Upgrade:
  websocket`, a `Connection` with the token `upgrade`, the
  `Sec-WebSocket-Accept` the client's key requires, no
  `Sec-WebSocket-Extensions`, and either no `Sec-WebSocket-Protocol` or one
  the client offered. A proxy process that began to stop during the round
  trip closes the provider's connection and refuses with its restarting
  refusal.
- **The checks again.** The socket's authority may have ended during the
  round trip, so the re-check of §6 runs before the 101, and the socket moves
  to carrying. When either fails, the proxy process closes the provider's
  connection and refuses as the same check refuses a request: the vault
  refusal, the token refusal, the no-socket-route or deny-rule refusal, the
  latter without a deny note, or,
  for a changed credential, `409` `scro: the credential or its rules changed
  while this WebSocket opened; open it again`.
- The client gets `101 Switching Protocols` with `Upgrade: websocket`,
  `Connection: Upgrade` (exactly; some clients compare the whole value),
  the accept, the subprotocol if any, and the other response headers scrubbed
  as today.
- The health record keeps 101 as the last status, and the CLI reads it as a
  success. Three providers check the key after the 101 and refuse inside the
  socket (§9); the health record does not see those.

## 5. Carrying frames

`s.watch` is stopped first, as for a stream route: its goroutine reads the
same buffer.

- **Client to upstream: bytes.** Whatever `br` buffered, then a plain copy.
  The proxy process does not parse client frames: they are masked, they carry
  no credential it could inject, and the provider parses them.
- **Upstream to client: frames.** A reader of RFC 6455 frames, in the new
  package `internal/wsframe`.
  - It refuses a masked frame, a set RSV bit, an unknown opcode, a control
    frame over 125 bytes or fragmented, a close frame with a 1-byte payload,
    a continuation without a message, a data frame inside a message, and a
    64-bit length with its top bit set. Each closes the socket (1002 to the
    client).
  - Each data message runs through the socket's scrub reader, which starts
    afresh at the message's first frame and ends at its last, so a secret
    split across the frames of one message is still caught. A secret split
    across two messages, or across two control frames, is not: the scrub
    reads one message as it reads one HTTP answer.
    The released bytes go out as frames of at most 32 KiB: the first with the
    message's opcode, the rest continuations, FIN on the last. An
    intermediary may re-fragment when no extension is negotiated (RFC 6455
    §5.4).
  - A control frame's payload is scrubbed whole, as one buffer, then cut to
    125 bytes; a close frame's reason is cut on a UTF-8 boundary. A control
    frame between the frames of a message goes out as it arrives.
- **Writes to the client** go through one writer that holds a mutex per
  frame, so the proxy process's own close frame never lands inside another
  frame.
- **Fixed buffers each way.** The client's bytes pass through the
  connection's read buffer. The provider's pass through the frame reader's 32 KiB payload
  buffer and the socket's one scrub reader, which keeps its 32 KiB read
  buffer, its work buffer and its carry of the longest wire form less one
  byte for every message. A chunk is copied only to replace a wire form found
  in it. Nothing counts against the body budget.

## 6. Lifetime and limits

A carried socket runs on authority it got once. It closes when that authority
ends.

| Event | How the socket learns | Close to the client |
|---|---|---|
| The window closes (lock, expiry, restart) | `Vault.OnClose` | 1008, the message for `LockedBy()`, or an ephemeral token's own (§7) |
| The token expires | a timer at `ExpiresAt`, which runs the re-check, so a renewed token keeps the socket | 1008 |
| The token is revoked, loses the credential, or its address no longer fits | re-check every 30 s | 1008 |
| The credential's record changes, or the rules no longer allow the route | the same re-check | 1008 |
| The person blocks the machine, the cloud job or the run | the same re-check | 1008 |
| Shutdown | `p.stopping` | 1001 |
| No byte read from the provider or written to it for 10 minutes | the same 30 s tick, from the last byte | 1001 |
| The provider closes | its close frame, carried | the provider's close frame |
| A frame §5 refuses | the frame reader | 1002 |
| Either side's connection ends or fails | the copy ends | none: both connections close |

- **The re-check** runs what the handshake ran: `verifiedToken`, the blocks, then the
  match for the handshake's route with `WebSocket` set. Any refusal, another
  credential, or a change of the credential's stamp, record MAC or
  `UpdatedAt` closes the socket. So a new secret, a rule or injection edit,
  and a placeholder, env or folder edit each close it; a label edit, outside
  the record, does not.
- **The `Vault.OnClose` hook** runs under the vault's mutex. It only signals:
  it takes the socket registry's own mutex, marks each socket and returns.
  Each socket's goroutine does the closing and reads the cause from
  `LockedBy()` afterwards. No code calls the vault, the store or admin while
  it holds the registry's mutex.
- **The proxy process's own close** sets a 2 s write deadline on the
  client's connection, which also ends a frame write a slow client holds,
  closes the provider's connection, and waits for the frame reader to stop.
  When the reader carried the provider's close frame meanwhile, that frame
  ends the socket and the client gets no second one. Otherwise the proxy
  process writes one close frame to the client, with a 2 s write deadline of
  its own, and closes the client's connection. It sends the provider no
  close frame: it does not track where a client frame ends. Closing the
  provider's TLS connection sends its `close_notify`, which can take up to
  5 s against a provider that reads nothing.
- **After the provider's close frame** reaches the client, the socket waits
  up to 2 s for the client's answer to go upstream or for the provider to end
  its connection, then closes both.
- **The close reason** is at most 123 bytes of `scro: …`, and carries the
  phrase the agent skill keys on, such as `vault locked: its unlock window
  ended` (§7).
- **Shutdown** closes carried sockets at once. One cannot finish, and waiting
  would hold `termWG` for the full 20 s.
- **Tracking.** A registry on `Proxy`, under its own mutex, holds each
  carried socket with its token id, its state and the cause that ended it,
  and counts each token's sockets. A socket's state moves from opening to
  carrying, after the checks that precede the 101, to ending to closed. One
  refused before then moves from opening to closed, or through ending when
  the window closed during its round trip; one whose client is gone when the
  101 is written moves to ending. The upstream connection is
  closed by the socket itself: after a 101, cancelling the request's context
  no longer closes it.

Limits:

| Limit | Value | Over it |
|---|---|---|
| Carried sockets per machine token | 32 | `429` |
| Carried sockets per proxy process | 256 | `429` |
| Idle, no byte either way | 10 min, checked every 30 s | close 1001 |
| Frame the proxy process writes | 32 KiB | re-fragmented |

`429`, not `503`: `websockets` retries a 5xx.

## 7. Refusals, logs and messages

New refusal kinds in `refusal.go`, each with a row in the agent skill's "Act
on every proxy message" (C166). `{route}` is the method and the path without
query.

| Kind | Status | Message |
|---|---|---|
| no socket route | 403 | `scro: no rule allows a WebSocket on {route}; ask the person whether the token should open WebSockets on this route` |
| host or route without sockets (§4 step 3) | 403 | `scro: the proxy process carries no WebSocket on this host or route; this WebSocket is not available through the proxy process` |
| gated credential | 403 | `scro: the proxy process carries no WebSocket for a gated credential; this WebSocket is not available through the proxy process` |
| ask rule | 403 | `scro: the proxy process carries no WebSocket on a route that asks; this WebSocket is not available through the proxy process` |
| malformed handshake | 400 | `scro: not a WebSocket handshake the proxy process carries: {what}; check the client` |
| key position | 400 | `scro: send the key in the {header} header; the proxy process injects no key into a query string or Sec-WebSocket-Protocol` |
| bad 101 | 502 | `scro: the provider's WebSocket answer was not one the proxy process carries: {what}; tell the person the message` |
| token over its limit | 429 | `scro: this machine token already has 32 WebSockets open; close one, then open this one again` |
| process over its limit | 429 | `scro: the proxy process already carries 256 WebSockets; close one, or open this one again in a minute` |
| credential changed during the handshake (§4) | 409 | `scro: the credential or its rules changed while this WebSocket opened; open it again` |
| lifetime cap (§8.1) | 403 | `scro: {route} asks for a client secret that lasts {n} s; scro allows at most {cap} s, so send {field} of {cap} or less`, or one of the reasons of §8.1 |
| SIP call (§8.4) | 403 | `scro: {route} asks for a phone call over SIP, which no rule allows; send transport.type "webrtc", or hand the step to the person`, or one of the reasons of §8.4 |

`{what}` names the first fault, such as `the request is not HTTP/1.1` or
`Sec-WebSocket-Accept does not answer the key`. Every refusal carries a
status, a `Content-Length` and its usual per-host body.

The close reasons, each after `scro: `:

| Cause | Code | Reason |
|---|---|---|
| scro restarted | 1008 | `vault locked: scro restarted; run scro vault wait, then open the WebSocket again` |
| the window ended | 1008 | `vault locked: its unlock window ended; run scro vault wait, then open the WebSocket again` |
| the person locked | 1008 | the refusal's reason, `vault locked: the person locked the vault; …` |
| another lock | 1008 | the refusal's reason, `vault locked; …` |
| the token expired | 1008 | the refusal's reason, `machine token expired at {expires_at}; …` |
| the token is revoked or no longer fits | 1008 | the refusal's reason, `machine token expired or revoked; …` |
| the person blocked the machine, the cloud job or the run | 1008 | the refusal's reason, `the person blocked your requests until {until}; …`, the block's end rounded up to the minute |
| an ephemeral token's vault locked | 1008 | `vault locked; once it is unlocked, exchange a new JWT, then open the WebSocket again with the new token`, or, for the person's lock, `vault locked: the person locked the vault; stop and tell the person; once unlocked, exchange a new JWT` |
| an ephemeral token ended | 1008 | `this ephemeral token has ended; exchange a new JWT, then open the WebSocket again with the new token` |
| shutdown, an ephemeral token | 1001 | `the proxy process is restarting; once the vault is unlocked, exchange a new JWT, then open the WebSocket again` |
| no allow rule now | 1008 | `no credential allows this WebSocket now: no allow rule matches; ask the person whether the token should reach it` |
| a deny rule now | 1008 | `no credential allows this WebSocket now: a deny rule matches; it is not available through the proxy process` |
| the credential changed | 1008 | `the credential or its rules changed after this WebSocket opened; open it again` |
| shutdown | 1001 | `the proxy process is restarting; run scro vault wait, then open the WebSocket again` |
| idle | 1001 | `no byte either way for 10 minutes; open the WebSocket again when you need it` |
| a refused frame | 1002 | `the provider sent a WebSocket frame the proxy process does not carry; open the WebSocket again` |

Logs, with no frame, query string or header value:

- at the handshake, the request line with `decision=socket` and status 101;
- at the close, a line with `decision=socket_close`, `duration`,
  `bytes_to_upstream`, `bytes_to_client` (frame headers included),
  `closed_by` (`client`, `upstream`, `proxy`), `reason`, the cause's name,
  and `code`, the close code carried or sent. `closed_by` is `upstream`
  whenever the provider's close frame reaches the client first, also when it
  answers a close the client began.

### Deny notes

Anything scro denies tells the agent how to get unstuck. A preset carries a
deny note on a deny rule: why the rule denies the route, and, where there
is one, what to do instead, such as another route (`presets.DenyNote`). When
a deny rule refuses a request, or an upgrade at its match (§4 step 4), and
that rule, as stored, is one its credential's preset notes, the refusal
reads as below. A note on a host template, such as
`bedrock-runtime.{r}.amazonaws.com`, covers the rule stored for each real host
the template fills (`presets.Preset.DenyNoteFor`).

```
scro: no credential allows {route}: a deny rule matches: {why}[; {instead}]. The person can allow this route in Edit rules on the vault page.
```

A deny rule the person wrote, or one a preset carries without a note, keeps
the plain deny-rule refusal, and so does the re-check before the 101 and a
carried socket's close. The vault page never reads the notes. The
presets note the routes this design keeps denied (§8.3, §8.4):

| Preset | Route | Why | Instead |
|---|---|---|---|
| openai | `/v1/realtime/sessions/**` | it answers a client secret whose lifetime scro cannot cap | `use POST /v1/realtime/client_secrets` |
| openai | `/v1/realtime/transcription_sessions/**` | it answers a client secret whose lifetime scro cannot cap | `use POST /v1/realtime/client_secrets with session.type transcription` |
| openai | `/v1/realtime/calls/*/accept/**`, and the same under `/v1/live/sessions/*/` | it answers a SIP phone call | `phone calls stay outside scro` |
| openai | `…/reject/**`, both | it rejects a SIP phone call | `phone calls stay outside scro` |
| openai | `…/refer/**`, both | it transfers a SIP phone call to another number | `phone calls stay outside scro` |
| openai | the undocumented call routes (§8.4) | OpenAI documents no such call route | none |
| xai, both hosts | `/v1/realtime/calls/**` | it controls a call whose audio flows outside scro and may reach a phone number | none |
| deepinfra | `/v1/scoped-jwt/**` | it answers a token that works like the key without scro, for up to a year | none |
| deepinfra | `/v1/realtime/token/**` | it answers a token that works without scro for a time no one documents | none |
| elevenlabs | `/v1/convai/conversation/token` | it answers a WebRTC token that works without scro for a time scro cannot cap | `use GET /v1/convai/conversation/get-signed-url` |
| gemini | `/*/auth_tokens/**` | it answers an ephemeral token that works without scro for a time scro cannot cap | none |

## 8. Routes that mint a client secret

Decided on #20 (C534): a secret that works without scro for a short, bounded
time costs less than a real key on the machine. Three cases.

### 8.1 The request takes a lifetime: the lifetime cap

A table in the new package `internal/lifetimecap`, like `streamroute`: host,
method, path, the JSON field that holds the seconds, the cap, and whether the
field may be left out. It finds its routes and reads the field through
`internal/bodyfield`, the strict JSON walk it shares with the SIP call check
(§8.4). It applies to every credential on the host.
`serveCredentialed` checks it after `readBody`, before the gate and before
the secret is opened. A route matches as a deny rule matches its path, and
more broadly: the host in any case, with or without `:443` and a final dot;
the path percent-decoded, and decoded again wherever that forms another
`%XX`, split at `/` and `\`, with `.` and `..` segments applied, each
segment in any case and cut at a `.`, `:` or `;`. So no
spelling a server may route to the mint steps around the table.

| Route | Field | Cap | Left out |
|---|---|---|---|
| OpenAI `POST /v1/realtime/client_secrets` | `expires_after.seconds` | 600 s | allowed (default 600) |
| OpenAI `POST /v1/realtime/translations/client_secrets` | `expires_after.seconds` | 600 s | allowed (default 600) |
| xAI `POST /v1/realtime/client_secrets`, both hosts | `expires_after.seconds` | 600 s | allowed (default 600) |
| ElevenLabs `POST /v1/convai/realtime/client_secrets` | `expires_after.seconds` | 600 s | refused (no documented default) |

The cap is 600 s: the product owner's number on #20, and OpenAI's and
xAI's default.

The check refuses, with a `403` whose message names the fix:

- a request with a query string, even a bare `?`, a `Content-Encoding`, or a
  `Content-Type` that is not one `application/json` value in UTF-8 (a
  `charset` other than `utf-8` included), so the provider cannot read a
  lifetime from anywhere the check did not; an empty body may come without a
  `Content-Type`;
- a body that is not one JSON object in UTF-8, or that nests arrays and
  objects deeper than 64 levels;
- a body with a duplicate key on the field's path, or another spelling of a
  key there, such as `Expires_After`, `expiresAfter` or `SECONDS`, so the
  proxy process and a lenient provider cannot read two different values;
- a field that is not a whole number of seconds from 1 to the cap, or whose
  parent member is not an object;
- a missing field where the table refuses that. An empty body leaves it out.

With the SIP call check (§8.4), the E2B sandbox-create check (C-e2b-preset)
and `gcp.RefreshPlaceholder`, it is one of
the few places the proxy process parses a request body bound upstream
(`GLOSSARY.md`, "proxy process"). It
reads one number and changes nothing.

### 8.2 The lifetime is fixed and short: allowed, with a mint note

| Route | Lifetime |
|---|---|
| ElevenLabs `GET /v1/convai/conversation/get-signed-url` (both spellings) | 15 min to start a conversation |
| ElevenLabs `POST /v1/single-use-token/*` | 15 min, one use |

### 8.3 Long or unknown: denied in the preset, mint note when turned on

These stay deny rules in the preset. A person who removes one in Edit rules
sees the route's mint note before they sign.

| Route | Why |
|---|---|
| ElevenLabs `GET /v1/convai/conversation/token` | a WebRTC token of unknown lifetime |
| DeepInfra `POST /v1/scoped-jwt`, `POST /v1/realtime/token` | a year by default; undocumented |
| Gemini `POST /*/auth_tokens` | takes absolute times, up to 20 h; a cap on those is not in this design |
| OpenAI `/v1/realtime/sessions`, `/v1/realtime/transcription_sessions` | the old mint routes, with another body shape |

**The mint note.** `presets.Preset` gets a list of mint notes: method, host,
path, kind (`capped`, `fixed`, `unbounded`, `call`) and the seconds: the cap
for `capped`, the lifetime for `fixed`, the provider's default for
`unbounded` (DeepInfra's scoped JWT, 365 days), the longest a call lasts for
`call`; 0 when unknown. `GET /v1/presets` serves them as `mint_notes`, left
out for a preset with none. Before each change that stores rules, in the
store dialog, Edit rules and the row's preset update, the vault page shows
one warning for each note whose route the new rules let through and the
stored ones did not, never behind an info hint.

Text: `{route} gives the agent a secret that works without scro for up to
{duration}.` For `unbounded`: `… a secret that works without scro, with no
limit scro can set.`, or `… for up to {duration}, longer than scro caps.`
when the seconds are known. For `call`: `{route} starts a call whose audio
flows outside scro for the life of the call.`

### 8.4 Calls

Decided on #20 (C535): a WebRTC call is allowed with a warning, and a phone
call over SIP is refused.

- **WebRTC.** OpenAI's `POST /v1/realtime/calls`, which answers the
  browser's SDP offer, and a call's `POST …/hangup` are allowed. The call's audio and
  events flow between the client and OpenAI, peer to peer, outside scro for
  the life of the call, so each create route carries a `call` mint note,
  with no length: that the 60-minute session limit ends a call is
  unconfirmed. A realtime socket opened with `?call_id=` drives that call's
  events through scro: OpenAI's sideband, a server's control channel for a
  call whose audio runs over WebRTC, as intended.
- **SIP.** A call's `accept`, `reject` and `refer`, which answer an incoming
  phone call or transfer one to another number, are denied, and so are the
  same routes under `/v1/live/sessions/*/`. These routes OpenAI does not
  document are denied too: `/v1/realtime/calls/*`, a path three or more
  segments under `/v1/realtime/calls/`, and a method other than `POST` on
  `/v1/realtime/calls/*/*`. A `POST` to another action of a call,
  `/v1/realtime/calls/{id}/{action}`, stays allowed: a path pattern cannot
  deny every action but `hangup`.
- **GPT-Live.** `POST /v1/live/sessions` takes a call's transport in its
  body: `transport.type` `webrtc` answers a browser's offer, `sip` places an
  outbound phone call to `transport.destination`. Its route is the one row
  of the SIP call check, in the new package `internal/sipcall`, which runs
  after the lifetime cap, for every credential on the host, before the gate
  and before the secret is opened. It finds its route as the lifetime cap
  does, reads `transport.type` through `internal/bodyfield`, and lets a
  request through when the body leaves `transport` out or names `webrtc`. It
  refuses, with a `403` whose message names the fix: `sip`; a `transport`
  that is not an object, leaves its type out or names another type; and the
  query string, `Content-Encoding`, `Content-Type` and body faults of §8.1.
- **xAI.** `/v1/realtime/calls/**` stays denied on both hosts: a call's
  audio flows outside scro and may reach a phone number.

## 9. Preset rows

Each socket route was checked against §2. No socket below has a message that
mints a key, a secret or a webhook.

| Preset | Socket routes | Key is checked | Deny rules |
|---|---|---|---|
| openai | `/v1/realtime`, `/v1/realtime/translations`, `/v1/responses` | realtime: after the 101; responses: before | `/v1/realtime/**` narrows to `/v1/realtime/sessions/**`, `/v1/realtime/transcription_sessions/**` and the call routes of §8.4; `/v1/live/sessions/*/` `accept`, `reject` and `refer` are added. The row's preset update offers a stored key the narrowed rules, not the added ones |
| xai, both hosts | `/v1/realtime`, `/v1/responses` | before the 101 | `/v1/realtime/**` narrows to `/v1/realtime/calls/**` |
| deepinfra | `/v1/realtime`, `/v1/openai/realtime` | after the 101 | `/v1/realtime/**` narrows to `/v1/realtime/token/**` |
| elevenlabs | `/v1/convai/realtime`, `/v1/convai/conversation`, `/v1/text-to-speech/*/stream-input`, `/v1/text-to-speech/*/multi-stream-input`, `/v1/speech-to-text/realtime` | after the 101 (close 4001, 1008 or 1000) | the §8.1 and §8.2 routes go; `conversation/token` and `agents/*/link` stay |
| gemini | `/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent`, and the `v1alpha` one | after `setup` | unchanged |

- **Calls**: §8.4. A realtime socket with `?call_id=` matches the
  `/v1/realtime` socket route, and drives that call's events.
- **Tools inside a socket.** `session.update` on the OpenAI, xAI and
  ElevenLabs realtime sockets can add an MCP tool, which makes the provider
  call a URL the agent picks. `POST /v1/responses` already allows the same.
- **ElevenLabs agent conversations.** A private agent takes a signed URL
  (§8.2) in the query, not a key. The row carries that socket; whether the
  injected `xi-api-key` disturbs it is checked live.
- **A custom credential**, such as Deepgram, gets a socket route through
  Edit rules: `WEBSOCKET api.deepgram.com/v1/listen`.

## 10. What stays out

- Every credential with a gate: github, aws, gcp, googleworkspace, azure,
  cloudflare, railway, fly, hetzner, slack, ssbroker, polar. The hosts of §4 step 3 refuse an upgrade before the match; on a
  GitHub Enterprise host, step 5 refuses the gated credential. `railway
  logs` without `--lines` still fails.
- A credential whose injection is `sigv4`, `google_oauth`, `azure_oauth` or `flyv1`.
- The agent host, git smart HTTP paths and pass routes.
- Injecting a key into a query string, a subprotocol or a frame. ElevenLabs'
  `xi_api_key` in the first `stream-input` message stays a placeholder
  upstream.
- A `deepgram` preset, and a lifetime cap on Gemini's `auth_tokens`.
- A phone call: OpenAI's SIP routes and a GPT-Live session over SIP (§8.4),
  and xAI's calls.
- Reading frames to find a provider's refusal.

## 11. Clients

Tested against a local HTTPS proxy and TLS origin:

| Client | Through an `https://` proxy |
|---|---|
| Python `websockets` 15 asyncio | yes |
| Python `websockets` sync (15 and 17) | no: `SSLEOFError` after the CONNECT, unless the caller passes `proxy_ssl=ssl.create_default_context()` |
| Go `coder/websocket` | yes |
| Go `gorilla/websocket` 1.5, `x/net/websocket` | no |
| Node built-in `WebSocket` | yes, with `NODE_USE_ENV_PROXY=1` |
| Node `ws` | no |

So the sync clients of the OpenAI, ElevenLabs and Deepgram SDKs fail, and
Deepgram's async client has no proxy support. `websockets` gives the whole
opening 10 s (`open_timeout`), which is why an upgrade is never held.

## 12. Sources

- RFC 6455 §4.2 (handshake), §5.2 to §5.5 (frames, fragmentation, control
  frames), §7.4 (close codes); RFC 7692 §5 (declining an extension).
- OpenAI: the realtime and Responses WebSocket guides, the client secrets
  reference (`expires_after.seconds` 10 to 7200, default 600), the calls
  reference (create, accept, reject, refer, hangup), the WebRTC and SIP voice
  guides, openai-python 3.66.0 `resources/realtime/`, `resources/live/` and
  `types/live/live_create_params.py`.
- xAI: the realtime and ephemeral token pages (at most 3600, default 600),
  `@grok/sdk` 0.2.13 `src/types.ts`.
- DeepInfra: `docs.deepinfra.com/apis/realtime-transcription.md`, the
  scoped JWT reference.
- ElevenLabs: the AsyncAPI and OpenAPI specs, the agents authentication page
  (signed URL, 15 min), `elevenlabs` 2.82.0.
- Gemini: the Live API and ephemeral token pages, `google-genai` 3.8.0.
- Deepgram: the listen, speak and agent references, `/v1/auth/grant`.
- Clients: `websockets` 15.0.1, `coder/websocket` 1.8.16,
  `gorilla/websocket` 1.5.3, undici 7.30.2, `ws` 8.23.1.
- Go 1.27.4: `crypto/tls` `Conn.closeNotify` (the 5 s write deadline),
  `net/http` `readWriteCloserBody` (the switched connection).

## 13. Tests

- **allowlist.** An allow rule matches an upgrade only by `WEBSOCKET`; a
  deny or ask rule of any methods matches one on its host and path; a plain
  `GET` never matches `WEBSOCKET`; `MatchWithAsk` reports the deny rule that
  refused.
- **wsframe.** Every refused frame shape; a secret in one frame, split across
  continuation frames, and in a control frame; a control frame inside a
  fragmented message; output re-read by a test-only frame reader.
- **lifetimecap.** Each row; a duplicate key and another spelling of a key; a
  float, a string, 0 and cap + 1; a `Content-Encoding`; a body nested too
  deep; a missing field in both modes; the path spellings `Lookup` matches.
- **bodyfield** and **sipcall.** What `Read` finds and refuses; a WebRTC
  transport or none passes, and SIP, another type and each body fault are
  refused; the spellings `Lookup` matches; no route is a stream or pass
  route.
- **proxy**, with a TLS WebSocket upstream in the `proxy_test.go` harness:
  1. upstream sees the secret, the handshake headers, no placeholder and no
     `Sec-WebSocket-Extensions`; frames pass both ways;
  2. a 401 arrives scrubbed and the connection keeps serving;
  3. each bad 101 is refused and closed;
  4. each handshake refusal of §4 dials nothing;
  5. window close, token expiry, revoke, release, credential replace, a rule
     edit, idle and shutdown each close the socket with their close frame;
  6. the limits answer 429;
  7. client gone and upstream gone each close the other side, with no
     goroutine left under `-race`;
  8. the log lines carry no query, header value or frame;
  9. the wire forms are cleared at close;
  10. the re-check before the 101, the token's expiry timer, one close frame
      when the provider's arrives first, the close frame's own deadline, the
      placeholder as a word, and the gated hosts;
  11. the scrub keeps the same buffers across messages, and a secret split
      across two messages is not caught;
  12. a GPT-Live session over SIP and each SIP call fault are refused, and
      a noted deny rule refuses with its note.
- **presets.** The new rows; each remaining deny rule bites; no deny or ask
  rule covers a socket route; each deny note names one of its preset's deny
  rules.
- **e2e.** Python `websockets` and a Go client through `HTTPS_PROXY` to a
  local TLS echo.
