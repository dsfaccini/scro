# UI merge: phase 4

Status: step 1 of the landing order is built (C16). Step 2 is built: its proxy half (C19), the relay's ten names, the request record, the assertion check, the approver's address and the vault page's ceremonies, and its gate half (C21). Step 3, the intake, is built: the proxy half (C25), `scro import` (C26) and the seam e2e's intake scenario (C27). Section 8, passkey offers, is built (C24). Sections 1, 2, 5, 6 and 7 are signed off by the gate PM. Phase 4 of `gate/docs/design/scro.md` §14:
option A of §8 (C3), one passkey list (C2), one setup code, and the intake
(C6). Terms are in `../GLOSSARY.md`. The proxy PM owns this design; the gate
PM owns "What the vault page renders" and signs off the seam changes.

## Today

- The proxy process runs its ceremonies on the vault page, at the vault
  origin, with its own passkey list (`docs/ARCHITECTURE.md`, "Admin API").
- The gate process runs its own, on the gate origin under `SCRO_GATE_RP_ID`,
  with its own `passkeys` table: setup, sign-in, recovery, approval sign,
  frozen-branch lift, policy sign, passkey add and remove
  (`gate/apps/web/src/server/webauthn.ts` and the routes under
  `gate/apps/web/src/routes/api/`).
- The gate deletes a removed passkey's public key, so no stored signature can
  be checked again after its key is removed (`server/passkey-store.ts`).

## Target

- **Every WebAuthn ceremony runs on the vault page.** The RP ID is the vault
  host (proxy D41). The UI origin never calls WebAuthn.
- **One passkey list, kept by the proxy process** under record MACs (proxy
  D48, D76, D82). The gate process reads its public keys over the seam.
- **One setup code:** the proxy process's `vault.setup`.
- **The gate keeps every decision it makes today.** It issues the challenge
  for each of its ceremonies and verifies the assertion. Only the page and
  the passkey list move.

## 1. Passkeys

- **Kinds** (C2), with no new record member: a passkey with a PRF salt and a
  wrapped vault key `unlocks`. One without them `approves only`. Today's
  records are all `unlocks`, so their record MACs and the canonical form stay.
- `passkey.add` takes an `approves only` passkey without `prf_salt` and
  `wrapped_vault_key`. That takes 3 taps: create, possession, and the
  assertion of an `unlocks` passkey. Today's `unlocks` add takes 4–5.
- An `approves only` passkey may sign any change that needs no vault key,
  except `passkey.add`, `passkey.remove` and a change that widens access
  (C275), every gate ceremony except a policy version and an early lift of a
  freeze (G3, `docs/design/jwt-trust.md` §5), and the proxy process's own
  early lift of a block, `block.lift` (C-machine-block). It can never
  unlock. The first passkey, from
  `vault.setup`, `unlocks`.
- **The seam read:** `GET /v1/passkeys` on the fetch listener, with the seam
  secret. It returns `{passkeys: [{credential_id, public_key (SPKI), alg,
  kind, created_at}]}` for the current list, and only reads the list.
  - Only records whose record MAC verified are served, because those MACs need
    the vault key (proxy D48, D76). The proxy process keeps in memory the list
    as last verified while unlocked, and updates it on every verified passkey
    change. While locked it serves that list, without a passkey removed while
    locked (C-cancel-while-locked). After a restart, before the
    first unlock, it answers `503`. It never serves an unverified record:
    a `state.json` writer could add their own signer that way.
  - **Fail closed:** when the read fails, every gate verification fails,
    approvals, policy signing and sign-in included.
  - **Residual risk, beside C3's:** the gate process now trusts the proxy
    process for which public keys exist; today it keeps its own registry.
    Whoever can answer this read as the proxy process can make the gate accept
    their passkey for approvals and policy signing. The seam secret and the
    compose network bound who can answer. A compromised proxy process already
    holds every credential while unlocked; this adds the gate's policy on top.
- **What the gate does with it:**
  - It reads the list for every verification. A removed passkey stops
    signing gate ceremonies at once.
  - It stores the signer's SPKI with every signature it keeps (policy
    versions, approvals, changes). An old signature then verifies with no
    list at all.
  - It ends a session and the push subscriptions signed in with a passkey
    that left the list.
  - It verifies against SPKI (`docs/formats.md`), so it converts SPKI to COSE
    for `@simplewebauthn/server`, or checks the signature with WebCrypto.
- **Sign count:** each process keeps its own last-seen count per credential
  id and refuses a decrease (`proxy/internal/webauthn`
  `ErrSignCountRegression`). Interleaved ceremonies only increase it.

## 2. The relay

- The vault page calls `POST /v1/relay/{name}` on the vault listener. The
  proxy process forwards it to `{SCRO_PROXY_GATE_URL}/v1/vault/{name}` with
  the seam secret as the bearer. `{name}` must be on a fixed list in the
  proxy process; any other name gets `404`.
- **Request:** a JSON body of at most 64 KiB, the gate's own API bound
  (`proxy/docs/vault-relay.md` §1); a bigger one gets `413` before anything is
  forwarded. The proxy drops every browser header but `content-type` and adds
  `X-Scro-Vault-Origin`, the configured vault origin. The browser's cookies
  never reach the gate process. The gate refuses a call whose
  `X-Scro-Vault-Origin` differs from its own `SCRO_GATE_VAULT_URL`.
- **Response:** status, plus a JSON body of at most 1 MiB. The gate's status
  and its `{error, message}` body pass through unchanged. Any other content
  type, a bigger body, a connection error or a timeout gets `502`. The relay's
  timeout is 30 s, above the 15 s `approval.finish` may wait. Response
  headers, `Set-Cookie` included, are never relayed.
- The relay's own refusals (`404` for a name not on the list, `413`, `502`,
  `503` with no gate process) use the same `{error, message}` shape, so the
  page handles every refusal one way.
- The name list is the one in `proxy/docs/vault-relay.md` §1: `approval`,
  `approvals`, `policy`, `unfreeze` and `signin`, each `.begin`
  and `.finish`.
- The proxy process parses neither body (C3, proxy D26), but for the
  `assertion.rawId` of a finish the gate answered `200`, whose passkey's read
  cookie it sets (C302). The gate process
  serves no byte on the vault origin that the page runs; the page renders
  relayed JSON as text through Trusted Types.
- `/v1/vault/*` on the gate process takes only the seam secret.
  `gate/deploy/Caddyfile` already answers `404` for `/v1/*` on the gate host.

## 3. Ceremonies on the vault page

| Ceremony | Hand-off from the UI origin | What the page signs |
|---|---|---|
| sign-in (`ui.session`) | `#signin=<nonce>` | the `ui.session` change: a challenge nonce and the UI origin; the gate binds it to the hand-off nonce |
| approval sign | `#approval=<approval id>` | `challengeDigest({intent, grantScope, nonce})` |
| approval group sign (C487) | `#approvals=<approval id>,<approval id>[,…]` | SHA-256 of the approval group change: each member's id and its `challengeDigest` with no grant |
| policy version sign | `#policy=<draft id>&return=<return path>` | the `policy.version` change |
| frozen-branch lift | `#unfreeze=<pr repo>/<pr>/<frozen at>&return=<return path>` | the `branch.unfreeze` change |
| passkey add or remove | `#passkeys` | the proxy process's own change |

`#machine=<machine name>[&instance=<instance id>][&return=<return path>]` is a link, not a hand-off: it
shows the machine, whose lock icon blocks it or lifts its block with the
proxy process's own change, `block.lift` (C-machine-block).

The gate issues the nonce and the canonical change. The page computes the
digest from them itself and builds the assertion options
(`proxy/docs/vault-relay.md` §1). The gate rebuilds the same digest at finish.

- The hand-off rides the URL fragment, so no access log records it. The
  vault page reads facts by object id through the relay with a vault read
  cookie. A browser that needs a read tap stays on the same fragment and
  starts the review after the tap. Direct TLS peers in a configured private
  approval range can open an approval link immediately.
- After a tap, the vault page links back only to a page on
  `SCRO_PROXY_UI_ORIGIN`, a new proxy setting, and never to a URL from the
  request: the hand-off's return path, a path of letters, digits, `_`, `-`
  and `/` only, which an unlock hand-off names (C178) and a policy version or
  a lift may name in `&return=` (C181); for an approval,
  `/approvals/<id>/next`, which goes on to what waits (C217), and for an
  approval group, its first member's; else `/`.
- **Sign-in**, as scro.md §8 confirmed:
  - The gate returns a one-time code, valid 60 s, in the return URL's fragment.
  - The UI origin posts it back with the nonce cookie it set before sign-in.
  - The gate then sets the session cookie on the UI origin only.
  - The session approves nothing itself.
- Deny, grant revoke and the other narrowing actions stay
  session calls on the UI origin; blocking a machine is a call on the vault
  origin (`docs/ARCHITECTURE.md`, "Blocks"). None of them uses WebAuthn today
  (`server/approvals/handlers.ts`).

## 4. What the vault page renders

The gate PM's section, in `gate/docs/design/vault-page-rendering.md`:

- each ceremony's facts;
- which of them the vault page checks against the proxy process's record of
  the authorize call: machine name, gate, method, the URL byte for byte against
  intent v3's `request.sentUrl`, body SHA-256 and truncation, and the
  credential id among the candidates (rendering §2);
- the size bounds;
- how a gate module supplies its renderer data (the C12 interface point).

The relay's 1 MiB response bound must cover the largest of them.

The proxy process's side of it, built in step 2:

- **Request record:** every member of the authorize call but the body and
  the credential stamps (`docs/seam.md` §1), plus arrival time and whether
  the call is held. The table is in memory, bounded, and each record lives
  1 h from its call (gate D56). The vault page reads one with
  `GET /v1/requests/{request_id}` under the same read authorization as the
  approval. A record that is gone, after an eviction or a
  restart, gets `404`, and the page refuses the tap. The gate's restart check
  then ends the approval within a minute, and the agent's next try opens a new
  one; a retry before that joins the approval and names its own record (C21).
  A record is never logged, since it holds a query string and header values.
- **The approver's address:** the page compares the record's `agent_addr`
  with the address the vault listener sees. Behind Caddy that is Caddy's own
  address. So the vault listener takes the client address from
  `X-Forwarded-For` only from a private peer that `SCRO_PROXY_VAULT_TRUSTED_PROXY`
  names, and otherwise reports none.
- **Assertion options:** the page builds them itself. The challenge is the
  digest it computes from the canonical change, `allowCredentials` is the
  proxy's list, the RP ID is the vault host, and user verification is
  required. The gate supplies only the canonical change and its nonce.
- **Base policy check:** `POST /v1/verify-assertion` with `{challenge,
  assertion}`. It runs `internal/webauthn` against the current list: type,
  challenge, vault origin, RP ID hash, UP and UV. It changes nothing and
  checks no sign count, since an old assertion's count is old. It answers
  `{verified, credential_id, kind}`. A key since removed does not verify. The
  proxy never parses the gate's change: the page sends the digest.
- **Vectors:** one `docs/testdata/render-model.json`, which the vault page's
  tests and the gate's `present` tests both read in place. The gate
  workflows list its path (root `AGENTS.md`, "CI").
- **Links:** the vault page links only to pages on `SCRO_PROXY_UI_ORIGIN`,
  the page of the object it handed off: an approval's done view goes back
  to `/approvals/<id>/next`, which goes on to the next request or the list
  (C217), and a refused approval offers Deny on scro, `/approvals/<id>`, and
  Back to scro, `/approvals` (C180).

## 5. Guards that hold option A

- **Proxy start-up:** `serve` stops when `SCRO_PROXY_UI_ORIGIN`'s host equals
  the vault host or ends in `.` plus the vault host. Such an origin could
  claim the vault's RP ID.
- **UI origin:** `Permissions-Policy: publickey-credentials-get=(),
  publickey-credentials-create=()` on every gate response for that origin. A
  compromised UI then cannot call WebAuthn at all.
- **Vault page:** its CSP gains `worker-src 'none'`, so nothing can register
  a service worker on the RP ID. The vault listener answers `404` for
  `/.well-known/webauthn`, with a test that pins it.
- **Web Push:** subscriptions and the service worker stay on the UI origin.
  A notification opens the UI, which hands off to the vault page.

## 6. What goes on the gate side

- The `passkeys` table, the setup code and `/setup`, `/api/login/*`, and
  `/api/passkeys/*`.
- The gate's RP ID setting.
- The recovery code and `/recover`: the product owner dropped them (open
  question 1, closed).
- The gate is set up once the proxy process's list holds a passkey.

## 7. The intake

As scro.md §11 and C6 describe. The proxy process's parts:

- the `intake.open` change;
- `/v1/intake/` on the agent host;
- the `intake` member of `credential.put_many`, absent when empty, so that
  today's vectors stay valid;
- HPKE in `vault.js`, with RFC 9180 vectors in `docs/formats.md`.

The gate side builds `scro import` in `gate/apps/cli`.

## 8. Passkey offers, for the canary only

The canary runner approves with a software passkey. After C20 that passkey
must be an `approves only` passkey in the proxy process's list, on a vault
whose `unlocks` passkey is the person's phone. A passkey offer adds it with
one tap and no copy-paste.

- `SCRO_PROXY_PASSKEY_OFFERS`, `on` or `off` (default). Any other value stops
  `serve`. With `on`, `serve` logs a warning at start and `GET /v1/status`
  reports `passkey_offers: true`, which the vault page shows. A production
  deployment never turns it on.
- `scro-proxy-testkit offer --name <name> --state <file>`:
  - makes a software P-256 key;
  - calls `POST /v1/passkey-offers` on the vault listener with `{name,
    registration}` (attestation `none`, the private-peer rule as for every
    plain-HTTP vault listener call), and gets `{offer_id, challenge, code}`.
    The challenge is the SHA-256 of a fixed label, the offer id and the
    public key;
  - signs possession over that challenge and posts it with `POST
    /v1/passkey-offers/{offer_id}/possession`;
  - writes the key to the state file with mode `600` and prints the code.
- The proxy process keeps one offer in memory for 10 minutes. A second offer,
  or one with the routes off, gets `409` or `404`.
- The vault page's Passkeys section shows the pending offer's code first, its
  `approves only` kind, and its name as text scro did not check. The person
  checks the code against the testkit's output and taps once with an
  `unlocks` passkey.
- That `passkey.add` gains an `offer` member: the offer id. It names the
  offer's public key, carries no PRF salt or wrapped vault key, and is always
  `approves only`. The proxy process accepts the offer's possession in place
  of possession over the action's challenge: it proves the key is held and is
  bound to the same public key. The offer closes on commit.
- A passkey offered without an unwrap key, such as the canary's, can
  approve, but never unlock, add or remove a passkey
  (C2), make a change that widens access (C275), sign a policy version (G3),
  lift a block or a freeze early (`docs/design/jwt-trust.md` §5), or change a
  cloud job (`checkSignerKind`). Its private key sits on disk in the testkit
  state file, so `gate/agent_docs/canary.md` says three things:
  - that file is mode `600` and lives only on the canary box;
  - offers are never turned on in a production deployment, which
    `gate/docs/deploy/vm.md` also says;
  - when the canaries stop, the person removes the runner passkey with one
    `passkey.remove` tap.
- A joint e2e case covers the offer and the canary's first approval. The base
  policy check through `POST /v1/verify-assertion` gets its first joint e2e
  caller there.
- As built (C24): the offer opens only while the vault is unlocked and lives
  in that window, so a lock or the window's end closes it; a possession that
  does not verify closes it too. `GET /v1/passkey-offers` lists the offer once
  possessed, for the vault page and the testkit's wait. The page derives the
  code itself from the offer id and public key its tap signs, and its
  dismiss hides the offer on that page only. The add names exactly the
  offer's credential id, name, public key and alg. The testkit also takes
  `--admin`, `--origin` and `--timeout`, and waits until the passkey is on
  the list (`proxy/agent_docs/local-e2e.md` §7). The joint e2e is
  `gate/e2e/src/passkey-offer.test.ts`.
- Since C412 the notice read lists the possessed offer (`docs/seam.md` §10),
  so the gate pushes "A passkey offer waits" with its code, opening the
  Passkeys view, and lists it under Now's Waiting for you.

## Migration

- The proxy process's records keep their format, so the canary's coming
  fresh setup carries over to phase 4.
- The gate drops its passkeys, and the person signs in with the vault's
  passkey.
- There are no outside users (C9).

## Landing order

1. **Proxy only:**
   - passkey kinds;
   - `GET /v1/passkeys`;
   - `SCRO_PROXY_UI_ORIGIN` and its guard;
   - `worker-src 'none'` and the `/.well-known/webauthn` test;
   - the relay, with an empty name list.
2. **Both sides, one breaking series:**
   - the gate's `/v1/vault/*` and verification against the proxy process's
     keys;
   - the relay's name list;
   - the vault page's ceremonies and rendering;
   - the UI hand-offs and `Permissions-Policy`;
   - removing what section 6 lists.
   - The seam e2e and the browser checks pass.
3. **The intake.**

Each step updates the CE it touches: `docs/seam.md`, `docs/ARCHITECTURE.md`,
`docs/formats.md`, both `AGENTS.md`, the root `GLOSSARY.md` (passkey kind,
relay, hand-off), `docs/how-it-works.md`, and a C entry per step.

## Open questions for the product owner

1. **Gate recovery code. Closed: the product owner dropped it.** Proxy D124 gives the vault no recovery path. With
   one list, the gate's console recovery code could register a passkey only by
   letting the gate add to the proxy process's list without an assertion.
   Every other change needs one. Proposal: drop it. Losing every passkey then
   means a fresh setup, as `proxy/docs/deploy.md` "Lost passkeys" already
   says.
