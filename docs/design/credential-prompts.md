# Credential prompts

Status: built (Q1–Q6 of §12, plus the `hetzner` gate with grants and
stop-asking rules for Hetzner server creates and deletes). Terms are in
`GLOSSARY.md`; §11 adds and amends some. Builds on
`docs/design/key-onboarding.md` (C219 to C222), C275 (gap G2 of
`docs/design/recovery.md`) and the ask rules of C486 (§6.2).

How an agent changes its own token's credentials, and gets one denied route
through once, without writing the person a procedure for the vault page. The
agent starts a prompt with the change filled in. The person signs it with one
tap.

## 1. The problem

A smoke test of a lockdown script, run from the Mac with its token
`zeppelin-claude`, needed:

- three test credentials (Hetzner Cloud, Tailscale, Cloudflare, labelled
  `bltest-…`) on the token for a run, and off it afterwards;
- one route a preset denies on a credential without a gate, Tailscale
  `DELETE /api/v2/device/{id}` for the test box's node, allowed once.

What scro offers an agent today (`origin/main` after C276):

- The vault page's link fragments are `#setup=`, `#mint=`, `#renew=`,
  `#offer=` and `#request=` (`parseLinkFragment` in
  `proxy/internal/admin/assets/vault.js`). None opens a token's credential
  list.
- No CLI command changes a token's credential list. `scro key request
  PRESET` asks for a credential of a preset; "Let it use this" opens Edit
  credentials with the first stored credential of that preset ticked
  (`storedOfPreset`, `handToEdit` in `app.js`).
- A route a deny rule matches answers `scro: no credential allows DELETE
  /api/v2/device/nX7kq2CNTRL: a deny rule matches; this route is not
  available through the proxy process`, and the agent skill says to hand the
  step to the person.

So the agent writes the person a procedure: "Tokens → zeppelin-claude → Edit
credentials → untick bltest-hetzner, bltest-tailscale, bltest-cloudflare",
and for the device, "delete it in the Tailscale admin console". The person
reads about 300 words over three screens to do what the agent already knew
(§7).

## 2. What the design keeps

- **Every change on the vault listener takes a passkey assertion** (proxy
  D7). Only a passkey that unlocks signs a change that adds a credential to a
  token; a change that only removes takes either kind (C486).
- **Narrowing is never harder than widening** (proxy D45).
- **A prompt appears only after an agent or the person asked for something
  specific**, and it says what it signs before the button (C176).
- **The prompt's content comes from the credential request the proxy
  process holds**, never from a link an agent wrote: any agent could name
  any token (`key-onboarding.md` §10).
- **Fewest words** (root `AGENTS.md`, "Text on screen").

## 3. Summary

| Need | Command | The person sees | Signs, with | The agent gets back |
|---|---|---|---|---|
| 1. Take credentials off | `scro key release ID…` | a notice, then one screen with the Remove boxes set (§4.5) | `token.set_credentials` with `request`, either passkey kind | the released ids, once the person signs; the env file rewritten |
| 2. Several changes, one prompt | `scro key request ID… --release ID…` | a notice, then one screen with the boxes set (§5.2) | `token.set_credentials` with `request`, a passkey that unlocks (C275) | the token's new list, once the person signs; the env file rewritten |
| 3. A denied route, once | none: the agent sends the request | a notice, the approval page, the vault page's approval with the device looked up (§6.3) | the approval, "just once", either passkey kind | the upstream answer of the held request, or `apr_…` for `scro wait` |
| 4. A key of a service with no preset | `scro key request custom …` | a notice, then the proposed hosts and rules in red above the paste box (§5.6) | `credential.add`, a passkey that unlocks | the placeholder names, once stored |
| 5. An obsolete credential gone | `scro key delete ID --reason …` | a notice, then the credential, the reason and the machines that use it (§5.7) | `credential.delete`, a passkey that may sign it today | exit 0 once deleted, 3 when kept |

The denied route needs ask rules and four additions to them (§6.2).

## 4. Taking credentials off: `scro key release`

### 4.1 The command

```
scro key release <credential id|preset>... [--timeout <duration>]
```

- Each argument is a credential id the token uses, or a preset: every
  credential the token uses on that preset's hosts (`presets.TokenUses`).
- `POST /v1/credential-requests {release}` on the agent host, with no
  `credentials`: a change request (§5) that only removes. It lives, closes and
  is answered as any other change request.
- The answer names the ids that would come off, and in `not_used` the names
  the token does not use. When the token uses none of them, the request is
  refused (`409 not_used`) and nothing opens.
- After the person signs, the CLI runs `scro setup env`.
- `POST /v1/credential-releases`, which older CLIs call, answers
  `409 approval_required` and changes nothing.

### 4.2 The person decides (C-key-release-approval)

The token is the machine's: every agent that uses it loses what one session
releases. So a release waits for a passkey, although it only narrows. A
passkey that approves only may sign it (C486), since it gives no access.

An agent that wants fewer credentials for one command asks no one:
`scro run --only <id> -- <command>` narrows that command alone.

### 4.3 What it signs

The person signs `token.set_credentials {id, credentials, request, stamp}`, as §5.3
describes. The proxy process never takes a credential off a token without a
signature. With `SCRO_PROXY_TOKEN_SET_CREDENTIALS=off` a release is refused
with `403 action_off`, since the person could not sign it.

An audit log written by an earlier version may hold
`token.release_credentials` records. `audit verify` takes them, and the vault
page's Audit view lists them as "Machine credentials released".

### 4.4 One token, every agent on the machine

- A release names its credentials, or a preset. There is no "release all".
- The CLI says every agent with the token loses them, before it waits.
- The proxy process keeps each release in memory for 1 h: token id,
  credential id, time, no secret. When a request of that token matches no
  allow rule and a released credential's rules would have matched, the
  refusal says so and names the way back, `scro key request <id>`.
- An agent that needs a list of its own needs its own token.

### 4.5 What the person sees

The key notice, `zeppelin-claude asks to release 3 credentials`, and a row
under Waiting on the Now page and the vault page. Review opens the screen of
§5.2 with the Remove boxes ticked: here a tick takes the credential away. **Remove 3 with passkey** signs it. **Reject**
ends the request with one tap and no passkey: it changes nothing.

### 4.6 What the agent gets back

| When | Text | Exit |
|---|---|---|
| signed | `Released … from zeppelin-claude.`, then how to ask for them back | 0 |
| none on the token | `zeppelin-claude does not use tailscale-p4m7c2xd. Nothing changed.` | 0 |
| not yet | `Not released yet: the token still uses them. The request stays open until 13:03. Run the same command again to keep waiting.` | 2 |
| rejected | `The person rejected the release. Nothing changed.` | 3 |
| the person kept some | `The person kept …`, after what was released | 3 |
| vault locked | `The vault is locked, so nothing attaches now, but the token still lists them. Run this again once the person unlocks it.` | 1 |
| unknown name | `No stored credential or preset is named tailscal.` | 1 |

## 5. Several changes in one prompt: `scro key request` by ids

### 5.1 The command

```
scro key request <preset> [--timeout <duration>]
scro key request <credential id>... [--release <credential id|preset>...] [--timeout <duration>]
```

- The first form is today's (C222).
- The second asks for stored credentials by id, and may name credentials to
  release at the same tap: one change, so other agents on the token never
  see half of a swap. A release alone is `scro key release` (§4).
- `POST /v1/credential-requests {credentials, release}` on the agent host.
  The box keeps them with the request: sorted, unique, each stored; the asked
  ones not on the token yet, the released ones on it. One open request by id
  per token: asking again with the same sets returns it, with others replaces
  it. At most 16 requests, 1 h each, as today.
- Unknown id: `400 unknown_credential`. An id is not a secret (each
  placeholder holds one), and an agent that names a credential it never used
  gains nothing: the person sees which one and decides.
- With `SCRO_PROXY_TOKEN_SET_CREDENTIALS=off`, `403 action_off`: the person
  could not sign it.
- **The ids an agent knows.** Those its token holds (`scro whoami` lists
  them, §9), those `scro key release` printed, and those its instructions
  name. A token never lists the vault's other credentials.

### 5.2 What the person sees

The key notice: `zeppelin-claude asks to change its credentials`, body `Add 3,
remove 3 on the vault page.`, opening `#request=<request id>`. The Now page
lists it under Waiting for you with Review (C260).

The vault page reads the request (`GET /v1/credential-requests/{id}`, now with
`credentials` and `release`) and shows one screen, from the prototype (§7):

```
Change zeppelin-claude's credentials
zeppelin-claude asked at 12:03.

Add
  [x] bltest-hetzner     hetzner-cloud-k3n9x2ab
  [x] bltest-tailscale   tailscale-p4m7c2xd
  [x] bltest-cloudflare  cloudflare-w8h3n6ka
Remove
  [ ] hetzner-cloud
  [ ] tailscale
  [ ] cloudflare
> Other credentials: 3 stay on, 0 off

Lets zeppelin-claude use 3 more and stop using 3.
[ Add 3, remove 3 with passkey ]
Then confirm with a passkey that unlocks: iPhone.
[ Reject ]

> Everything the passkey signs
```

- The boxes start as the agent asked. Every box stays editable; the line and
  the button follow the boxes. The fold of other credentials holds their
  boxes too.
- The button opens the passkey prompt from the click, as the store screen
  does (`storeKey`): no tap dialog.
- No second confirmation (D92's checkbox): the widening is the screen's
  subject, its first section and its button, as K2 decided for
  `credential.add`. Q2 asks.
- Done, in place of everything: `zeppelin-claude now uses bltest-hetzner,
  bltest-tailscale, bltest-cloudflare and 3 others. It picks up the names at
  its next scro run.` and **Done**.
- Reject ends it (§5.5). Leaving the page keeps the request open until its hour
  ends.

A flow `changeCredentials` in `ui-flows.js`: `reading` → `ready` →
`prompting` → `saving` → `done` or `failed`; `reading` or `ready` → `gone`
when the request closed or the token's list already matches it.

### 5.3 What the person signs

`token.set_credentials {id, credentials, request, stamp}`:

- `credentials`, the token's whole list as the screen sets it, from the
  stored list the page read;
- `request`, the credential request's id: a new member, absent otherwise, so
  every other `token.set_credentials` keeps its canonical form, as `offer` in
  `credential.add`.
- `stamp`, the token stamp the page read with the list. The list replaces the
  stored one, so a token that changed since is refused (`409 token_changed`) and
  the page reads it again.

A passkey that unlocks signs it (C275). The commit checks the request is open
and names this token, closes it as decided, and keeps the token's new list
readable until the request's hour ends, as an offer's `stored`.

### 5.4 What the agent gets back

The CLI reads `POST /v1/credential-requests/result` every 2 s up to
`--timeout`, 100 s unless set. The request is decided when the person signed
it, or when the token's list holds every asked id and no released one.

```
$ scro key request hetzner-cloud-k3n9x2ab tailscale-p4m7c2xd cloudflare-w8h3n6ka --release hetzner-cloud tailscale cloudflare
Asked the person to add 3 credentials and remove 3. Waiting up to 100 s.
zeppelin-claude now uses hetzner-cloud-k3n9x2ab, tailscale-p4m7c2xd, cloudflare-w8h3n6ka, and no longer hetzner-cloud, tailscale, cloudflare.
~/.config/scro/env: HCLOUD_TOKEN, TS_API_KEY, CF_API_TOKEN, CLOUDFLARE_API_TOKEN now hold the new placeholders.
Run commands that need them as scro run -- <command>.
```

| When | Text | Exit |
|---|---|---|
| decided otherwise | `The person changed it otherwise: zeppelin-claude does not use tailscale-p4m7c2xd.` then the list | 3 |
| rejected | `The person rejected the change. Nothing changed.` | 3 |
| not yet | `Not decided yet. The request stays open until 13:03. Run the same command again to keep waiting.` | 2 |
| closed | `The request closed: the vault locked. Ask again once it is unlocked.` | 1 |

Exit codes as `scro wait`: 0 as asked, 2 pending, 3 decided otherwise.

### 5.5 Reject

A change request, a custom request (§5.6) and a delete request (§5.7) carry
**Reject** on the vault page. It calls `DELETE /v1/credential-requests/{id}`,
which takes a reader and no assertion: it ends what waits in memory and widens
nothing. The agent reads `rejected` and its command exits 3. Under the admin
lock a request is signed or rejected, never both: each action that answers one
names it, and the commit refuses a request that no longer waits. The page
sends the id beside the signed `credential.add` or `credential.delete`, since
it can only refuse.

The same ask again within the hour gives the request the person rejected, with
their answer, so an agent that stopped waiting reads it and they are not asked
twice. Leaving the page keeps a request open.

### 5.6 A key of a service with no preset: `scro key request custom`

```
scro key request custom --host <host>... {--allow | --ask} "METHODS host/path"... \
  [--deny …] --inject "[host] scheme [name]"... --env <NAME>... [--label <text>] [--timeout <duration>]
```

- The CLI checks every flag before any network call: each rule's syntax, that
  each rule and injection names a `--host`, and that each host has an
  injection. `--allow` or `--ask` is required. `--label` is the first host
  when absent.
- `POST /v1/credential-requests {custom: {hosts, allow, ask, deny, inject,
  label}, env}`. The proxy process checks it as it checks a custom offer of
  `scro key add custom`. One open custom request per token and set of names: the
  same ask returns it, and another proposal closes it for a new one, so what
  the person reads under a link never changes.
- The vault page lists every host, rule, injection and placeholder name in a
  red block, **Everything this key reaches**, above the box that takes the key.
  The label stands above the block, marked as the agent's text. The next screen shows the block again with a checkbox, and **Store**
  stays off until the person ticks it. The tap signs `credential.add`, which
  holds the same facts. Neither the request nor its link carries a secret.
- A key with several values has no single paste. The CLI refuses it and names
  `scro key add custom --field`.
- The request is answered once the token uses a credential that has every name
  asked for and reaches every host.

### 5.7 Deleting an obsolete credential: `scro key delete`

```
scro key delete <credential id> --reason <why> [--timeout <duration>]
```

- `POST /v1/credential-requests {delete, reason}`. The id may name any stored
  credential, also one this token does not use: the agent that finishes a
  migration often holds only the new key. The answer says no more than that
  the id exists, as §5.1 accepts for a request by id.
- The reason is 1 to 200 characters on one line. The vault page shows it in a
  box marked as the agent's text.
- The vault page shows the credential's label and id, and names each machine and
  each cloud job that uses it. **Delete with passkey** signs
  `credential.delete`, as the person's own deletion does; the request adds
  nothing to what is signed and grants no way to delete without it. **Reject** keeps the credential.
- The notice and the Now row name the service, never the credential id or the
  reason.
- The request is answered once the credential is gone, by this tap or another.
- Exit codes: 0 deleted, 2 not decided yet, 3 kept, 1 closed or an error.

## 6. A route a preset denies, once

### 6.1 Today

The deny rule wins (glossary, "deny rule"), so the request is refused at once.
Inside scro the person's only way is the credential's Edit rules: delete the
line `DELETE api.tailscale.com/api/v2/device/*`, sign `credential.set_rules`
with a passkey that unlocks (C275) past the red confirmation, let the agent
delete, then put the line back with a second tap. Between the taps every
agent with the token may delete any device, the scro VM's node among them,
which is why the preset denies the route. In practice the person deletes the
node in the Tailscale console.

### 6.2 Ask rules, and whether they cover this

An ask-rule list sits beside allow and deny: a request that matches
an ask rule waits for a tap on the approval page, as gated requests do.

**They cover the mechanism, not this case.** Once the route is an ask rule,
the request holds, the person gets a notice, and "just once" lets
exactly that request through: allow once. The prototype ran it on the real
vault page: the proxy process held the request, the gate process (a fake)
opened the approval, and the vault page's checks against the request record
passed, 7 of 7 (§7). Four things ask rules must add for this case:

1. **The split between deny and ask.** The Tailscale preset denies the
   device delete today. A route whose answer hands out access stays deny:
   an approval would hand it to the agent (auth keys, OAuth client secrets,
   invites, webhook secrets, tokens). So does a route that changes who may
   join or what a device may reach (the policy file, device authorization,
   tags). A route that only destroys or stops something moves to ask: the
   Tailscale device delete, and the Hetzner `DELETE /v1/servers/{id}`,
   which the Hetzner preset allows today. Q4 asks.
2. **Stored credentials.** A credential's rules are copied from its preset
   when stored and signed with it, so a preset change reaches only new
   credentials. A stored one moves its deny rule to ask with
   `credential.set_rules`, which gains the ask list: a widening, so a passkey
   that unlocks signs it. The vault page offers it as a prompt, "The Tailscale preset now asks before deleting a
   device. Apply it to tailscale-p4m7c2xd", one tap. The proxy process never
   reads a signed deny rule as an ask.
3. **A gate for a credential without one.** The proxy process sends the held
   request to the gate process under a generic gate id (the prototype used
   `route`): the intent is the agent, the credential, the method, the URL as
   sent, the body HMAC and the ask rule matched. The gate process opens the
   approval, the notice, the Now row and the approval page, as for GitHub.
   It opens on "just once" and has no Stop asking. For a route it does not
   know — except Polar, npm, PyPI and crates.io, which stay one request at a
   time — it also offers a grant of at most 1 h and 10 uses, on the same
   request or on the ask rule's path pattern (C-route-grants). Hold 90 s, as
   GitHub's.
4. **A lookup, else unreviewable.** A device id, `nX7kq2CNTRL`, does not tell
   the test box from the scro VM's node. The ask rule names a lookup the
   gate process makes through the read-through fetch with the same
   credential: for the device delete, `GET /api/v2/device/{id}`, giving the
   device's name, addresses and last seen; a `danger` finding when an
   address is the scro VM's (a self address, or where the proxy host
   resolves). A failed lookup makes the ask unreviewable, so it is denied
   (glossary, "unreviewable"). The fetch needs a fetch budget and a path
   list for the generic gate. The device read's field names are checked
   against Tailscale's schema at build; this doc did not verify them.

### 6.3 What the person sees and signs

The notice, `zeppelin-claude asks to delete Tailscale device bltest`; the gate
app's approval page with "just once"; then the vault page, from the
prototype:

```
Approve a request
Delete a Tailscale device
  Device              bltest
  Device id           nX7kq2CNTRL
  Tailnet addresses   100.88.12.7, fd7a:115c:a1e0::5a01:c07
  Last seen           2026-11-27 14:02 UTC
  The scro VM's node  no
> 7 of 7 checks against the proxy process's record match
[ Approve with passkey ]
Then confirm with your passkey. Any passkey on this vault can sign it.
> Everything the passkey signs
```

The tap signs the approval digest (gate D50) over the intent, with no grant.
Either passkey kind signs it: C275 keeps approvals open to a passkey that
approves only.

**The body, and what the page leaves out** (C-approval-names-unshown-fields).
The generic gate keeps no body text: the gate's database and audit log hold
its intent, which names the body by its body HMAC alone (C86). When the
address carries a query, which the title leaves out, the first section,
which the vault page shows before the tap, shows the address as sent; the
Hetzner Cloud gate does the same.

A gate that covers its bodies names unshown effects in a signed row
in the first section, "Not shown here", and a warning line, which the gate
app also shows above its decision:

- the generic gate: the body, whenever the request has one;
- Hetzner Cloud: each member of a server create or rename, or of any other
  asked call, whose value no row shows, such as `user_data`; a body that is
  not a JSON object, or that arrived cut, is named whole;
- AWS, Azure, Google Cloud, Google Workspace, Cloudflare, Railway, Fly.io, Slack,
  the Session Syncer broker, Polar and GitHub name inputs whose values the approval omits. A DNS record change can show the new
  content and name the TTL as unshown. For a grouped mutation, the row
  identifies which operation each omitted input belongs to.

For GitHub Actions REST `PUT` requests that create or update a repository,
environment or organization secret, a strictly parsed pair of nonempty
`encrypted_value` and `key_id` strings gets one signed row before the tap.
It reads “Approving sends an encrypted value to GitHub. Its contents aren’t
shown.” The approval still warns about unshown access scope and extra fields.

The warning row lists the other unshown members in code style, since the
agent chose the names, and the warning reads "Approving sends these fields unseen.", with
the names in code style on the gate app; or the row names the whole body,
and the warning reads "Approving sends the body unseen." An ask with more
than 16 unshown members, or with one whose name is longer than 64
characters, is denied: the deny says the vault page cannot show its
approval, and tells the agent to send it with fewer fields. 16 names of up
to 64 characters take about half of a 390 px phone screen.

An exact Hetzner Cloud create grant covers only another create with the same
request body, byte for byte. The approval labels the option "This exact
create" and the passkey signs the grant's body HMAC. A `namePrefix` create
grant pins the rest of the create body instead, letting only top-level `name`
and its standalone copies in `user_data` (for eligible names of at least 6
characters) vary (with tracked-ID paired deletes,
C-hetzner-tracked-paired-delete). Older create grants without a body HMAC no
longer cover requests. Delete grants still match by server name. A standing
rule from "Stop asking" covers creates of that server name with any request
body (C-hetzner-grant-pins-body).

### 6.4 What the agent gets back

No new command: the agent sends the request. Approved within the hold, the
held `DELETE` goes out and the agent gets Tailscale's answer. Past the hold,
the agent gets `… is waiting for approval … (approval apr_…)`, runs
`scro wait apr_…`, and sends the same request again within 15 minutes, as the
skill's "When the person must approve" says for GitHub.

### 6.5 Until ask rules ship

Nothing in this doc. The agent hands the step to the person in one line with
the console's link. An exception the proxy process keeps for one request is
rejected (§10).

## 7. The prototype: taps and words

A throwaway prototype on the real vault page took phone screenshots (390 ×
844) before and after. Before is `origin/main` at C276, C275 included. After:
the request screen of §5.2, its request read faked in the page, and the
approval of §6.3, with a few throwaway lines in the proxy process that hold
the device delete for the gate process; the gate process was the browser
check's fake. Words are those the screen renders, a closed fold counting
its summary only.

| Need | Before | After |
|---|---|---|
| 1. Take three off | Tokens (129 words), Edit credentials (72), the tap (86): 287 words, 7 clicks, 1 tap of a passkey that unlocks | not captured: the prototype released with no tap |
| 2. Add three, remove three | Tokens (129), Edit credentials (72), the tap with the red confirmation (107): 308 words, 11 clicks, 1 tap of a passkey that unlocks | the notice, one screen (54 words), 1 click, 1 tap of a passkey that unlocks; done (23) |
| 3. One device delete | Credentials, Edit rules (87, the line deleted by hand), the tap with the red confirmation (198); then both again to put the rule back: 2 taps of a passkey that unlocks, the route open to every agent in between | the notice, the approval page, the vault page (56 words), 1 tap of either kind |

The gate app's approval page, and the second pass of the denied route's
before, were not captured. The preview with the screenshots stays outside the
repo.

## 8. The recovery fixes

- **Fix 3, G2, is built: C275** (`9aba203`). A passkey that approves only
  no longer signs `token.set_credentials`, so the request screen (§5.2)
  names the passkeys that unlock and offers only them when the change adds a
  credential. An approval stays open to either kind, so the denied route's
  tap does too.
- **A change that only removes takes either passkey kind** (Q5, C486), so a
  release reopens nothing C275 closed.
- **Fix 5, G1, the security delay.** Token changes are not security changes
  (`recovery.md` §6.2), so nothing here waits 24 h.
- **Fix 6, G8, the second witness.** A release is a write: `state_seq` goes
  up and the vault audit log gains a record, as every write does.
- **Fix 2 (G4 to G6) and fix 8 (G3)** touch nothing here.

## 9. What changes where

| Where | Change |
|---|---|
| `proxy/internal/admin` | `token.set_credentials` takes `request`; `GET /v1/credential-requests/{id}` serves `credentials` and `release` |
| `proxy/internal/keybox` | a request by ids: `credentials`, `release`, `decided`; one open per token; releases kept 1 h |
| `proxy/internal/proxy` | `POST /v1/credential-requests` by ids, for a custom key and for a deletion; the refusal that names a release; `GET /v1/setup-lines` adds the token's `credentials` (id, preset, label, placeholder names) |
| `proxy/internal/audit` | `token.release_credentials`, an old record `audit verify` still takes |
| `proxy/internal/admin/assets` | `app.js`: the screen of §5.2, Audit's row label; `ui-flows.js`: `changeCredentials` |
| `proxy/docs/` | `formats.md`: `request` of `token.set_credentials`, the audit record; `ARCHITECTURE.md`: routes, taps per flow |
| `proxy/AGENTS.md` | the writes without an assertion |
| `gate/apps/web/src/server/notify` | the key notice and the Now row of a request by ids |
| `gate/apps/cli` | `scro key release`; `scro key delete`; `scro key request` by ids with `--release`, and for `custom`; `scro whoami` lists the token's credentials |
| `gate/skills/scro/references/keys.md` | "Change this machine's credentials": `scro run --only` for one command, `scro key request` by ids, `scro key release` when no agent on the machine needs a credential, the refusal that names a release; never write the person steps for the vault page |
| `docs/design/telemetry.md` §2.4 | the keys `change`, `release`, `custom` and `delete` in `credential_requests` |
| `GLOSSARY.md` | §11 |
| ask rules | §6.2's four additions |

Tests: a release changes nothing until the person signs it; a locked vault
refuses it; a rejected request cannot be signed; another token's credentials
stay; a request by ids answered
by the screen, by Edit credentials, and partly; the table tests of
`changeCredentials`; `browser.mjs` asserts the button on the 390 × 844 first
screen.

## 10. Rejected

- **A link that carries the change**, `#change=zeppelin-claude&add=…`: any
  agent could name any token (`key-onboarding.md` §10). The request id is a
  read capability and the box names the asking token.
- **A release with no tap**: one session would take credentials from every
  other agent on the token (C-key-release-approval).
- **A policy rule that lets some releases through**: `scro run --only` already
  narrows one command with no tap, and a standing rule would bring the shared
  loss back.
- **A release queued while locked, applied at the unlock**: nothing attaches
  while locked anyway.
- **An allow-once exception the proxy process keeps**, armed by a tap before
  the request: a second approval path beside the gate process's, with no Now
  row, no fingerprint and no re-check.
- **Listing the vault's other credentials to every token**: each token would
  learn the whole vault's inventory. (Amended by C483, C543 and C564:
  `GET /v1/agents` lists the stored tokens' machine names and optional
  `vault_origin` (`SCRO_PROXY_VAULT_ORIGIN`) to authenticated tokens while
  unlocked so `scro key add --for` can catch mistyped machine names with a pick
  list or build a mint request for a new agent, and `scro key add --wizard`
  can list the agents to pick from; other credentials stay hidden.)

## 11. Terms

`GLOSSARY.md` defines credential request, credential release, custom request
and delete request. Also new there:

| Term | Meaning |
|---|---|
| ask rule | `{host, methods, path}` of a credential's allowlist that holds a matching request for the person's approval. Beside allow and deny rules; a deny rule wins over it. |

The generic gate is the gate `route` that answers an ask rule's request (C486).

## 12. Questions for the owner

1. **Q1. Should `scro key release` take credentials off the token with no
   tap?** No (C-key-release-approval): every agent on the token loses the
   credentials, so the person decides. `scro run --only` narrows one command
   with no tap.
2. **Q2. Should the request screen drop the red second confirmation that
   Edit credentials asks before adding a credential (D92)?** **Recommended:
   yes**, as K2 did for `credential.add`: the additions are the screen's
   first section and its button names them.
3. **Q3. In one request, should the removals wait for the person's tap with
   the additions, as one change?** The other way, they apply at once and only
   the additions wait. **Recommended: wait**, so a swap is atomic for every
   agent on the token.
4. **Q4. For ask rules: may a preset route that only destroys or stops something
   move from deny to ask, while every route that hands out access, or changes
   who may join or what a device may reach, stays deny?** The Tailscale
   device delete moves to ask, and the Hetzner server delete, allowed today,
   becomes an ask too. **Recommended: yes.** It allows the test box's delete
   once, behind a lookup that names the device, and keeps the scro VM's
   node behind a danger line.
5. **Q5. After C275, may a passkey that approves only sign a
   `token.set_credentials` that only removes credentials?** **Recommended:
   yes.** A thief holding such a passkey gains no access by removing
   credentials.
6. **Q6. Should a put-back carry an end, `scro key request ID… --for 2h`,
   after which the credentials stop attaching with no release?**
   **Recommended: no, not now.** `scro run --only` covers the run. An end
   needs a new member in the token record and its record MAC, and a lapse
   can cut a run short.
