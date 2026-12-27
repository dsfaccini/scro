# Credential prompts

Status: built (Q1–Q6 of §12, plus the `hetzner` gate with grants and
stop-asking rules for Hetzner server creates and deletes). Terms are in
`GLOSSARY.md`; §11 adds and amends some. Builds on
`docs/design/key-onboarding.md` (C219 to C222), C275 (gap G2 of
`docs/design/recovery.md`) and the ask rules of C486 (§6.2).

How an agent changes its own token's credentials, and gets one denied route
through once, without writing the person a procedure for the vault page. The
agent starts a prompt with the change filled in. The person signs it with one
tap, or with none when the change only narrows access.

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
- No CLI command changes a token's credential list. `scro request-key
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
  D7). After C275 only a passkey that unlocks signs a change to a token's
  credentials. A credential release (§4) is no such change: the token makes
  it on the agent host, and it only narrows.
- **Narrowing is never harder than widening** (proxy D45).
- **A prompt appears only after an agent or the person asked for something
  specific**, and it says what it signs before the button (C176). No tap for
  a narrowing, so taps never become routine.
- **The prompt's content comes from the credential request the proxy
  process holds**, never from a link an agent wrote: any agent could name
  any token (`key-onboarding.md` §10).
- **Fewest words** (root `AGENTS.md`, "Text on screen").

## 3. Summary

| Need | Command | The person sees | Signs, with | The agent gets back |
|---|---|---|---|---|
| 1. Take credentials off | `scro release-key ID…` | nothing | nothing: no tap | the released ids and the env names gone, at once |
| 2. Several changes, one prompt | `scro request-key ID… --release ID…` | a notice, then one screen with the boxes set (§5.2) | `token.set_credentials` with `request`, a passkey that unlocks (C275) | the token's new list, once the person signs; the env file rewritten |
| 3. A denied route, once | none: the agent sends the request | a notice, the approval page, the vault page's approval with the device looked up (§6.3) | the approval, "just once", either passkey kind | the upstream answer of the held request, or `apr_…` for `scro wait` |

The denied route needs ask rules and four additions to them (§6.2).

## 4. Taking credentials off: `scro release-key`

### 4.1 The command

```
scro release-key <credential id|preset>...
```

Help, under "For agents": `release-key   Take credentials off this machine's token; no tap`

- Each argument is a credential id the token uses, or a preset: every
  credential the token uses on that preset's hosts (`presets.TokenUses`).
- `POST /v1/credential-releases {credentials}` on the agent host, served by
  the proxy process under the key routes' rules: strict JSON, ids in the
  body, `{error, message}`.
- The answer names what came off, the ids the token did not use, and the
  list left. Then the CLI runs `scro setup env`.

### 4.2 No tap

A release only narrows: the token's credential list after it is a subset of
the list before. It needs no assertion, as root's lock needs none (proxy D45),
and as the proxy process already writes a token record with none at its first
use (`BindFirstUse`, C159, audit record `token.bind`). A tap would teach the
person to tap for something that cannot hurt them.

### 4.3 What a write without a passkey requires

- **An unlocked vault.** The token's record MAC and the state MAC are under
  the record-MAC key, derived from the vault key. While locked the proxy
  process cannot write a record that verifies, so a release answers
  `409 vault_locked`. Nothing attaches while locked, but the credentials are
  back once it unlocks; the CLI says to run it again then. Fix 5's cancel
  while locked, which waits in `state.json` until the unlock verifies and
  applies it (C-cancel-while-locked), is the pattern a locked release could
  reuse later.
- **The write of `BindFirstUse`.** Under the store's update lock: verify the
  token's record MAC, set its credentials to the stored list minus the
  released ones (read at the commit, so a change signed meanwhile is kept),
  seal the token's record MAC, append the audit record, seal the state MAC
  (`state_seq` one more).
- **A vault audit record.** `token.release_credentials {id, credentials}`,
  with the agent addr, and no passkey id, nonce or assertion, as `token.bind`.
  Appended before the change; a failed append locks the vault, as for
  `token.bind`. `audit verify` checks its shape.
- **No record format change.** The token record keeps its members, so the
  record MAC vectors in `proxy/docs/testdata/` stay.
- **Only the token itself.** The call names no token: it acts on the
  machine token that authenticates it, from its source CIDRs, as every
  agent host call does.
- **`SCRO_PROXY_TOKEN_SET_CREDENTIALS=off`** leaves releases on: the switch
  keeps an agent from getting a list widened (proxy D135), and a release
  only narrows.
- **The invariant.** `proxy/AGENTS.md` says "Every admin mutation needs a
  fresh assertion over its own action." It gains: the proxy process makes two
  writes without one, each only narrowing one token: its first-use bind and
  a credential release by the token itself.

### 4.4 One token, every agent on the machine

The machine name is the token's identity: every agent on the Mac that uses
`zeppelin-claude` loses what one session releases.

- A release names its credentials, or a preset. There is no "release all".
- The CLI's output says every agent with the token lost them.
- The proxy process keeps each release in memory for 1 h: token id,
  credential id, time, no secret. When a request of that token matches no
  allow rule and a released credential's rules would have matched, the
  refusal says so and names the way back:
  `scro: no credential allows GET /v1/servers: zeppelin-claude released hetzner-cloud-k3n9x2ab at 12:05 (scro release-key); scro request-key hetzner-cloud-k3n9x2ab asks the person to put it back`.
  The skill tells the sibling session to run that command.
- The worst case is a session that releases what others need: a denial of
  service, undone with one tap. An agent that needs isolation from its
  siblings needs its own token.

### 4.5 What the person sees

Nothing at the time, and no notice: there is nothing to act on. The machine's
card shows the shorter list, and the vault page's Audit view lists "Machine
credentials released" with the machine name and the ids.

### 4.6 What the agent gets back

```
$ scro release-key hetzner-cloud-k3n9x2ab tailscale-p4m7c2xd cloudflare-w8h3n6ka
Released hetzner-cloud-k3n9x2ab, tailscale-p4m7c2xd, cloudflare-w8h3n6ka from zeppelin-claude.
Every agent that uses this token lost them.
~/.config/scro/env: removed HCLOUD_TOKEN, TS_API_KEY, CF_API_TOKEN, CLOUDFLARE_API_TOKEN.
To get them back: scro request-key hetzner-cloud-k3n9x2ab tailscale-p4m7c2xd cloudflare-w8h3n6ka
```

| When | Text | Exit |
|---|---|---|
| none on the token | `zeppelin-claude does not use tailscale-p4m7c2xd. Nothing changed.` | 0 |
| vault locked | `The vault is locked, so nothing attaches now, but the token still lists them. Run this again once the person unlocks it.` | 1 |
| unknown name | `No stored credential or preset is named tailscal.` | 1 |

## 5. Several changes in one prompt: `scro request-key` by ids

### 5.1 The command

```
scro request-key <preset> [--timeout <duration>]
scro request-key <credential id>... [--release <credential id|preset>...] [--timeout <duration>]
```

- The first form is today's (C222).
- The second asks for stored credentials by id, and may name credentials to
  release at the same tap: one change, so other agents on the token never
  see half of a swap. A release alone is `scro release-key`.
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
  them, §9), those `scro release-key` printed, and those its instructions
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
Dismiss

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
- Dismiss hides it on this page; the request stays open until its hour ends,
  as today.

A flow `changeCredentials` in `ui-flows.js`: `reading` → `ready` →
`prompting` → `saving` → `done` or `failed`; `reading` or `ready` → `gone`
when the request closed or the token's list already matches it.

### 5.3 What the person signs

`token.set_credentials {id, credentials, request}`:

- `credentials`, the token's whole list as the screen sets it, from the
  stored list the page read;
- `request`, the credential request's id: a new member, absent otherwise, so
  every other `token.set_credentials` keeps its canonical form, as `offer` in
  `credential.add`.

A passkey that unlocks signs it (C275). The commit checks the request is open
and names this token, closes it as decided, and keeps the token's new list
readable until the request's hour ends, as an offer's `stored`. A release by
the token between the page's read and the tap is overridden by the signed
list, which showed that credential on; the person signed what they saw.

### 5.4 What the agent gets back

The CLI reads `POST /v1/credential-requests/result` every 2 s up to
`--timeout`, 100 s unless set. The request is decided when the person signed
it, or when the token's list holds every asked id and no released one.

```
$ scro request-key hetzner-cloud-k3n9x2ab tailscale-p4m7c2xd cloudflare-w8h3n6ka --release hetzner-cloud tailscale cloudflare
Asked the person to add 3 credentials and remove 3. Waiting up to 100 s.
zeppelin-claude now uses hetzner-cloud-k3n9x2ab, tailscale-p4m7c2xd, cloudflare-w8h3n6ka, and no longer hetzner-cloud, tailscale, cloudflare.
~/.config/scro/env: HCLOUD_TOKEN, TS_API_KEY, CF_API_TOKEN, CLOUDFLARE_API_TOKEN now hold the new placeholders.
Run commands that need them as scro run -- <command>.
```

| When | Text | Exit |
|---|---|---|
| decided otherwise | `The person changed it otherwise: zeppelin-claude does not use tailscale-p4m7c2xd.` then the list | 3 |
| not yet | `Not decided yet. The request stays open until 13:03. Run the same command again to keep waiting.` | 2 |
| closed | `The request closed: the vault locked. Ask again once it is unlocked.` | 1 |

Exit codes as `scro wait`: 0 as asked, 2 pending, 3 decided otherwise.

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
   It classifies nothing, so it offers only "just once": no grant,
   no Stop asking. Hold 90 s, as GitHub's.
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

A Hetzner Cloud create grant covers only another create with the same
request body, byte for byte. The approval labels the option "This exact
create" and the passkey signs the grant's body HMAC. Older create grants
without a body HMAC no longer cover requests. Delete grants still match by
server name. A standing rule from "Stop asking" covers creates of that
server name with any request body (C-hetzner-grant-pins-body).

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
| 1. Take three off | Tokens (129 words), Edit credentials (72), the tap (86): 287 words, 7 clicks, 1 tap of a passkey that unlocks | 0 screens, 0 taps |
| 2. Add three, remove three | Tokens (129), Edit credentials (72), the tap with the red confirmation (107): 308 words, 11 clicks, 1 tap of a passkey that unlocks | the notice, one screen (54 words), 1 click, 1 tap of a passkey that unlocks; done (23) |
| 3. One device delete | Credentials, Edit rules (87, the line deleted by hand), the tap with the red confirmation (198); then both again to put the rule back: 2 taps of a passkey that unlocks, the route open to every agent in between | the notice, the approval page, the vault page (56 words), 1 tap of either kind |

The gate app's approval page, and the second pass of the denied route's
before, were not captured. The preview with the screenshots stays outside the
repo.

## 8. The recovery fixes

- **Fix 3, G2, is built: C275** (`9aba203`). A passkey that approves only
  no longer signs `token.set_credentials`, so the request screen (§5.2)
  names the passkeys that unlock and offers only them, as the prototype
  does. A release signs nothing and gives no access, so it reopens nothing
  C275 closed. An approval stays open to either kind, so the denied route's
  tap does too.
- **C275 makes the person's own narrowing harder than the agent's.**
  `checkSignerKind` judges by kind, so a `token.set_credentials` that only
  removes needs a passkey that unlocks, while `scro release-key` needs none.
  Q5 asks whether either kind may sign one whose list is a subset of the
  stored one.
- **Fix 5, G1, the security delay.** Token changes are not security changes
  (`recovery.md` §6.2), so nothing here waits 24 h. A locked release could
  later wait for the unlock as a cancel made while locked does
  (C-cancel-while-locked).
- **Fix 6, G8, the second witness.** A release is a write: `state_seq` goes
  up and the vault audit log gains a record, as every write does.
- **Fix 2 (G4 to G6) and fix 8 (G3)** touch nothing here.

## 9. What changes where

| Where | Change |
|---|---|
| `proxy/internal/admin` | the release write beside `BindFirstUse`; `token.set_credentials` takes `request`; `GET /v1/credential-requests/{id}` serves `credentials` and `release` |
| `proxy/internal/keybox` | a request by ids: `credentials`, `release`, `decided`; one open per token; releases kept 1 h |
| `proxy/internal/proxy` | `POST /v1/credential-releases`; `POST /v1/credential-requests` by ids; the refusal that names a release; `GET /v1/setup-lines` adds the token's `credentials` (id, preset, label, placeholder names) |
| `proxy/internal/audit` | `token.release_credentials`, which `audit verify` takes |
| `proxy/internal/admin/assets` | `app.js`: the screen of §5.2, Audit's row label; `ui-flows.js`: `changeCredentials` |
| `proxy/docs/` | `formats.md`: `request` of `token.set_credentials`, the audit record; `ARCHITECTURE.md`: routes, taps per flow |
| `proxy/AGENTS.md` | the invariant of §4.3 |
| `gate/apps/web/src/server/notify` | the key notice and the Now row of a request by ids |
| `gate/apps/cli` | `scro release-key`; `scro request-key` by ids with `--release`; `scro whoami` lists the token's credentials |
| `gate/skills/scro/references/keys.md` | "Change this machine's credentials": request-key by ids before a run, release-key after it, the refusal that names a release; never write the person steps for the vault page |
| `docs/design/telemetry.md` §2.4 | the key `change` in `credential_requests` for a change request; a release counts in `vault_changes` as `token.release_credentials` |
| `GLOSSARY.md` | §11 |
| ask rules | §6.2's four additions |

Tests: a release from a token keeps the record and state MACs and writes one
`token.release_credentials`; a locked vault refuses it; a failed audit append
locks the vault; another token's credentials stay; a request by ids answered
by the screen, by Edit credentials, and partly; the table tests of
`changeCredentials`; `browser.mjs` asserts the button on the 390 × 844 first
screen.

## 10. Rejected

- **A link that carries the change**, `#change=zeppelin-claude&add=…`: any
  agent could name any token (`key-onboarding.md` §10). The request id is a
  read capability and the box names the asking token.
- **A tap for a release**: a tap for something that cannot hurt the person.
- **A release alone sent to the person as a request**: narrowing behind a
  tap. Beside additions it waits for their tap, so a swap is atomic (Q3).
- **A release queued while locked, applied at the unlock**: a second write
  path outside the record MACs, for a case where nothing attaches anyway.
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

New or changed in `GLOSSARY.md`:

| Term | Meaning |
|---|---|
| credential release | A token taking credentials off its own list with `scro release-key`: no passkey, only while unlocked, the vault audit record `token.release_credentials`. Always "credential release", never a bare "release", which is a CLI version. |
| credential request | An agent's ask, from `scro request-key`, for a credential of one preset, or for stored credentials by id with others to release at the same tap: no secret, in proxy process memory for 1 h. A preset's is answered once the asking token uses a credential on its hosts; one by id once the person signs its `token.set_credentials`, or the token's list holds what it asked. Not a request record. |
| ask rule | `{host, methods, path}` of a credential's allowlist that holds a matching request for the person's approval. Beside allow and deny rules; a deny rule wins over it. |

The generic gate is the gate `route` that answers an ask rule's request (C486).

## 12. Questions for the owner

1. **Q1. Should `scro release-key` take credentials off the token with no
   tap?** The proxy process writes the token record and an audit record
   without an assertion, only to narrow the caller's own list, only while
   unlocked, and `proxy/AGENTS.md`'s invariant names it beside the first-use
   bind. Every agent on the token loses the credentials at once.
   **Recommended: yes.** Narrowing is never harder than widening (D45), and
   a tap for it would make taps routine.
2. **Q2. Should the request screen drop the red second confirmation that
   Edit credentials asks before adding a credential (D92)?** **Recommended:
   yes**, as K2 did for `credential.add`: the additions are the screen's
   first section and its button names them.
3. **Q3. In one request, should the removals wait for the person's tap with
   the additions, as one change?** The other way, they apply at once and only
   the additions wait. **Recommended: wait**, so a swap is atomic for every
   agent on the token. A removal that should not wait is `scro release-key`.
4. **Q4. For ask rules: may a preset route that only destroys or stops something
   move from deny to ask, while every route that hands out access, or changes
   who may join or what a device may reach, stays deny?** The Tailscale
   device delete moves to ask, and the Hetzner server delete, allowed today,
   becomes an ask too. **Recommended: yes.** It allows the test box's delete
   once, behind a lookup that names the device, and keeps the scro VM's
   node behind a danger line.
5. **Q5. After C275, may a passkey that approves only sign a
   `token.set_credentials` that only removes credentials?** **Recommended:
   yes.** An agent can narrow with no passkey (Q1), and a thief holding such
   a passkey gains no access by removing credentials.
6. **Q6. Should a put-back carry an end, `scro request-key ID… --for 2h`,
   after which the credentials stop attaching with no release?**
   **Recommended: no, not now.** `scro release-key` covers the run. An end
   needs a new member in the token record and its record MAC, and a lapse
   can cut a run short.
