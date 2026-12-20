# Waiting items, 2026-11-27

Checked at `30c71d8` on `main`, by reading the code; the app was not run.
The commits up to `0cc9295` change none of what it reports. No code changed.

The question: the person lost a key notice for a credential offer from
`scro add-key`. If a notification is lost, how does the app show that
something waits? The rule to meet: a lost notification is never a lost
request. Whatever an agent waits on, the app shows it without the
notification.

Paths: `web/` is `gate/apps/web/src/`, `sw.js` is
`gate/apps/web/public/sw.js`, `assets/` is `proxy/internal/admin/assets/`.

## 1. What waits for the person

An agent waits on the person in two ways. It leaves a stored ask: an
approval, a proposal, a credential request, an unfreeze ask, or, from the
person's own computer, a credential offer. Or it reports a refusal in chat:
a locked vault, an expired token, a frozen branch before it asks to unfreeze
it. The app can list every stored ask, and of the refusals the states it can
read: the vault's state and token expiries.

### 1.1 The matrix

| Kind | Lives in, for | Notifies? | App badge? | Gate app without the notification | Header or nav | Only on the vault origin? |
|---|---|---|---|---|---|---|
| **Approval**, pending | gate SQLite, 1 h (`pendingTtlMs`, `gate/packages/core/src/approval.ts`) | Yes, `approval`. An agent's first at once, the rest of its minute together at the minute's end (`web/server/notify/approval-notices.ts`) | Yes, and the only kind it counts (`sw.js` `sweepApprovals`; `web/server/notify/notifier.ts` `pushPending`) | Now, Waiting for you (`web/server/now.ts`; `web/components/Now.tsx` `WaitingSection`); the overview's "N waiting" (`web/routes/index.tsx`). The home-screen app opens on Now (`gate/apps/web/public/manifest.json` `start_url`) | No (`web/components/Nav.tsx`) | No |
| **Proposal**, open | gate SQLite, until applied or rejected (`gate/packages/core/src/proposal.ts`) | Yes, `proposal`, unless none of its edits changes an answer (`web/server/agent/handlers.ts` `proposeTo`; `web/server/notify/proposal-notices.ts`) | No | The Proposals page, every proposal with its state (`web/routes/proposals.index.tsx`); the overview's "N open proposals". Not on Now | No. The Proposals icon has no count (`Nav.tsx`) | No |
| **Credential offer** (key offer, `scro add-key`) | proxy memory, 10 min; a lock, an unlock or a restart closes it (`proxy/internal/keybox/keybox.go`) | Yes, `key`: the gate polls the notice read every 3 s, at most one notice per agent a minute (`web/server/notify/key-notices.ts`) | No | **Nothing.** The gate keeps only the ids the last notice read listed, for the sweep (`web/server/notify/key-notice-list.ts`). C221: "Not built: the gate app's Waiting for you rows" | No. On the vault page neither the Credentials tab nor At a glance counts it (`assets/index.html` `#nav`; `assets/app.js` `renderOverview`) | **Yes**: Credentials, Waiting, Review (`assets/app.js` `renderKeysWaiting`), read at load and every 15 s while the page shows (`init`) |
| **Credential request** (key request, `scro request-key`) | proxy memory, 1 h; a lock, an unlock or a restart closes it (`proxy/internal/keybox/requests.go`, `keybox.go` `Close`) | Yes, `key`, as above | No | **Nothing**, as above | No, as above | **Yes**: Credentials, Waiting, Add |
| **Unfreeze ask** (`scro request-unfreeze`) | gate SQLite, on the freeze's row until the freeze ends (`web/server/agent/unfreeze-requests.ts`; migration `0032_unfreeze_asks`) | Yes, `unfreeze`, the first ask of a freeze only | No | Now, under **Blocked for now**: the freeze row's line "X asks you to unfreeze it", and Unfreeze (`Now.tsx` `BlockedSection`). Counted in Blocked's heading, not Waiting's | No | No |
| **Token expiry**: an expiry alert reached, or expired | the token record in the proxy's `state.json`. The gate reads only tokens that carry an alert, and only while unlocked (`proxy/docs/seam.md` §9) | Yes, `token`, once per alert reached (`web/server/notify/token-alerts.ts`). A token with no alert: never | No | **Nothing.** Only `token-alerts.ts` uses the token expiry read | Vault page At a glance: "N expire within a day, N expired", as a warning (`renderOverview`). No tab count | **Yes**: Tokens, the row's "Expires in …" badge, a warning under a day, danger once expired (`assets/app.js`, the token row) |
| **Vault locked by a restart** (`locked_by: start`) | proxy, until an unlock | Yes, `lock`, again every 6 h (`web/server/notify/lock-alerts.ts` `lockNotices`, `repeatMillis`) | No | Banner "The vault is locked." with "Unlock on the vault page", on the overview, Now, Passkeys and Onboarding only (`web/components/VaultLock.tsx` `VaultLockBanner`); it says approvals fail too (`lockWords`) | No. The vault page's header: "Locked" and Unlock (`assets/index.html` `#vault-status`, `#header-unlock`) | No |
| **Vault locked**: its window ended, or a failed write | proxy, until an unlock | Yes, `lock`, again every 6 h | No | The same banner | As above | No |
| **Vault locked by the person**, with a passkey or on the VM | proxy, until an unlock | Yes, `lock`, once | No | The same banner | As above | No |
| **Window ends within the hour** | proxy | Yes, `lock`, once per window end (`windowWarningMillis`) | No | **Nothing**: an unlocked vault reads as `open` (`web/lib/vault-lock.ts`) | The vault page's header: "Unlocked", the time left, Extend (`renderStatus`) | **Yes** |
| **Proxy process out of reach** | — | Yes, `lock`, after 3 failed polls, again every 6 h (`unreachableAfter`) | No | **Nothing**: a failed vault state read is `vault: null` (`web/server/session-routes.ts`), which reads as `open` (`vault-lock.ts`) | No | Shown nowhere |
| **Workflow scan**: a job newly hands secrets to any branch push | gate SQLite `workflow_scans`, until a scan no longer finds it | Yes, `scan`, opening `/history` (`web/server/github/workflow-scan.ts`) | No | The overview's banner, for every unguarded job, new or not (`web/routes/index.tsx`); History, Workflow scan (`web/routes/history.tsx`) | No | No |
| **Passkey offer**, canary box only | proxy memory, 10 min, only with `SCRO_PROXY_PASSKEY_OFFERS=on` | No | No | Nothing | No | Yes: Passkeys, Offered passkey (`assets/index.html` `#passkey-offers`) |

Not listed, and why:

- **Mint request** (`scro mint-request`): a link the agent machine prints;
  nothing is stored (`gate/apps/cli/src/setup/mint-request.ts`).
- **Intake** (`scro import`): the person opens it on the vault page and
  waits there for it, 10 min (`proxy/internal/intake/box.go`).
- **Approved, not sent yet**: it waits on the agent, not the person (Now,
  Allowed for now).
- The overview's banners for no signed policy and a backup passkey: nothing
  an agent waits on.

### 1.2 The claims checked

- C193, "every push carries the pending approvals": true for every kind of
  notice (`notifier.ts` `notify`). The badge counts approvals of every gate,
  and nothing else (`GLOSSARY.md`, "app badge").
- C193, "closes notifications that are no longer true": per kind.
  - Approval notices: at a push and at a page's sweep, once the ids name
    every pending approval (at most 100).
  - Key notices: at a push only. The page's sweep has no `sweepKeyNotices`
    (`sw.js`, the `message` handler), as C221 says.
  - Lock alerts: at a page's sweep only. The push handler has no
    `sweepLockAlerts`.
  - Proposal, unfreeze, expiry alert and scan notices: never. They carry no
    `approvals`, `whileVault` or `keyNotice` (`notifier.ts` `Notice`).
  - A page's sweep reads `GET /api/approvals/pending`, which needs a
    session. Signed out, 24 h idle by default or 7 days after the sign-in,
    it reads nothing and sets no badge (`sw.js` `readJson`).
- C216, "every notice has a kind a device can mute": true. Seven kinds:
  approval, proposal, lock, token, key, unfreeze, scan (`web/lib/approval-api.ts`
  `noticeKinds`; `web/server/notify/push-subscriptions.ts` `listFor`). The
  ntfy topic gets every kind.
- C226, Now's Waiting for you: approvals only (`now.ts`).
- C229 and C232 notify. The unfreeze ask shows under Blocked for now; the scan
  only on the overview and History.
- C219 to C222: offers and requests notify, and the gate app shows neither.

## 2. How a notification gets lost

When a notification is dismissed, never delivered or muted, what remains is
the matrix's "Gate app without the notification" column: approvals stay on
Now and in the badge; an unfreeze ask stays on Now under Blocked for now;
proposals stay on the Proposals page and the overview; a lock stays as a
banner. Credential offers, credential requests, token expiries and the
window's last hour leave nothing in the gate app. An unreachable proxy
process leaves nothing anywhere.

What differs per way:

| Way | What happens | The badge |
|---|---|---|
| **Dismissed**: swiped away, or tapped and left, since a tap closes it (`sw.js` `notificationclick`) | As above | The push set it, so it counts the approvals |
| **Never delivered: offline** | The push service holds a push for at most its TTL, 1 h (`notifier.ts` `TTL: 60 * 60`; RFC 8030 §5.2). A device offline longer never gets it | Stays at its last value until the next push or the app opens |
| **Never delivered: subscription ended** | 30 days without a signed-in visit (`push-subscriptions.ts` `pushSubscriptionIdleMillis`), a `404` or `410` from the push service (`notifier.ts`), logout, sign-out everywhere, the passkey removed, or stopped on the Passkeys page (`GLOSSARY.md`, "push subscription"). Nothing arrives until the next visit, which registers the device again (`web/lib/push.ts` `subscribedHere`, from the bell) | Frozen |
| **Never delivered: the send failed** | Logged, never retried (`notifier.ts` `quietly`) | Unchanged |
| **Never delivered: iOS** | C193 §3 holds what iOS supports: no `tag`, no replacement, `close()` limits. I found no source this session on iOS dropping a delivered Web Push; Focus and the notification summary hiding one are unverified | — |
| **No vault page address** | A key notice opens the gate app's root, which shows no offer (`key-notices.ts` `keyNoticeLink`) | — |
| **Muted on that device** | `listFor(kind)` skips the device (`push-subscriptions.ts`); the ntfy topic still gets it | Counts approvals at the next push of another kind or the next open |
| **Decided on another device** | No push goes out (C193 §3). The phone keeps the notice until its next push or open; a key notice until its next push; a proposal, unfreeze, expiry alert or scan notice until the person clears it. Nothing is lost; the phone overstates | Too high until the next push or open |
| **Gate restart** | Approvals, proposals, freezes and asks are in SQLite and stay. The batched approval and proposal notices of an agent's open minute are in memory and are lost (`approval-notices.ts`, `proposal-notices.ts`; `docs/design/upgrade-robustness.md` R12): those approvals are on Now and were never announced. The key, lock and expiry alert memories reset, so a start may repeat a notice: too many, not too few | Misses the lost batch until the next push or open |
| **Proxy restart** | The vault locks (`locked_by: start`) and the lock alert goes out. Credential offers and requests close (`keybox.go`); the computer's `scro add-key` says "Not stored: the vault locked", and `scro request-key` tells the agent to run it again (`gate/apps/cli/src/keys/add-key.ts`, `request-key.ts`). Nothing shows them, which is true: nothing waits. Request records go, so each pending approval stays on Now, unapprovable, for up to 1 h; the restart check that would end them is designed, not built (`upgrade-robustness.md` §3.1, C210). While locked, no request opens an approval (R10) | Counts the dead approvals |

## 3. The gaps

Each case where something waits and the gate app shows nothing, shows it
only on the vault page, or leaves it out of the badge.

- **G1.** Credential offers: no row, count or badge in the gate app; only the vault page's Credentials, Waiting, with no tab count. A lost key notice is a lost request.
- **G2.** Credential requests: the same as G1.
- **G3.** Token expiry: nothing in the gate app; only the vault page's Tokens and At a glance.
- **G4.** The window's last hour: nothing in the gate app; only the vault page's header.
- **G5.** Proxy process out of reach: shown nowhere; the gate app reads a failed vault state read as open.
- **G6.** Proposals: not on Now, not in the badge, no count on the Proposals icon.
- **G7.** Unfreeze asks: on Now under Blocked for now, not Waiting for you, and not in the badge.
- **G8.** Vault locks: a banner on four pages; not in the badge, no header indicator.
- **G9.** The app badge counts approvals only.
- **G10.** No icon in the header shows that anything waits.
- **G11.** A gate restart loses the batched approval and proposal notices of an agent's open minute; those items are listed but never announced, and the badge misses them.
- **G12.** A proxy restart leaves pending approvals listed and unapprovable for up to 1 h.
- **G13.** A signed-out device's badge changes only at a push.

Notices that outlive their item, the other side of the same rule:

- **S1.** Proposal, unfreeze, expiry alert and scan notices never close; key notices close only at a push, lock alerts only when the app opens.
- **S2.** A decision on another device leaves the phone's notice and badge until its next push or open. iOS allows nothing better (C193 §3).
- **S3.** The scan notice and the overview's banner open History on Requests, its default tab, not on Workflow scan (`workflow-scan.ts` `url`; `history.tsx`).

## 4. Design

### 4.1 Rules

- **One source.** The gate process's waiting list. The app badge, the count
  on the Now icon, Now's Waiting for you and the overview's count all come
  from it, so they agree.
- **The badge counts every waiting item**, whatever kinds the device mutes.
  A mute silences a notification, not a fact.
- **Indicators, not paragraphs.** A count on the icon, a count in the
  heading, one sentence and one button per row. Explanations go in a row's
  details.
- **No reflex tap.** The count opens Now. A row's button opens its item's
  page: the approval page, the proposal page, or the vault page, which shows
  what the tap signs and starts the passkey prompt only from its own button
  (`assets/app.js` `tap`). Nothing opens a passkey prompt by itself.
- **Notifications stay per device and per kind.** The seven kinds and their
  switches under the bell stay as they are (`web/components/Notifications.tsx`).

### 4.2 Waiting items

Each waiting item has one kind and one waiting id. The rows below assume the
recommended answers of §5.

| Kind | Waits while | Waiting id | Notice kind |
|---|---|---|---|
| approval | pending, before its deadline | `approval:<approval id>` | `approval` |
| proposal | open | `proposal:<proposal id>` | `proposal` |
| offer | the notice read lists it | `offer:<offer id>` | `key` |
| request | the notice read lists it | `request:<request id>` | `key` |
| unfreeze | a freeze an agent asked to unfreeze (Q3) | `unfreeze:<pr repo>#<pr>@<frozen at>` | `unfreeze` |
| token | from the first expiry alert it reached until it is renewed or revoked, at most 24 h past its expiry (Q2), and until viewed (§6) | `token:<token id>@<expires_at>:<stage>`, the stage the shortest alert reached, in seconds, or `expired` | `token` |
| locked | locked by its window's end, a restart or a failed write (Q1) | `vault:locked@<since>` | `lock` |
| window | unlocked, and its window ends within the hour (Q1), until viewed (§6) | `vault:window@<window_ends_at>` | `lock` |
| unreachable | the lock alerts count the proxy process out of reach (Q1) | `vault:unreachable@<since>` | `lock` |

A waiting id names the state its item waits in: a renewal changes a
token's `expires_at`, an extend the window's end, a new lock its `since`.
So a notice of a state that passed closes, even when the next state waits
too.

Each row on Now: a sentence, a line, and one button. Exact words:

| Kind | Sentence | Line | Button | Opens |
|---|---|---|---|---|
| approval | as today (`web/components/QueueItem.tsx`) | `asked 3 min ago · waiting now` | the whole row, › | `/approvals/<id>` |
| proposal | `Proposes a change to the github policy` | `filed 17:40` | Review | `/proposals/<id>` |
| offer | `A DeepSeek key from Mac` | `code 4821 9930 · waits until 18:05` | Review, key icon | vault page `#offer=<id>` |
| request | `Asks for a DeepSeek key` | `open until 18:51` | Add, key icon | vault page `#request=<id>` |
| unfreeze | `Asks you to unfreeze fix-ci of acme/web` | `frozen for #12 · asked 17:51` | Unfreeze, key icon | the lift flow, as today (`web/ui-flows/lift.ts`) |
| token | `Token "Mac" expires in 4 h`; once expired `Token "Mac" expired`; with no label `Token expires in 4 h` | `at 22:40` | Renew, key icon | vault page `#renew=<token id>` |
| locked | `The vault is locked: the proxy process restarted`, `…: its window ended`, or `The vault locked after a failed write` | `since 17:02` | Unlock, key icon | `#unlock=/approvals` (`web/lib/client.ts` `unlockOnVault`) |
| window | `The vault locks in 42 min` | `at 18:40` | Extend, key icon | vault page `#vault`, whose Extend form says what its tap signs |
| unreachable | `scro cannot reach the proxy process` | `since 17:02 · check it on its VM` | none | — |

- A row's sentence opens its details, as Now's other rows do. A lock row's
  details hold the rest of its lock alert's words, such as "Every start
  locks the vault." or "Check the proxy process's log before you unlock."
- Where no agent heading names the agent, a row starts with the agent, as an
  approval row does today.
- The key icon marks a button whose next page asks for a passkey, as Unblock
  and Unfreeze do today.

### 4.3 The waiting list

A new service, `WaitingList` in `web/server/waiting.ts`, builds the list. It
is the only code that decides what waits.

- **Gate sources**, read each time: pending approvals of every gate
  (`pendingSummaries`, `web/server/approvals/handlers.ts`), open proposals of
  every gate (`web/server/policy/proposal-store.ts`), and freezes with an ask
  (`frozenSummaries`, `unfreezeAskedBy`).
- **Proxy sources**: the vault state read, the notice read and the token
  expiry read, through one cache, `ProxyReadCache` in
  `web/server/proxy-reads.ts`. Each poller writes its read there before it
  notifies: the lock alerts the vault state and their `Reach`, the key
  notices the notice read, the expiry alerts the token expiry read.
  `KeyNoticeList` goes; the cache replaces it.
- **`read({ fresh })`.** `fresh: true` reads again any proxy read older than
  2 s, the three in parallel, each within its bound (vault state 5 s,
  notices 2 s, token expiries 5 s). `fresh: false` takes what the pollers
  last wrote, so a push never waits on a seam read.
- **Out of reach** comes from the lock alerts' `Reach` only, after 3 failed
  polls, so one failed read never shows the row.
- **A failed read** leaves its kinds out and names its source, `vault`,
  `keys` or `tokens`, in `unread`. A notice read's `503` is an empty list,
  since a lock closes every offer and request (seam §10). A token expiry
  read's `503` makes `tokens` unread; the lock row covers it.
- **Order.** Vault items first. Then by agent, the agent of the oldest item
  first, and each agent's items oldest first. The notice read gives no send
  time, so an offer's is its `expires_at` less 10 min and a request's less
  1 h.

`GET /api/waiting`, with the session, answers `read({ fresh: true })`:

```
{ "count": 4,
  "items": [ { "id": "vault:window@2026-11-27T18:40:00Z", "kind": "window", "agentId": null, "at": …, "endsAt": … },
             { "id": "approval:apr_…", "kind": "approval", "agentId": "buildbox", "at": …, "approval": {…ApprovalSummary} },
             … ],
  "unread": [] }
```

Each kind's members: approval, the `ApprovalSummary` of today; proposal,
`id`, `gate`, `createdAt`; offer, `id`, `title`, `sender`, `code`,
`expiresAt`; request, `id`, `title`, `sender`, `expiresAt`; unfreeze, the
`FrozenBranchSummary`; token, `id`, `label`, `expiresAt`; locked,
`lockedBy`, `since`; window, `endsAt`; unreachable, `since`. The schemas go
in `web/lib/waiting-api.ts`.

Beside it:

- `GET /api/now` drops `waiting`. Its `blocked` drops the freezes with an ask
  (Q3) and gains `{ kind: "lock", lockedBy, since }` for a lock the person
  made (Q1).
- `GET /api/approvals/pending` goes. Only `sw.js` reads it, besides its
  tests and `gate/agent_docs/web.md`.

### 4.4 The push and the sweep

- Every push carries `waiting`, from `read({ fresh: false })`, in place of
  `pending` and `keyNotices`: `count`, `ids` (the waiting ids in list order,
  up to 2 KB of JSON, since a Web Push payload holds about 4 KB, C193),
  `unread`, and `partial` when `ids` was cut.
- Every notice carries `waits`, the waiting ids it announces, in place of
  `approvals`, `whileVault` and `keyNotice`. A scan notice carries none.
- The worker has one sweep. It sets the badge to `count`, cleared at zero.
  Unless `partial`, it closes each shown notification with a `waits` of
  which no id is listed, keeping those whose ids belong to an `unread`
  source.
- It sweeps at every push, after showing the push's notice, and at a page's
  `sweep` message, from `GET /api/waiting`. Signed out, the page's sweep
  falls back to today's lock alert sweep from `GET /api/session`, which
  needs no session: a vault id names its state.
- A push also tells the open pages to read the list again:
  `clients.matchAll({ type: "window" })`, then `postMessage("waiting")`. The
  root route listens and refreshes `reads.waiting`.
- The page sets the badge from every waiting read it gets
  (`navigator.setAppBadge`, which a home-screen app takes from the page,
  C193 §3), so an open app's badge is the list's count.
- What iOS still limits (C193 §3): outside a push and an open page the badge
  cannot change, and every push shows a notification. So an item of a kind
  this device mutes counts from the next push of another kind, or from the
  next open. An item that ends with no push, decided on another device, an
  offer that closed, a token renewed, keeps the badge high until then.

### 4.5 The count on the Now icon

- `Nav`'s Now link shows the waiting list's count at the icon's top right:
  `9+` above 9, nothing at 0 or before the first read. It is positioned
  absolutely, so the header never moves when it lands.
- Its name and tooltip: "Now, 4 waiting".
- It reads `reads.waiting`, which Now and the overview share: at once from
  the read cache, then again in place on mount, when the page comes back
  into view (`useReads(onReturn)`), at the worker's `waiting` message, and
  every 30 s while the page shows.
- It opens Now, and only Now carries a count: Now lists the proposals too.

### 4.6 Now

One scroll, three sections, a count in each heading (C239). On a phone, 390
wide, with the header as C228 lays it out:

```
┌──────────────────────────────────────┐
│ [menu] scro                   [bell] │
│   [Now 4]     [Policy]  [Proposals]  │
├──────────────────────────────────────┤
│ Now (i)                       [gear] │
│                                      │
│ Waiting for you 4                    │
│ The vault locks in 42 min            │
│ at 18:40             [key Extend]    │
│                                      │
│ buildbox                             │
│ git.push acme/web main               │
│ asked 3 min ago · waiting now      › │
│ Asks you to unfreeze fix-ci of       │
│ acme/web                             │
│ frozen for #12 · asked 17:51         │
│                      [key Unfreeze]  │
│                                      │
│ zeppelin-claude                      │
│ A DeepSeek key from Mac              │
│ code 4821 9930 · waits until 18:05   │
│                        [key Review]  │
│                                      │
│ Allowed for now 1                    │
│ buildbox may push to main of         │
│ acme/web                             │
│ until 18:40                  [ End ] │
│                                      │
│ Blocked for now                      │
│ Nothing is blocked.                  │
└──────────────────────────────────────┘
```

- **Waiting for you** lists every waiting item, from `reads.waiting`. Its
  heading's count, the Now icon's count and the badge are the same number.
  With none: "Nothing is waiting for you."
- Vault rows come first, under no heading: they concern every agent. Then the
  items by agent, under the agent's name when more than one agent has
  items, as today.
- **A button that opens the vault page hands off** (`web/lib/client.ts`
  `handOff`). The row keeps its place and its words, disabled, until the
  page comes back into view (C218); then Now reads the list again, every
  3 s for 10 min, as a lift's watch does. Its state shows where a lift's
  does, in the banner above the sections: "Store the key on the vault page,
  then close it." while handed off, "Stored: the DeepSeek key from Mac."
  once the item is gone. The flow is `web/ui-flows/resolve.ts`, built as
  `lift.ts` is; Unfreeze keeps the lift flow.
- **The lock banner leaves Now**: its lock is the first row. The overview,
  Passkeys and Onboarding keep it.
- **Allowed for now** does not change.
- **Blocked for now** loses the freezes an agent asked to unfreeze (Q3) and
  gains a lock the person made (Q1): `Every agent: the vault is locked` ·
  `since 17:02` · Unlock, key icon.
- **The next request** (C217) stays the next approval. When none waits, it
  lands on Now, which lists the rest.
- **The overview's Now card**: "4 waiting · 1 in force", its first number
  from the waiting list.
- **The read-ahead** before a tap (C238) takes the first three approval
  items.

### 4.7 Restarts

- **The list survives every restart**: it is SQLite plus the proxy's reads
  at the moment. After a gate restart, Now and the icon are right at their
  first read, and the badge at the next push or open.
- **At a gate start, an item that was never announced is announced.** An
  approval and a proposal carry `notified_at`, set when a notice that names
  them goes out (a migration). After the pollers' first reads, the start
  sends one notice per agent for its pending approvals and open proposals
  with no `notified_at`. This amends `upgrade-robustness.md` §3.4, "one
  notice per agent with pending approvals", which repeats every notice
  already sent.
- **At a proxy restart**, the vault locks and its row leads Waiting for you.
  Credential offers and requests live only in the window they were made in
  (`keybox.go` `Close`), and their CLIs say to send again, so no row for
  them would be true. A pending approval whose request record is gone is ended
  by the restart check (`upgrade-robustness.md` §3.1, Q1); until that is
  built, its row stays and the vault page refuses its tap.

### 4.8 What changes where

- `web/server/waiting.ts`, new: `WaitingList`.
- `web/server/proxy-reads.ts`, new: `ProxyReadCache`.
- `web/server/notify/lock-alerts.ts`, `key-notices.ts`, `token-alerts.ts`:
  write the cache before they notify; set `waits`.
- `web/server/notify/key-notice-list.ts`: removed.
- `web/server/notify/notifier.ts`: `Notice.waits`; the payload's `waiting`.
- `web/server/notify/approval-notices.ts`, `proposal-notices.ts`,
  `web/server/agent/unfreeze-requests.ts`: set `waits` and `notified_at`.
- A start notice, and the migration for `notified_at` on approvals and
  proposals.
- `web/server/now.ts`, `web/lib/now-api.ts`: `waiting` out; `blocked`
  changes.
- `web/lib/waiting-api.ts`, new; `web/routes/api/waiting.ts`, new.
- `web/routes/api/approvals/pending.ts` and `listPendingApprovals`: removed.
- `web/lib/reads.ts`: `reads.waiting`.
- `web/components/Nav.tsx`: the count.
- `web/components/Now.tsx`: a row per kind in `WaitingSection`; the lock row
  in `BlockedSection`.
- `web/routes/approvals.index.tsx`: Waiting from `reads.waiting`, the banner
  out, the read-ahead.
- `web/routes/index.tsx`: the Now card's count.
- `web/routes/__root.tsx`, `web/lib/push.ts`: the worker's `waiting`
  message; the badge set from each read.
- `web/ui-flows/`: the flow of a row that hands off.
- `sw.js`: the one sweep; the message to open pages.
- Tests: `web/server/notify/service-worker.test.ts`, `notify.test.ts`, the
  waiting list for every kind and every failed read, the browser test of
  Now and of the header at phone width (`gate/apps/web/browser/`).

### 4.9 Build order

Each step ships on its own and runs `bun run check` and `bun run browser` in
`gate/`.

1. **The scan's link** (S3): the scan notice and the overview's banner open
   `/history?section=scan`. Alone, and first.
2. **The waiting list**: `WaitingList`, `ProxyReadCache`, `GET /api/waiting`.
3. **Now**: Waiting for you from the list, Blocked for now's changes (Q1,
   Q3), the banner out, the overview's count, the read-ahead, the hand-off
   flow.
4. **The count on the Now icon**, and the badge set from the page.
5. **The push and the sweep**: `waiting` and `waits`, the one sweep, the
   message to open pages. `GET /api/approvals/pending` and `KeyNoticeList`
   go.
6. **Start notices**: `notified_at`.
7. **Docs and CE**, in each step's commit for what it changes:
   `GLOSSARY.md` ("app badge", "sweep", "Now page", "key notice", and the
   new terms of §4.10); a `DECISIONS.md` entry per step;
   `gate/agent_docs/web.md` (the worker, `reads.ts`, the header);
   `docs/design/in-force-now.md` §3.1 (the Now mock);
   `docs/design/key-onboarding.md` §4.5 (the gate app lists offers and
   requests); `docs/design/upgrade-robustness.md` §3.4 (start notices by
   `notified_at`); `docs/design/ui-states.md` (the new flow). The seam and
   the agent skill do not change.

### 4.10 Terms to add to `GLOSSARY.md`

| Term | Meaning |
|---|---|
| waiting item | One thing that waits for the person to act: a pending approval, an open proposal, a credential offer, a credential request, an unfreeze ask, a token at its expiry alert, a vault locked by its window, a restart or a failed write, the window's last hour, or the proxy process out of reach. Its waiting id, such as `approval:apr_…`, names it in a notice's `waits` and in the sweep. |
| waiting list | Every waiting item, as `GET /api/waiting` answers it (`web/server/waiting.ts`). The app badge, the count on the Now icon, Now's Waiting for you and the overview's count come from it. |

### 4.11 Scope decisions

Each deliberate:

- Every open proposal waits, also one whose edits change no answer: the
  Proposals page and the overview count every open proposal, and the
  proposal rate limit (`ProposalRateLimited`) bounds an agent.
- The next request (C217) stays approvals only.
- Passkey offers stay off the list: they exist only on a canary box.
- Mint requests, intakes and refusals reported in chat stay off: nothing is
  stored, or the person is at the vault page.
- Credential offers and requests stay in proxy memory, in the one window
  they were made in (`keybox.go` `Close`); an offer's seal key dies with the
  vault key (C219).
- No silent push to lower the badge: iOS shows every push and revokes a
  subscription after silent ones (C193 §3).
- A scan notice still never closes: it names no waiting item (Q4).
- The vault page keeps its own lists and shows no gate data. A count on its
  Credentials tab for the offers and requests that wait would help a person
  who opens the vault page directly; it is a `proxy/` change and is left out
  of this build.
- Offer, request and renew links get no `&return=`: each carries its id and
  nothing else (`assets/vault.js` `parseLinkFragment`). The person comes back
  by closing the vault page's sheet, and Now reads again on return.
- The page polls every 30 s, no faster: a push already tells open pages to
  read again.
- The approval notice's per-agent minute stays: the count shows at once,
  the notification within the minute.

## 5. Questions for David

Answered on 2026-11-27, in §6.

1. **Q1. Which vault states wait?** Recommended: a lock by its window's end,
   a restart or a failed write waits, with Unlock. The window's last hour
   waits, with Extend. The proxy process out of reach waits, with no button.
   A lock the person made with a passkey or on the VM does not wait: it goes
   under Blocked for now as "Every agent: the vault is locked", outside the
   badge, since the person chose it.
2. **Q2. When does a token wait?** Recommended: from the first expiry alert
   it reached until it is renewed or revoked, or 24 h past its expiry,
   whichever comes first, so an abandoned token leaves the badge after a
   day. A token with no expiry alert never waits: the token expiry read
   lists only tokens with an alert (seam §9), and its owner chose none.
3. **Q3. A freeze an agent asked to unfreeze moves from Blocked for now to
   Waiting for you**, as one row with Unfreeze? Recommended: yes. One row per
   thing, and Waiting's count then holds every ask. It revises C229 (4).
4. **Q4. New workflow scan findings stay out of the waiting list and the
   badge?** Recommended: yes. No agent waits on them, no tap in scro resolves
   them, and a fix shows only at the next scan, up to a week later, so the
   badge would stay after the fix. Their notice opens History, Workflow scan
   (S3).
5. **Q5. The Now icon shows a count, not a dot?** Recommended: the count, the
   same number as the app badge and Waiting's heading, `9+` above 9.

## 6. The owner's answers, 2026-11-27

Q1 to Q5 as recommended (C253). On Q2 he added acknowledgement, and the rule
behind it: scro must not let the person miss what an agent on a box
started.

- **An item an agent waits on stays waiting until it is resolved**: a
  pending approval, an open proposal, a credential offer and request, an
  unfreeze ask, a lock the person did not cause (its window's end, a
  restart, a failed write), and the proxy process out of reach. Out of reach
  falls on this side: while the gate cannot reach the proxy process, every
  agent's request fails and no tap the person makes lands, and the person
  did not cause it.
- **An item no agent waits on is acknowledged by viewing it**: a token at an
  expiry alert or expired, and the window's last hour.
  - A row is viewed once half of it shows on Now while the page is in view.
    The page sends its waiting id with `POST /api/waiting/seen`, and from the
    next read the item no longer counts or shows. The row stays on the page
    that viewed it until the page is left, its line ending "· seen".
  - Each expiry alert the person set is its own item, and so is the expiry:
    the waiting id names the stage. Viewing the 1 d alert leaves the expiry
    to show once more; once the expired token was viewed, it never shows
    again until it is renewed or revoked.
  - An item's notice closes once it is viewed, at the next sweep.
- **A lock the person made** is no waiting item, yet its lock alert must stay
  until the vault's state moves on. The waiting list names it in `holding`,
  and a push's `ids` carry it, so the sweep keeps its notice without
  counting it.

Built on main: the owner's answers (C253), the list and its endpoints
(C255), the scan's link (C254), Now (C260), the count on the Now icon
(C262), the push and the one sweep (C263), and the start notices (C264).
The list is functions in `web/server/waiting.ts`, served by
`waiting-handlers.ts`, not the `WaitingList` service §4.3 names.
