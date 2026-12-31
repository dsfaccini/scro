# Web app

`apps/web` (`@scro/web`): TanStack Start on Node 24. `agent_docs/stack.md`
covers the toolchain. Terms are in `../GLOSSARY.md`.

## Layout

- `src/server.ts`: server entry. At startup it builds the app runtime, which
  migrates the database. For each request it serves `dist/client` files, else the TanStack handler, and
  sets the security headers on the response. Files under `/assets/`, which
  Vite names by a hash of their content, go out with `Cache-Control:
  max-age=31536000, immutable` (C237), and a browser that takes br gets the
  brotli copy the build wrote beside each script and stylesheet
  (`vite.config.ts`, C242); `browser/assets.browser.ts` checks both. Its default export hands srvx
  the `stopOnSignal` plugin.
- `src/routes/*.tsx`: pages. `/login` (starts a sign-in and hands off to the
  vault page; while the vault is locked since a start it says so, and the
  vault page unlocks first), `/signin` (trades the vault page's `#code=` for a session,
  then lands on the return path `/login` saved, else on `/onboarding` while
  no policy version is signed, else on `/`). A page that reads 401 calls
  `signInAgain` (`lib/landing.ts`), which sends `/login?next=` its path and
  query string; `sameOriginReturn` keeps only a path on this origin, never
  `/login` or `/signin` (C234).
  `/passkeys` (the proxy process's passkey list, a link to the vault page,
  notification devices with Stop, sign out), `/onboarding`
  (first run after setup: listed owners, a credential id per owner with a
  check, residual risk, then the defaults adopted and what goes beyond them,
  signed as version 1), `/onboarding/cloudflare/$credential` (the store
  choice's second half, C365: the key's accounts, the pick when it lists
  several, the review of the version that allows each action on one, and
  Sign on the vault page; `CloudflareStoreChoice`), `/policy` (matrix, draft editor, review, sign; sub-tabs
  Actions, Owners, Labels, Chatops and Grant caps), `/proposals`
  and `/proposals/$id`, `/approvals` (the Now page, C226: waiting for you,
  the waiting list with each item's one button (C260), allowed for now with
  End, blocked for now with Unblock, Ask me again, Unfreeze and Unlock, each
  a sub-tab, Waiting, Allowed and Blocked, with how many rows it holds when
  it holds any, an empty one still open; `?section=` picks one, Waiting by
  default, C509),
  `/approvals/$id`, `/history` (sub-tabs Requests, Ended, Workflow scan
  and Audit log, loaded per tab with a shared filter bar and `Show older`
  pagination; `/activity` redirects there), and `/settings` (C506: the
  text size on this device, kept in a cookie that `src/server.ts` reads so
  the server renders the page at it, `lib/text-size.ts`; and the Now
  page's "After a decision", read with `GET /api/settings`). A view's sub-tabs are
  `SubTabs` (`components/SubTabs.tsx`, C239): the open one is `?section=` in
  the URL, which `sectionSearch` validates, and a tap replaces it in place.
  While a filter is typed, the policy page shows every tab's matches.
- `src/components/`: React components the pages share.
  - `ui.tsx`: the design system's components: `Button` (variants `primary`,
    `secondary`, `ghost`, `approve`, `deny`, `danger`), `Card`, `Badge`,
    `ModeBadge`, `Banner`, `ErrorBanner`, `FactList` and `Fact`, `Field`,
    `Hint` (an explanation behind an info button, C130; `nextHint` is its
    state machine; the explanation is a popover that `placeHint` puts beside
    the button, so no parent narrows or cuts it), `Modal` (the browser's `<dialog>` with `showModal`),
    `Step`, `EmptyState`, `Ago`. A `Page`'s `about` and a
    `Card`'s `about` put their explanation in a `Hint` beside the title;
    `lede` and `description` are for a line the person needs to act.
    `icons.tsx`: the line icons. `Loader.tsx`: `Loading`, a wait's words with
    the brand's loader (C-brand-loaders); `page` puts the loader in the middle
    of a view that has nothing else to show yet.
  - `Page` (skip link, header, main) frames every page. The header (C228):
    signed in, `Menu`'s burger; the brand, the word scro with no mark
    (C506); `scroVersion` and the copyright in small type, on a phone two
    lines at the right of the brand's row, from 40rem one line above it;
    signed in, `NotificationBell` and `Nav`, the primary views as tabs, each
    its icon and its name (Now, Policy, Proposals, C506), on a phone in a
    row of their own. Now's tab carries the waiting list's count after its
    name, `9+` above 9, and its accessible name says it ("Now 4 waiting",
    C262, C506): `Nav` reads the waiting list every 30 s while the page shows and
    when it comes back into view, and puts the count on the app's icon too
    (`badgeHere` in `lib/push.ts`, where notifications are allowed). The Now,
    Policy, Proposals and Settings pages' titles are for a screen reader only
    (C506, C508, C513).
    `Menu` (`Nav.tsx`) opens a `Modal` with `side`, a panel at the left:
    Now, Policy and Proposals (C530), then History, Passkeys and Settings, and
    a link to the vault page once `GET /api/session` names its address. `NotificationBell` (`Notifications.tsx`),
    whose icon says whether this device gets notifications and whose dialog turns them
    on or off; `useNotifications` and `openNotifications` share its state
    with a page, such as the passkeys page's "Turn on here".
  - `PolicyView` (the matrix; editing controls when given `edit`: folded
    categories, a `filter`, a per-action add-rule form, and `RuleNoteView`
    under a new rule that does not decide on its own or that names a
    dispatch's workflow; `tab` shows one sub-tab's part, without the title
    the tab already gives. Each category is its own folded `18px` hairline card
    with a calm summary pill (`N ask`, `N deny` or `all allow`, C530);
    tokens read owner → credential; on a phone actions render as flex rows and
    chatops/grant caps turn each row into lines (`rows-on-phone`); `policyMatches`
    counts a filter's matches per tab and `policyChanges` names the tabs a
    draft changes, for the tabs' counts and dots. One row, `.policy-bar`,
    holds the search, the gate select (C506) and the info hint with the version
    line (C508); the pencil "Edit the policy" sits in a bottom-right `52px` FAB
    (`.policy-fab`, C513); the select shows its pick in small type over a 16 px
    select, so a phone does not zoom in, and on a phone the search grows over
    the select and the hint while it has focus),
    `ReviewAndSign` (the diff, loosening first in red, the second confirm,
    the button that hands off to the vault page), `ProposalStatus`, `RejectProposal` (asks what to
    tell the agent), `LoopholeWarnings` (the loophole warning of each action
    a rule, a loosening or a proposed rule allows; `ruleLoopholes`
    and `actionLoophole` in `lib/policy-view.ts` pick them, and
    `ruleLoopholesWith` and `actionLoopholeWith` for any gate's action table).
  - `AgentText` (the labeled box for text the gate did not check, D29: the
    agent's own, or from GitHub), `IntentView` (`IntentFacts`, the deciding
    facts with shortened commit identifiers that expand in place; `FirstTime`
    flags; `IntentFactDetails`, the supporting facts behind GitHub details;
    `IntentActions`, agent text, and changes since the last approval;
    `IntentBotText`, the bot texts, which the summary shows above the
    decision),
    `ApprovalDecision` (the sentence of C-sentence-approval-form:
    `lib/approval-form.ts` builds its words and each word's choices from the
    gate's parts, for the request, a grant width or a "From now on" reach;
    `Word` lays a native `<select>` over a word with more than one choice;
    then the last signed pick with "Pick it again" and "Forget it", what still
    asks, and the buttons; `DenyForm`, the Deny screen, whose picker holds the
    standing deny, the block and the vault lock, with Cancel where Deny stood
    (C282); `DenyConfirm`, the second tap of a deny when the approval cannot
    be read),
    `AgentBlock` (`AgentBlockNotice` with Unblock, `StopEveryAgent`, the
    vault lock line),
    `QueueItem` (with `ListTitle`, a PR's title from GitHub on one quoted
    line).
  - `Now`: the Now page's sections, `WaitingSection`, `AllowedSection` and
    `BlockedSection`; each row is one sentence in a `<details>` whose body
    holds what still asks, the uses, the action id and the approval it came
    from. End and Ask me again are `ui-flows/end.ts`, one flow per row: a
    session call, no confirm, and the row says it ended until the page is
    left. `WaitingSection` shows the waiting list (C260): the vault's rows
    first, then by agent, each kind's sentence and its button; an approval's
    whole row opens it. `useViewed` reports a token's or the window's row
    once half of it shows while the page is in view, and the page posts it
    to `POST /api/waiting/seen`; the row stays, "· seen", until the page is
    left. The buttons that open the vault page are `ui-flows/resolve.ts`
    (`useResolve` and `ResolveStatus` in `Resolve.tsx`), built as a lift;
    Unfreeze and the person's Unlock are lifts.
  - `Activity`: `HistoryFilterBar` (compact single-row search, time window select, collapsible `Filters` toggle for `Machine or cloud job`, `Gate`, and tab-specific select; custom `datetime-local` range inputs stacked on narrow screens), `HistoryList` (`outcomeWords`), `EndedList` (`endedWords`), `AuditLog`. Each list renders separately below the shared filter bar, distinguishes unfiltered vs filtered empty states with `Clear filters`, announces loaded counts politely (`role="status"`), and paginates with `Show older`.
  - `Onboarding`: `CredentialRows` (an id per owner, prefilled by
    `prefilledId` from the ids scro has seen, those ids as suggestions, the
    check's result), `Adoption` (the defaults a first version adopts, by mode and
    category).
  - `VaultLock.tsx`: `VaultLockBanner`, which the overview, the passkeys
    page and onboarding show while the vault is locked (the Now page lists
    the lock as a row instead):
    what the lock stops and **Unlock on the vault page**, the `#unlock=`
    hand-off with the page's path as its return path; and
    `useSessionWatch`, which reads `GET /api/session` again when the page
    comes back into view and, after a hand-off, every 3 s for 10 min, so a
    home-screen app under the vault page's sheet moves on with no tap (C178).
  - `BackupPasskey`: the overview's ask for a second passkey that unlocks,
    once the person approved a request (`approvedOnce` in `GET
    /api/approvals`) while fewer than two unlock (`backupPasskeyDue`, C155).
  - `ApprovalView` lays out the approval page from the detail and the parsed
    intent, in one column: the compact header (provider badge, when asked, and
    `AgentWaitIndicator`), the sentence (plus conditional `scopeDetail`
    subtitle on non-`Once` picks), the warnings (such as the pull requests that
    change CI, from `IntentView`'s `sensitiveChanges`), the deciding facts
    (`.ask-facts`, including the GitHub link from `lib/github-link.ts`), the
    Deny and Review and approve buttons (`.ask-foot`, pinned at the bottom on
    phone only while every warning fits above them, otherwise in normal flow
    after `.ask-facts` before `.ask-more`), and Request details in a fold. "Review and approve
    all N" stands above the decision buttons while the approval group in
    `detail.group` waits and the sentence is as it opened. `bun run browser`
    checks at 390×844 that the sentence, every warning, and `.ask-foot` fit
    without clipping (`agent_docs/browser.md`).
  - `lib/finished-approval.ts` marks a decided approval in the tab, and
    `ApprovalFlow` steps back past it when Back lands there.
- A gate's `ApprovalPages` (`src/server/approvals/gate-options.ts`) writes the
  sentence: `requestSentence` for the request, and `parts` beside each width's
  and reach's words, with `@scro/core`'s `sentence`, `fact` and `choice`. Use
  the same axis id for the same thing in all three. A gate that writes none
  gets a sentence from its title and each reach.
- `src/routes/api/**`: server routes. Each one adapts a handler with `route()`
  from `src/server/runtime.ts`.
- `src/server/`: handlers and services. No React.
  - `session-routes.ts`, `signin.ts`: handlers,
    `(request: Request) => Effect<Response>`. See "Sign-in and the vault
    relay" below.
  - `app-layer.ts`: `appLayer(config, edges)`, every service over a migrated
    database. `edges` swaps the read-through resolver, the policy source and
    the outbound HTTP client; production passes none.
  - `runtime.ts`: the `ManagedRuntime` the routes run handlers on.
  - `shutdown.ts`: `stopOnSignal`, the srvx plugin for SIGTERM and SIGINT.
    srvx (`--prod`) closes the listener and the connections, forcibly after
    5 s; `ApprovalSignals.endHolds` makes every held call answer at once
    (deny while pending); once the last connection closed, the runtime is
    disposed, which closes SQLite and stops the schedules, and the process
    exits 0 on its own. Not exited after 8 s, it exits 1 and names what was
    still open. A new timer or socket that outlives the runtime shows up
    there.
  - `config.ts`: `WebConfig`, read from the environment.
  - `http.ts`: `readJson` decodes a same-origin JSON POST body; `respond` turns
    `ApiError` into a JSON error response and anything else into a 500.
  - `sessions.ts`, `ceremonies.ts`, `signin.ts` (`SignIns`): SQL services.
  - `person-settings.ts`: `PersonSettings`, the person's settings in one row,
    and `POST /api/settings`, which a session changes: today where the app
    goes after a decision (C217).
  - `vault/`, `assertion.ts`, `proxy-passkeys.ts`: the relay's names and
    the assertion check. See "Sign-in and the vault relay" below.
  - `db/sqlite.ts`, `db/migrations/`: the database.
  - `policy/`: policy versions, the policy page's API, proposals. See
    "Policy" below.
  - `gates.ts`: the gates by gate id, the one place that selects a gate
    module. `authorize/`: `POST /v1/authorize` and the generic flow. See
    "Authorize call" below.
  - `github/`: the GitHub gate's edge. `gate.ts` is its served gate,
    `answers.ts` its deny shapes, `frozen-branches.ts` its freezes,
    `discover.ts` chatops discovery (`POST /api/policy/discover`), and
    `read-through/` the live `Resolver` over the proxy process's read-through
    fetch (see "Read-through fetch" below).
  - `cloudflare/`: the Cloudflare gate's edge: `gate.ts`, `answers.ts`,
    `pages.ts`, `read-through.ts` its live `CloudflareResolver`, and
    `accounts.ts`, `GET /api/cloudflare/accounts`, the accounts a stored
    key's token reaches, read with it for the store choice.
  - `aws/`: the AWS gate's edge. `gate.ts` is its served gate, `answers.ts`
    its deny shapes and messages, `pages.ts` its stores and page hooks, and
    `read-through.ts` the live `AwsResolver` over the read-through fetch.
  - `agent/`: the agent API, `/v1/agent/*`. See "Agent API" below.
  - `approvals/`: approvals, grants, the copy of the proxy process's blocks, the hold's wake-ups and
    the approval pages' API. See "Approvals" below.
  - `notify/`: Web Push and ntfy. See "Notifications" below.
  - `audit.ts`: `Audit.record`, the append-only audit log (tagging optional
    `gate`); `Audit.list` reads it newest first by kind prefix, decision,
    agent, gate, time window, escaped `LIKE` search (including
    `json_extract(data, '$.displayHint')`) and `before`; `Audit.gates` lists
    distinct recorded gates.
  - `now.ts`: the Now page's read, `GET /api/now` (C226): every gate's live
    grants and approved approvals the agent has not sent (`listApproved`),
    each with its sentence (the gate's `pages.grantReach` and
    `pages.requestReach`) and end; blocks, standing denies
    (`listStanding`), the freezes of `frozenSummaries` no agent asked to
    unfreeze, and a vault lock the person made. What waits is the waiting
    list's (`waiting.ts`).
  - `waiting.ts`: the waiting list (C253), the one place that decides what
    waits for the person, and `waitingSummary`, what a push carries, from
    the stores and the pollers' last reads only. `proxyItems` and
    `orderWaiting` are pure. `waiting-handlers.ts` serves it: `GET
    /api/waiting` (`waitingReply`: every gate's pending approvals, open
    proposals, the freezes an agent asked to unfreeze, and from the proxy
    process's reads the vault's lock, its window's last hour, out of reach,
    credential offers and requests, and tokens at an expiry alert or
    expired) and `POST /api/waiting/seen` (the rows the person viewed on
    Now; only a token's and the window's end so). It is a module of its own
    because the approvals it reads import the gates, and the notifier
    imports `waiting.ts`.
  - `proxy-reads.ts`: `ProxyReads`, the vault state read, the notice read
    and the token expiry read each with its latest answer, and since when
    the lock alerts count the proxy process out of reach. The pollers read
    through it; a page's waiting list reads each afresh, a push takes the
    latest answer.
  - `activity.ts`: the History page's API: `GET /api/history/requests` and
    `GET /api/history/ended` (cross-gate SQL queries with compound cursor
    `<at>:<id>`, time window, machine, gate, outcome/reason, escaped `LIKE`
    search, `limit` 1..200), `GET /api/activity` (backwards-compatible wrapper
    for the newest 100 approvals and 50 ended grants), `GET /api/audit` (one
    record per line, `auditText`, with `show`, `agent`, `gate`, `since`,
    `until`, `q`, `limit` and integer `before`), `POST /api/grants/revoke`
    (End on a grant: a session, since it narrows access; `revoke_reason`
    `person`).
  - `github/workflow-scan.ts`: `WorkflowScan`, the weekly read of the listed owners'
    workflow files for unguarded secrets (spar-07 H9), one `workflow_scans`
    row per repo, its fetch `GET`s spaced `fetchSpacingMillis` apart.
    `WorkflowScan.weekly` runs it when due and is in `runtime.ts` only, so
    tests run scans themselves. `GET /api/workflow-scan` and `POST` (scan
    now), behind a session.
  - `credentials.ts`: onboarding's credential ids: `GET /api/credentials`
    (the proxy process's GitHub credentials with their display labels, the
    configured one and every one an `allow` went out with) and `POST
    /api/credentials/check` (reads the token's GitHub user through the
    proxy process with that id).
  - `proxy-credentials.ts`: the credential read (`proxy/docs/seam.md` §8,
    C149), the id, gate, group, display label, and (for `aws` credentials)
    allowed regional `sts_regions` of each credential with a gate, served only
    while the vault is unlocked. A label is shown beside its id and decides
    nothing.
- `src/styles.css`: the one stylesheet: color tokens for light and dark (the
  OS setting picks), type in rem, which the person's text size scales
  (`html[data-text-size]`, C506), space, then components and pages in the
  hairline/no-shadow card look across every view on a soft workspace canvas
  (C503, C513). No card or bar takes a colored edge, and an element
  the page focuses by script, such as an outcome, shows no focus ring (C506). `.top-edge`, a
  fixed strip the root route puts first in the body, covers the top edge, so
  iOS 26 fills the status bar with its color instead of showing the content
  that scrolled under it blurred and dimmed (C215); `phone.browser.ts` checks
  it on a scrolled page. Use its classes
  and tokens; never a `style` attribute, which the CSP blocks. Check contrast
  and the CSP in a browser (`agent_docs/browser.md`).
- `src/lib/`: code the browser and the server share. `api.ts` holds the
  request and response schemas, `webauthn-json.ts` the assertion shape the
  relay takes; `client.ts` holds the browser's fetch helpers and the
  hand-offs (`handOff`, `unlockOnVault`, `approveOnVault`, `approveGroupOnVault`, `signOnVault`,
  `openMachine`, `liftFreeze`). `vault-lock.ts` says what the vault's
  state stops; `landing.ts` where a signed-in browser lands (C134). `policy-view.ts` turns a
  policy or a diff into what the pages show (`aws-policy-view.ts` holds AWS's
  loophole helper and `policy-panels.ts` lazy-loads non-default `/policy` gate
  panels, C-policy-panel-code-splitting); `draft.ts` holds the editor's
  draft edits. `grant-words.ts` says what a grant scope covers.
  `activity-api.ts` holds the History page's schemas, `now-api.ts` the Now page's, `approval-api.ts` the
  approval and push schemas, `approval-status.ts` the state text an approval
  page shows (the e2e run reads it too),
  `approval-signing.ts` the D50 challenge the page computes, `push.ts` the
  browser's Web Push subscribe and `sweepNotifications`, which the root
  route calls when a page opens, comes back into view and leaves it, `time.ts` how the pages show times, `version.ts` the scro version, which
  `git archive` fills in (`export-subst` in the root `.gitattributes`), or a
  release's image build with its tag (`VERSION` in `apps/web/Dockerfile`). Pages
  import `@scro/core/github` directly: the UI is the GitHub gate's.
- `src/lib/reads.ts`: the pages' reads in one query cache (TanStack Query,
  C238). `reads` names each read's key and fetch; a 401 sends the person to
  sign in. The root route makes one cache per page load, `newQueryClient`:
  every mount reads again, a failed read is not retried, and the cache's own
  focus reads are off, since `useReads` reads again on return. A view shows
  what the cache holds at once and reads again in place, so a switch back to
  a view never starts from empty. A page built from several reads waits for
  all of them on its first visit, so nothing on screen moves once it shows.
  A change updates the cache instead of emptying it: `decided` puts an
  approval's new state in and drops it from the waiting list
  (`withoutWaiting`), and the Now page reads the first three requests that
  wait before a tap. The cache lives in
  the page's memory only; signing out clears it.
- `public/sw.js`: the service worker. It shows a notification and opens its
  approval page on a tap; a notification has no actions. A sweep sets the
  app badge to the waiting list's count, cleared at zero, and closes every
  notification whose `waits` the list no longer names (C263). A push sweeps
  with the `waiting` it carries and tells the open pages to read the list
  again; a page's `"sweep"` message reads `GET /api/waiting`, and signed out
  the vault's notices close by `GET
  /api/session`. `src/server/notify/service-worker.test.ts` runs it with a
  fake `self`; `browser/notifications.browser.ts` in Chromium. The iOS facts
  it rests on are C193. `public/` also holds
  the favicon, the app icons and `manifest.json`, which lets a phone add
  scro to its home screen (iOS sends Web Push only to such an app).
- `test/`: test-only helpers. `software-authenticator.ts`, `harness.ts`,
  `fake-broker.ts`, `agent.ts`.
- `demo/`: the website demo's build of this app:
  `vite.config.ts` builds the routes client-only under `/docs/demo/app/`,
  `shim.ts` sends the app's `/api/` calls to the demo's fake backend, and
  `story.test.ts` plays the demo's story through the real gate and records
  what each page reads. `src/` never imports `demo/`, which
  `.oxlintrc.json` enforces, and the image leaves it out. A change to a
  page, an approval, a grant or a notification text reaches the demo at
  the site's next build; when `story.test.ts` fails, the demo's story no
  longer matches the gate.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SCRO_GATE_ORIGIN` | `http://localhost:3000` | The UI origin, over https outside localhost. Its host must not be the vault host or below it. |
| `SCRO_GATE_DATABASE` | `scro.db` | SQLite file, relative to the working directory. |
| `SCRO_GATE_SEAM_SECRET` | unset | The shared bearer for `/v1/authorize` and read-through fetches. At least 32 characters. Set this variable or `SCRO_GATE_SEAM_SECRET_FILE` when configuring the fetch URL. Without a seam secret, `/v1/authorize` answers 503. |
| `SCRO_GATE_SEAM_SECRET_FILE` | unset | The absolute path to the seam secret file, read at startup. See [Mount the seam secret from a file](../docs/deploy/README.md#mount-the-seam-secret-from-a-file). |
| `SCRO_GATE_NTFY_URL` | unset | An ntfy topic URL that also gets every notification. Anyone who knows the topic can read it and post to it, so a post there that looks like scro's, such as an all clear, may not be. |
| `SCRO_GATE_NTFY_TOKEN` | unset | An ntfy access token, sent as `Authorization: Bearer` with each post. Needs an https `SCRO_GATE_NTFY_URL`. On an ntfy server that lets only this token post to the topic, nobody else can post there. Empty is unset. |
| `SCRO_GATE_PUSH_RELAY_URL` | `https://push.scro.dev` | The push relay, an HTTPS URL with no query or fragment (`docs/design/push-relay.md`). Each notice to an APNs device goes to its `/v1/send`. An override must accept the tokens issued to the app. Unset or empty uses the publisher's relay. `off` turns off registration and sending. |
| `SCRO_GATE_VAULT_URL` | unset | The vault page: `https`, or `http` on a loopback host. Every tap hands off to it, its origin must equal the relay's `X-Scro-Vault-Origin`, and its host is the RP ID every assertion is checked against. Unset, sign-in and signing answer 503 and the relay refuses every call. |
| `SCRO_GATE_SESSION_IDLE` | `24h` | How long a session lasts without a request: hours, minutes and seconds such as `24h` or `1h30m`, from `1m` to `168h`, the session's 7-day end. Set it in `deploy/compose.local.yml` (C154). |
| `PORT` | `3000` | Port for `start`. |
| `SCRO_GATE_PROXY_FETCH_URL` | unset | The proxy process's fetch listener, e.g. `http://proxy:8082`: GitHub lookups and the passkey read. Unset, every GitHub lookup and every assertion check fails and the server warns once at startup. `http` only for a loopback, private or single-label host, or a name under `.internal`, such as `proxy.railway.internal`. |
| `SCRO_GATE_PROXY_CREDENTIAL_ID` | unset | The proxy process's credential that lookups read with while the policy maps no credential (D185); a read-only one works. Unset or empty, they read with the proxy process's one GitHub credential, by the credential read (`proxy-credentials.ts`, C149). |

An invalid combination stops the server at startup, and so does any variable
named `CRAM_…`, the names from before the scro rename. Outside localhost the
session cookie is `__Host-scro-session` with `Secure`; on localhost it is
`scro-session` without `Secure`. A session ends `SCRO_GATE_SESSION_IDLE`
after its last request, 24 h unless set and at most 7 days, and 7 days after
the sign-in (`config.ts`, `sessions.ts`); every request moves the idle end. `POST /api/logout` ends this session; `POST /api/logout-everywhere`
(the passkeys page's "Sign out everywhere") ends every session, with only a
session, since it takes access away; every push subscription stays (C272).
A session ends too once its passkey
leaves the proxy process's list: at the next assertion check, or within a
minute (`passkeySweep` in `proxy-passkeys.ts`).

## Sign-in and the vault relay

The UI origin never calls WebAuthn (C3); `Permissions-Policy` turns it off.
Every tap runs on the vault page, which reaches the gate process through the
proxy process's relay (`../proxy/docs/vault-relay.md`).

- `routes/v1/vault/$name.ts` serves `vault` (`vault/calls.ts`): the
  relay's names. `vault/http.ts`'s `vaultRoute` takes only the seam secret and an
  `X-Scro-Vault-Origin` equal to `SCRO_GATE_VAULT_URL`'s origin, decodes the
  body strictly and answers the relay's error table.
- Each begin stores a ceremony (`ceremonies.ts`) under a 128-bit id, bound to
  the object it named, never to a session, and answers a render model
  (`@scro/core`'s `RenderModel`, labels from the gate's presenter). Finish
  takes the ceremony once.
- `assertion.ts`'s `verifyAssertion` reads `GET /v1/passkeys` for every
  check and fails closed when the read fails; it checks type, challenge,
  vault origin, RP ID hash, UP and UV, and refuses a sign count at or below
  the gate's own last-seen value (`SignCounts`). The signer's public key is
  stored with every signature (`signer_key`).
- Sign-in (C18, `signin.ts`): `POST /api/signin/start` sets a cookie and
  answers a sign-in nonce for `#signin=`; the vault page answers a sign-in
  code; `POST /api/signin/finish` trades the code, with the cookie, for a
  session. The session approves nothing.
- Hand-offs: `#approval=<id>`, `#approvals=<id>,<id>[,…]` for an approval
  group (C487), `#policy=<draft id>` (`POST
  /api/policy/drafts` or `/api/proposals/draft` stores the draft),
  `#unfreeze=<pr repo>/<pr>/<frozen at>`, and
  `#unlock=<return path>`, which unlocks the vault and comes back to that
  page. `GET /api/session`, which needs no session, names the vault's state
  from the vault state read. Deny
  and revoke stay session calls on the UI origin. The link
  `#machine=<machine name>&return=<path>` is no hand-off: it shows the
  machine, whose lock icon blocks it or lifts its block.

## Database

`sqliteLayer(filename)` in `src/server/db/sqlite.ts` opens a `node:sqlite`
connection through `@effect/sql-sqlite-node`, turns on foreign keys, and runs
every migration not yet applied. Services use `SqlClient.SqlClient` from
`effect/sql` and decode rows with `SqlSchema` and a row schema.

### Add a migration

1. Create `src/server/db/migrations/<id>_<name>.ts`. `<id>` is the next number,
   zero-padded to four digits. `<name>` is snake_case.
2. Default-export an `Effect` that runs one `sql` statement per call:

   ```ts
   import { Effect } from "effect"
   import { SqlClient } from "effect/sql"

   export default Effect.gen(function* () {
     const sql = yield* SqlClient.SqlClient
     yield* sql`CREATE TABLE approvals (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL) STRICT`
   })
   ```

3. Run `bun run test apps/web/src/server/db/sqlite.test.ts`.

- Migrations are forward-only. Never edit or delete a migration that is on
  `main`; add a new one.
- `sqlite.test.ts` fails on a duplicate or skipped id. After a rebase brings in
  another migration with your id, renumber yours.
- Write `STRICT` tables. Store times as unix milliseconds in `INTEGER`.
- A file in `migrations/` loads only if its name matches `<id>_<name>.ts`.

## Add a server route

1. Write the handler in `src/server/<topic>.ts`:

   ```ts
   export const listThings = (request: Request) =>
     respond(
       Effect.gen(function* () {
         yield* requireSession(request)
         return Response.json({ things: [] })
       }),
     )
   ```

   - For a POST, decode the body with `readJson(Schema, request)`. It rejects a
     missing or foreign `Origin` header.
   - Fail with `new ApiError({ status, message })` for a client error.
   - Put the body schemas in `src/lib/api.ts` so the page decodes the same shape.
2. Create the route file `src/routes/api/<path>.ts`:

   ```ts
   import { createFileRoute } from "@tanstack/react-router"
   import { route } from "../../server/runtime"
   import { listThings } from "../../server/things"

   export const Route = createFileRoute("/api/things")({
     server: { handlers: { GET: route(listThings) } },
   })
   ```

3. Add any new service to `appLayer` in `src/server/app-layer.ts`.
4. Run `bun run --filter @scro/web build` to regenerate
   `src/routeTree.gen.ts`, and commit it.

## Policy

`src/server/policy/`:

- `source.ts`: `PolicySource`, `current: Effect<Policy>`. The authorizer
  reads the policy here, per request. It is the latest signed policy version,
  or `defaultPolicy([])` (no listed owners) before the first. `current` dies
  when a stored policy does not decode; answer `deny` on a defect.
- `store.ts`: `makePolicyStore(gate, …)`, one gate's signed versions, each
  gate numbered from 1; `PolicyStore` is GitHub's. `current` is the policy in
  force with its version number (`null` before the first); `append` stores a
  signed version. Every store of `policy/` and `approvals/` is built this way,
  keyed by gate (C74); a gate's `ServedGate` carries its stores.
- `drafts.ts`: `PolicyDrafts`, the drafts the UI origin stores for the vault
  page to sign, under a 128-bit draft id, 24 h.
- `sign.ts` with `vault/policy.ts`: the one path that makes a policy the next
  version (`policy.begin` and `policy.finish`). The change a passkey signs is
  the canonical JSON of `{kind: "policy.version", base, policy, proposal,
  nonce}` (D60 digest), plus `gate` for every gate but GitHub's
  (`changeNamesGate`, C74). `base` must be the version in force at begin and
  again in the transaction that stores the version. A first version, or a
  change that `diffLoosens`, needs `confirm_loosening: true` (C15, C17).
  Begin's model carries one unsigned `danger` context line per loosening
  that makes an action with a loophole warning `allow` (core's
  `loopholeContext`, C36), then one unsigned `warning` line per rule the
  version adds that carries its own warning (`ruleWarningContext`,
  `PolicyChangePresentation.ruleWarnings`). Core's `policyWarningContext`
  bounds both: when the lines do not fit, each kind's last line counts the
  rest, and the loophole lines leave the rule warnings at least that line.
- `handlers.ts`: `GET /api/policy` (with `needsResign` while the version in
  force was signed before phase 4, and the gate's `observed` names), `POST /api/policy/review` (diff of a
  draft, applies nothing), `POST /api/policy/drafts`. Each names its gate
  with `gate`, in the query or the body; without one, GitHub's.
- `proposals.ts`: `createProposal(gate, agentId, change, reason)`, the service
  function the agent endpoint calls (D8). `change` is the gate's edits
  (`policyPages.editsSchema`; GitHub's is core's `ProposalChange`); the agent
  names the gate with `gate` in the body. It fails with `ProposalRateLimited` (answer
  429) or `InvalidProposal` (answer 400), including when core's
  `agentProposalIssue` returns `TooLarge` (past the diff work budget) or
  returns `HighImpact` on a proposal with more than one edit (a proposal
  carrying any high-impact change — high-impact action `allow`, ask-label
  drop or allow, merge-label drop, chatops drop or non-`/gemini` `word`
  change, or AWS credential-map change if an edit expresses one — may carry
  only that one edit; remapping a chatops command takes two edits and so
  splits into a single-edit drop followed by an add once signed). A single-edit
  `HighImpact` proposal is accepted and returned in `inRed` by
  `GET /api/proposal` and `POST /api/proposals/review`, so the proposal review
  shows it in red under "Only you can make this change" and holds the sign
  button until confirmed. `createProposal` returns the edits that change
  nothing (core's `editsWithoutEffect`). A rebase runs the same check on the
  policy in force and answers 409 for `TooLarge` or a multi-edit `HighImpact`
  change. The person-facing routes: `GET /api/proposals`,
  `GET /api/proposal?id=` (with `conflicts`, the edits that no longer apply,
  and `inRed`), `POST /api/proposals/review` (the diff and `inRed` of the
  edits the person ticked), `/rebase` (keeps the edits that still apply,
  core's `applicableEdits`), `/reject` (with an optional `reason` the agent
  reads in `scro proposals`) and `/draft` (with `edits`, by default every one
  that applies; the vault page signs it). Any subset goes through
  `agentProposalIssue` again (refusing `TooLarge` or a multi-edit `HighImpact`
  subset), and the signed change and the applied state name it (core's
  `applyEditSubset`).
- `proposal-store.ts`: `ProposalStore`. Proposal states follow core's
  `proposalTransition`; apply one only through `finishPolicySignature`.

Every request that compares policies passes one `diffBudget()` to core's
`policyDiff` and `editsWithoutEffect`, so an agent's proposal can cost the
request only `maxDiffWork`. Never compare policies without a budget.

Show agent-written free text (a proposal's reason) in `AgentText`, below the
facts. Show agent-written identifiers (patterns, labels, commands, machine names)
through core's `revealInvisible`.

In tests, `signPolicy(browser, signer, { base, policy, confirmLoosening })`
from `test/harness.ts` stores a draft and signs it through the relay, and
`setUpPhone` lists a passkey and returns its signed-in browser.

## Read-through fetch

`src/server/github/read-through/` reads GitHub through the proxy process's `/v1/fetch`
(`../proxy/docs/seam.md` section 2):

- `resolver.ts`: `ReadThrough`, part of `appLayer`; the app context holds no
  `Resolver`. `withFreshResolver(effect)` provides one with a memo of its
  own: inside it, each lookup is fetched at most once, failures included.
  Authorize gives each decision a resolver scoped to its policy snapshot
  and candidate credentials, so classification and intent facts share a
  memo. The re-check uses a fresh memo with the same scope (D196).
- Each resolver reads with the credential map of the policy in force
  (`PolicySource`), through core's `lookupCredentials` (D185): a repo lookup
  with the credential of its owner, else the read credential; a node, label
  ids or the viewer with the read credential, then each mapped one, first
  answer wins. While the map is empty, `githubLookupFallback`
  (`read-through/fallback.ts`, C149) reads everything:
  `SCRO_GATE_PROXY_CREDENTIAL_ID` when set, else the one credential with the
  GitHub gate the credential read names (`proxy/docs/seam.md` §8), else none,
  and every lookup fails.
- Every failure is a `ResolverError`: network, timeout (10 s), a non-200 from
  the proxy process or GitHub, GraphQL errors, an answer that does not decode. The
  reason is `not-found` only when GitHub says so; nothing else escapes. Its
  `detail` says what failed, never a body or a secret, and `retryAt` when the
  limit that refused it frees up: GitHub's rate limit for the vaulted token
  (a `403` or `429` with `x-ratelimit-remaining: 0`, `retry-after`, or a bare
  `429`) or the fetch budget (the proxy process's `429` with `Retry-After`).
  A deny that needs the default branch names both (`defaultBranchFailure`),
  read again from the call's memo.
- `broker-fetch.ts`: one `POST` per persisted query carrying
  `readThroughQueries[name]` from `@scro/core` byte for byte; a PR's files
  take one per page and a push's compare one per 100 trees it walks. The
  proxy process forwards it only if its SHA-256 is in the shipped list.
  `brokerRest` sends a REST `GET`, which the proxy process forwards only to a listed path, never
  with a query string (`brokerRest` refuses `?` and `#` before sending), and
  within the GitHub gate's fetch budget, for
  what GraphQL cannot read: a release by id (D199), a variable's value
  (D206), the compare of two commits (D208) and a workflow's file path by its
  id (persona-02 §1); for a repo's default branch, which a push to any
  branch needs, so that a spent GraphQL quota does not block pushes (C182);
  and for a PR's state, auto-merge, head branch and labels, which every
  check of a freeze needs (C225). Only whether a PR is in GitHub's merge
  queue stays GraphQL, which REST does not show.
  GitHub's 404 is `not-found`.
  Redirects are not followed.
- `broker-env.ts`: `readThroughPaths`, the `GET` globs the gate needs, each as
  narrow as its lookup allows,
  and the text of `deploy/proxy-gate.env.example`, which also carries the
  AWS gate's fetch lists from `packages/core/src/aws/lookup.ts` and the
  Cloudflare gate's fetch paths from `packages/core/src/cloudflare/lookup.ts`.
  After you change a document in `packages/core/src/github/read-through.ts`,
  a path or an AWS list, run
  `bun apps/web/scripts/proxy-gate-env.ts` and commit both files it writes:
  the env file and `deploy/railway/template.json`. A test fails until you do.
- The AWS gate's lookups (`aws/read-through.ts`, `withAwsLookups`) send
  each `awsFetchOperations`, `awsFetchPaths` or `awsFetchSubresources` read
  of `packages/core/src/aws/lookup.ts` through `brokerFetchBytes`, with no
  memo. Any refusal or transport failure fails the lookup, and the `ask` that
  needed it is `deny`. In tests, `test/aws-gate.ts` `testAwsGate` answers
  them from `testAws`, and `test/fake-aws-proxy.ts` makes the proxy
  process's checks.
- `test/fake-broker.ts`: an in-process fetch listener that makes the proxy process's
  checks with the allowlists from the shipped file, so a test fails when
  the gate sends a query that is not persisted or a path that is not listed.
  `fakeBroker(reply, credentials)` accepts the given credential ids, answers
  each forwarded query with `reply(call, credential)`, and records
  `forwarded`, `readWith` (the credential of each) and `refused`. `worldLayer(world, url)` from
  `test/harness.ts` reads GitHub through that fake; without `url`,
  `ReadThrough.layerFixed` answers from `world.github`, unmemoized.

## Authorize call

`src/server/authorize/authorize.ts`, `POST /v1/authorize`, wire format in
`../proxy/docs/seam.md` section 1 (`proxy/docs/formats.md` wins). It checks
the bearer, decodes the call, and hands it to the gate the call's `gate`
names in `src/server/gates.ts`. A gate this process does not run is `deny`
403 `text/plain` `scro: this gate process runs no gate <id>`, recorded with
reason `no-gate`. A gate it runs takes any URL; the GitHub classifier denies a
host it does not serve. The flow is `src/server/authorize/flow.ts`, generic over a
`ServedGate` (`served-gate.ts`); the GitHub gate's is
`src/server/github/gate.ts`, which supplies each GitHub step below. The
AWS gate's is `src/server/aws/gate.ts` ("The AWS gate" below).

1. Bearer check (401), then decode and `wellFormed` (an unreadable call is
   `deny` 502, also one without `gate`, `credential_ids` or `agent_addr`).
2. A blocked machine never gets here: the proxy process refuses its requests
   first (C-machine-block).
3. `classifyRequest` from core with the policy's chatops commands; a
   `ClassifyError` is `deny` 403, `unclassifiedMessage`: the method and path,
   then its message.
4. `evaluate` the policy. `deny` → `policyDenyMessage`.
5. Choose the credential with core's `chooseCallCredential` over the policy's
   credential map (D182). A refusal is `deny` 403 naming the owner.
6. Frozen branches (`github/frozen-branches.ts`, the served gate's `holdBack`, D176): a push, branch delete,
   merge into or update of a branch frozen for an auto-merge, a bot command
   or a merge label, or a retarget of its PR, is `deny` 403, after a re-read
   of that PR shows it open (and, for GitHub's auto-merge, auto-merge still
   on or the PR in the merge queue, whose deny names the queue; for a merge
   label, the label still on it). A failed re-read keeps the freeze and
   returns a generic denial. An action core's
   `freezeTrigger` names (a `pr.auto_merge`; a `pr.merge`, `pr.auto_merge` or
   `review.approve` with a chatops `command`; a `label.add` of a merge label,
   `isMergeLabel`) looks up its head branch first; a failed lookup is `deny`,
   and a merge label on an issue freezes nothing. `allow` → `allow` naming
   the credential.
7. `ask`: a late approval of the same fingerprint (keyed with the retry key
   over the `request_hash` for the chosen credential, or over the module's
   retry digest: a git push's ref updates, C199, or a secret write less its
   sealed value, C-secret-write-retry), else grants, else open
   or join the approval, with the credential and the body HMAC in its intent,
   notify on open, and hold. Nothing stored holds an unkeyed hash of a body
   (C86). An ask the
   facts show unreviewable is `deny` 403 instead of an approval (spar 2.4).

Before an approval or a grant lets a request through, `recheck` classifies it
again in a fresh resolver and compares it with core's `recheckDifference`:
the same actions, and the same value for every target but `defaultBranch`.
A difference is `deny` 409 and expires the approval (D196). The comparison
is one rule for every action; what an action pins is what its classifier puts
in its targets, so a new pinned value goes into the classifier, not here.

GitHub replies about stored approvals describe the current request. A changed
approval re-check uses fixed text. The stored targets and facts remain
available to the review and audit surfaces.

Any `allow` with a freeze trigger records the freeze of its head branch
before it answers; a bot's freeze stores its `command`, since only the PR
closing or the person's lift ends it, and a merge label's its `label`, which
ends it once GitHub no longer shows the label on the PR. Every path ends in the flow's `answer`, which builds `allow` with
`credential_id` and core's `allowRequestHash`, or the module's `denyAnswer`:
for GitHub a GitHub-shaped deny (`github/answers.ts`: REST, GraphQL and git
shapes), and one `decision` audit row
naming the credential. A defect anywhere becomes `deny` 503. `okDenyAnswer`
answers `POST /graphql` and `POST …/git-receive-pack` with the status-200
shapes (D187).

- Deny messages start with `scro:`; the agent skill relies on it. The first
  line names the action and target (`describeAction`), later lines say what
  to do. For REST, `gh` prints the first line after the status. The
  status-200 shapes make `gh` print the message as a GraphQL error and git
  print `[remote rejected] <ref> (scro: …)`, each line a sentence: a line
  that ends without a stop gets a period. In tests, `denyReason(answer)` from `test/harness.ts` reads the
  message out of any shape.
- Statuses: D110. Never answer anything but 200 after the bearer check.

### The AWS gate

`src/server/aws/gate.ts` runs the same flow with the AWS module of
`@scro/core/aws` (`docs/design/aws-gate.md`):

- `classifyAwsWithLookups` reads the call by its `signing` and classifies
  it; when the policy asks, it runs the §8 lookups of each asked action.
  `Unclassified` is `deny` 403, `awsUnclassifiedMessage`: the method, host
  and path, then the reader's or classifier's reason.
- `deny` → `awsPolicyDenyMessage`, which names the action, its operation and
  targets (`awsActionText`, also the audit row's). A revoke the lookups made
  `iam.policy_grant` says why: its removed document holds a `Deny`, or could
  not be read.
- `awsCredentialChoice`: a call offers exactly one candidate, else `deny`.
- `holdMillis` 0: an `ask` answers the ask refusal at once, code
  `ScroApprovalPending`; the retry matches its approval by the retry digest
  (`awsRetryRequest`). Every deny is in the protocol's error template
  (`aws/answers.ts` `denyAnswer`).

Before an approval opens, on every gate, the flow builds the render model
`approval.begin` would serve, less the store's context lines, and checks it
with core's `decodeRenderModel`. A model the vault page would refuse, such as
a 1000-key `DeleteObjects` past the 256 KiB bound, is `deny` 403
`unreviewable` with the reason, and opens no approval.

### The hold

Before anything else, `ask` denies a request the person denied for an hour
with "Deny, and don't ask me again for 1 h" (a standing deny,
`ApprovalStore.findDenied`), opening and notifying nothing. A plain deny
covers its request only, so the same request asks again. It matches the fingerprint, or the approval's `deny_key`: core's
`standingDenyKey`, the agent and each action with the targets the re-check
compares, so the same request worded otherwise is denied too.

`openApproval` marks the approval as held by the call (`ApprovalSignals.hold`)
until the call has its answer. Two caps refuse a new approval with 429:
`pendingApprovalsCap` (15) counts every pending approval of the agent, and
`heldApprovalsPerAgent` (5) only held ones. A new approval notifies through
`ApprovalNotices` ("Notifications" below). The pages show which approvals
are held (`waiting`), and `/sign/verify` on a held
approval answers once the held call has its answer (`released`, at most
`outcomeWaitMillis`), so the page can say the command went through.

`hold(id)` listens on `ApprovalSignals`, re-reads the approval, and waits up to
`holdMillis` (90 s) only while it is pending, or until the request's abort
signal fires: the proxy process aborts the call when the agent's connection or
the window closes (proxy D120). An aborted call answers `deny` with reason `abandoned`,
and `consumeApproved` and `spendGrants` check the signal right before they
spend, so an approval the agent stopped waiting for stays `approved` for one
retry. In tests, `brokerCall(request, signal)` aborts like the proxy process. Whoever decides an approval
(`approveApproval`, `denyApproval` in `approvals/approvals.ts`, `syncVaultBlocks` in `approvals/vault-blocks.ts`,
`storePolicyVersion` through `approvals/settle.ts`)
wakes its listeners after the transaction commits. Listening before the
re-read means a decision between the two is never missed. Nothing polls.

After the hold: `Approved` → `consumeApproved` (the re-check, then the
`Consume` compare-and-set); `Consumed` by another call → grants or deny;
`Pending` → deny with the approval URL and id; `Denied`, `Expired` → deny;
`Settled` → `decideCall` starts the call over (at most three starts), so it
goes through by the grant or rule that settled it.

## Approvals

`src/server/approvals/`:

- `store.ts`: `makeApprovalStore(gate, …)`, one gate's approvals in the one
  table; `ApprovalStore` is GitHub's. The queue, the approval page, the vault
  page and the agent API read every served gate's (`Gates`,
  `findApprovalOn`). Every change goes through core's `transition`
  and is written as a compare-and-set on `status`, so two consumers of one
  approval cannot both win (D27). One pending approval per fingerprint
  (partial unique index).
- `grant-store.ts`: `GrantStore.use(uses)` spends each grant's `count` uses,
  the pairs core's `coveringGrants` returns, in one transaction with a
  conditional increment, all or none. `revoke` ends a grant now
  (`revoked_at`) for a reason (`revoke_reason`: `person`, `block`,
  `replaced`, `policy`, `forbidden`), `revokeAgent` every grant of an agent; `active`,
  `live` and `use` skip revoked grants; `ended` lists the grants that ran
  out, were used up or were ended, and why.
- `approvals.ts`: the operations that change state, audit and wake.
- `handlers.ts`: `GET /api/approvals` (queue by agent), `GET
  /api/approval?id=` (canonical intent, grant cap, the agent's queue, changes
  since the last approved intent, and `firstTime`: repos the person never
  approved anything on, an agent that never asked before, the three
  `options` of a pending approval, the grant it created, what settled
  it, why a pending one asks although a yes or a no of its agent came near
  it (`askContext`: a grant in force only its exclusions keep out, a
  covering grant that ran out within the hour, or the person's deny of the
  same request within the hour; in-force-now §3.2), the next request (`nextRequest`) and the person's `afterDecision`,
  C217), `POST /api/approvals/deny`, `/api/approvals/end` (End on an
  approved approval the agent has not sent: `Expire`, `ended_by`
  `person`), `/api/approvals/ask-again` (ends a standing deny: `denied_until`
  set to now), `/api/approvals/choose` (the grant option
  the vault page preselects) and `/api/approvals/stop-asking` (the draft of
  "Stop asking", built by the gate's `pages.stopAsking`). Both take
  `selected`, names picked beside the request's own, only from the ones the
  detail's `options.selection` offers. `observed-values.ts` keeps the names
  the person signed for along the dimensions a gate's module declares
  (`observableDimensions`, C-observed-values). `settle.ts` settles the waiting approvals a new grant
  or version lets through. `replace.ts` finds the agent's yeses a new grant
  contains, its grants (`pages.grantContains`) and its approved approvals it
  lets through, which `approveApproval` ends as `replaced` in the
  transaction that stores the grant, and which the vault page names as
  "Replaces" lines under the sentence before the tap (C243, C279); its
  `staysDenied`, the agent's standing denies the grant leaves, which the
  vault page names under the same sentence ("Stays denied until …", C286).
  `policy-ends.ts` finds what a policy version ends (`pages.policyEnds`,
  in-force-now §4.4): every agent's grants and approved approvals as
  `policy` or `forbidden`; `storePolicyVersion` ends them, and the vault
  page's policy ceremony names them before the tap (C246).
  `standing-denies.ts` lists the standing denies whose request a version
  would allow: the policy review, a proposal's review and "Stop asking"
  carry them, and a draft, `policy.begin` and `storePolicyVersion` refuse
  the version while one stands (C273). Approving and lifting
  a freeze hand off to the vault page (`vault/approval.ts`,
  `vault/lifts.ts`), and lifting a block opens the machine there. The queue and the Now page also list
  every freeze GitHub does not show over (`liveFreezes`).
  `sameAddressAsAgent` in the approval's detail compares the agent addr
  stored with the approval with `clientAddress(request)`
  (`src/server/client-address.ts`, `addressMatch`, D222): `host` for the
  same loopback, private or IPv6 address, `network` for the same public IPv4
  address. The page warns in red for `host`, or `network` in a desktop-class
  browser (`lib/device.ts`); a phone on a shared network gets a quiet line.
- `agent-blocks.ts`: `AgentBlocks`, the copy of the blocks the proxy process
  keeps and enforces (C-machine-block). `vault-blocks.ts` copies them from a
  vault state read: every minute with the lock alerts, at a read of the Now
  page or the waiting list, and while a block is in force also at a read of an
  approval. For each new block it denies the pending approvals and ends the
  approved approvals and, for a whole machine or cloud job, the grants
  (`revoke_reason` and `ended_by` `block`, or `instance-block` for one run,
  C226).

Signing, on the vault page: `approval.begin` answers the grant offer the
policy in force allows (`github/grant-offer.ts`: each width's scope and the
cap). The page offers that grant alone, its durations
within the cap, and approves once when none is chosen (C287,
C-loophole-warnings-policy-only). At
`approval.finish` the gate accepts the scope only if it equals
`grantScopeFor`'s at a width the policy allows, else `409 grant_refused`,
and recomputes the D50 challenge before it verifies. Lifting a freeze signs the D60
digest of
`{kind: "branch.unfreeze", prRepo, pr, repo, branch, frozenAt, nonce}`. A deny by the person stands
for `standingDenyMillis` (`denied_until`); a block's denials do not.

### Add an action's facts to the approval page

The page renders only the intent (`packages/core/src/github/intent-schema.ts`, on the generic `packages/core/src/intent-schema.ts`), so
facts go into the intent when the approval is created:

1. Add a gatherer to `gatherers` in `packages/core/src/github/intent-facts.ts`. It
   gets one classified action with its mode, and the request's body when
   the gate read it as JSON (what the request itself sets, e.g. release notes),
   and returns `facts` (the gate
   looked them up: give each a stable `key`, `<subject>:<name>`, a `label`,
   and `code: true` for SHAs, refs and paths), `agentText` (the agent wrote
   it: titles, commit messages) and `unreviewable` (a deny message when the
   person could not judge an `ask` action from the facts). A failed lookup
   returns a fact that says so.
   - The page marks a fact for attention when its value is not the
     reassuring one for its name: `none` for `sensitive-paths`, `success` for
     `checks`, `0` for `behind` and `off-default` (`factNeedsAttention`).
     Reuse those names for those meanings.
   - Sensitive paths are `isSensitivePath` in
     `packages/core/src/github/sensitive-paths.ts`, the one list.
2. If the gatherer needs a new lookup, add it to core's `Resolver` and its
   persisted query to `packages/core/src/github/read-through.ts`, then implement it
   in `read-through/resolver.ts` ("Read-through fetch" above).
3. Nothing in the page changes: `IntentFacts` lists every fact first, one
   row each, plus a word diff row for a variable write that replaces a value, and `IntentAgentText` boxes every agent text below. Facts are
   gathered once, when the approval opens, so a value that changes (CI) is
   the value when the agent asked. `intentChanges` compares facts by `key`,
   so the "changed since" table picks the new fact up.
4. Changing the meaning of an existing field is a new intent version.

## Agent API

`/v1/agent/*` serves the `scro` CLI and MCP server (D33). The proxy process's
agent host forwards an agent's call with `X-Scro-Agent-Id`, `X-Scro-Agent-Addr`,
`X-Scro-Agent-Credentials`, `X-Scro-Timestamp` and `X-Scro-Signature`;
`proxy/docs/formats.md` ("Agent signature") defines the v3 HMAC over the agent
addr and gated credentials too. A call without `X-Scro-Agent-Addr` or
`X-Scro-Agent-Credentials` is 401. A call from an ephemeral token adds
`X-Scro-Instance-Id`, signed under `scro/v1/agent-instance`; one outside the
`instance_id` syntax is 401.

- `src/routes/v1/agent/$.ts` sends every method and path to `agentApi` in
  `src/server/agent/api.ts`. Do not add route files under `v1/agent`; a test
  fails if one exists.
- `agentApi` verifies the signature first (`signature.ts`, `AgentSignatures`),
  then routes by path. A missing, bad, stale (more than 60 s off) or repeated
  signature is 401. Seen signatures live in memory in two 120 s windows, each
  call checked in constant time; a timestamp before the process started is
  refused. The body is read with a running count and refused past 256 KiB.
- A verified call then spends its agent's rate limit (`rate-limit.ts`,
  `AgentRateLimits`): 120 calls a minute, and 30 `can` calls on top. Past it
  the answer is 429 with when to retry.
- Handlers take the verified `AgentCall` and answer only about its agent; an
  approval is the call's only when their instance ids match, or neither has one:
  `handlers.ts` (whoami, actions, policy, can, proposals), `approvals.ts`
  (the agent's approvals, `?wait=N` up to 60 s), `can.ts` (the dry run),
  `unfreeze-requests.ts` (an ask to unfreeze a PR's head branch, C229: the
  first ask of a freeze is stored on its row and notifies, kind `unfreeze`,
  opening the vault page's Unfreeze; a later one answers 200 and notifies no
  one; a freeze GitHub shows over ends at the ask, 404).
- The dry run looks GitHub up only for repos of listed owners, by name, and
  only with a GitHub credential the calling token holds
  (C-dry-run-token-keys): its resolver refuses any other lookup, node ids
  included. The answer counts skipped request lookups. Branch freeze checks
  keep their lookup diagnostics out of the answer and require a successful
  read to show freeze details. A token with no GitHub credential is refused
  before any lookup.
- Request and reply schemas live in `packages/core/src/github/agent-api.ts`, and
  the replies for a gate other than GitHub's in `packages/core/src/gate-agent-api.ts`, so
  the CLI decodes the same shapes.

To add an endpoint, add its schemas to `agent-api.ts`, its handler to
`src/server/agent/`, and its path to the table in `api.ts`.

In tests, `TestAgent` from `test/agent.ts` sends calls signed as the proxy
process would; `serveAgentApi(agentId)` serves the agent API on 127.0.0.1
behind a proxy process stand-in, for the CLI tests.

## Notifications

`src/server/notify/`: `Notifier.notify({kind, title, body, url})` sends Web
Push to every subscription, and a sealed notice through the push relay to
every APNs device, that does not mute `kind` (`approval`,
`proposal`, `lock`, `token`, `key`, `passkey_offer`, `unfreeze`, `scan`; `NoticeKind` and
`noticeKinds` in `lib/approval-api.ts`, and the bell's words for each in
`kindWords`, `components/Notifications.tsx`: a new kind adds all three, and
gets its own switch) and posts
to `SCRO_GATE_NTFY_URL` when set, whatever the kind. It never fails. A new
approval's text is what the request does, the title of the presenter's first
section (operation words, C416), then the action and target
(`intentSummary`), never agent text.

Every push also carries `waiting`, from `waitingSummary` (`waiting.ts`):
the waiting list's count and the waiting ids that fit
`pushWaitingIdsBytes`, read from the gate's tables and the reads the pollers
last made, so a push never waits on the proxy process. A notice names the
waiting ids it announces in `waits`; the service worker closes it once the
list names none of them (C263). The ntfy topic gets none of them.

- `approval-notices.ts`: `ApprovalNotices.opened(record)`, how a new approval
  notifies. An agent's first approval in a `noticeWindowMillis` (60 s)
  notifies at once, with its summary; those it opens before the window ends
  go out in one notification, "machine X has N requests to decide", if one of
  them still waits: at the window's end, or `holdLeadMillis` (20 s) before the
  earliest hold among them ends when that is sooner. An agent sends at most
  `noticesPerWindow` (2) in any window, over every gate
  (C-approval-notice-deadline). The timers are fibers in a `FiberMap` per
  agent, in process like the hold.
- `proposal-notices.ts`: `ProposalNotices.filed`, how a proposal notifies:
  an agent's first in a window at once, the rest together at the window's
  end, opening the proposal, or the list when that announces several. The
  agent API calls it for a proposal with an edit that changes an answer; one
  that changes nothing notifies nothing. The text names the agent and the gate, never the reason
  or the edits.
- An unfreeze request (`agent/unfreeze-requests.ts`, C229) notifies once per
  freeze, kind `unfreeze`: "agent X asks you to unfreeze B in R", opening
  the vault page's Unfreeze of that freeze, which goes back to the Now page.
- The workflow scan (`github/workflow-scan.ts`, C232) notifies once per
  scan, kind `scan`, when it finds a job that hands secrets to any branch
  push and that the repo's last scan did not find: the first such job and
  how many more, opening History on its Workflow scan tab.
- `start-notices.ts`: the start notices (C264). `markNotified`
  (`notifier.ts`) sets `notified_at` on each approval and proposal a notice
  names, and on a proposal filed silent; once the pollers' first reads are
  in, or after 30 s, a start sends one notice per agent for its pending
  approvals and one for its open proposals that have none. Production only:
  `runtime.ts` starts it.
- `lock-alerts.ts` and `token-alerts.ts`: the pollers of the vault state read
  and the token expiry read (`proxy/docs/seam.md` §7, §9), each a pure
  `next…` over one read and an in-process memory, and a layer that polls
  every minute through `ProxyReads`, as `key-notices.ts` polls the notice
  read every 3 s. Production only: `runtime.ts` starts them. The vault state
  poller also announces each pending passkey change the read lists
  (`securityAlerts`, C289) at its start, 12 h before its earliest finish,
  at it, and when it leaves the list, to every device whatever it mutes
  (`Notice.everyDevice`), with an `ntfy` text that names no passkey. It is also the rollback witness: it keeps the last `state_seq` and
  audit record count in `vault_witness` and sends one lock alert when either
  goes down (`rollbackAlert`, C281).

- `vapid.ts`: the VAPID key pair, generated and stored on first boot.
- `push-subscriptions.ts`: one row per device, with the session that
  registered or last renewed it (`session_hash`, no foreign key) and that
  session's passkey (`passkey_id`). It outlives the session's idle and 7-day
  end. `Sessions.end` (logout, also of an ended session) deletes it;
  `Sessions.endAll` leaves it, so no session silences another device (C272).
  `Sessions.keepPasskeys` sets `passkey_gone_at` once its passkey leaves the
  proxy process's list: `listFor` then gives it `lock` notices only, and
  `list` deletes it `passkeyGoneAlertsMillis` (24 h) later. `list` deletes
  and skips rows 30 days past `seen_at`, which `Sessions.find` moves on each signed-in
  request of the session and `add` on each registration, with the browser's
  User-Agent (`user_agent`, the first 512 characters). An endpoint another
  session registered moves only with the same keys. A push service's 404 or
  410 removes it. An APNs device is a row with the native app's `device_key`,
  `relay_token` and `relay_expires_at` in place of the endpoint and its keys
  (`0041_apns_devices.ts`). `addApns` inserts or renews by device key for the
  live owning session and preserves its mutes. A different session must use
  a new device key from a fresh pairing.
  `remove` deletes an APNs device only while it holds the relay token the
  relay refused. `devices` lists the rows for the
  passkeys page, each by an id that is `sha256Base64Url` of its endpoint or
  device key, never either. `stop` finds and deletes the row for its current
  owner in one transaction. The handler audits only a committed deletion.
- `push-relay.ts`: the sealed notice and the push relay's `/v1/send`
  (`docs/design/push-relay.md` §3, §4). `noticeJson` empties `waiting`'s ids
  when the sealed notice would pass 2,800 bytes, `sealNotice` seals the Web
  Push payload to the device key with HPKE (`hpke.ts`, RFC 9180 from
  WebCrypto) from a fresh ephemeral key, and `relayOutcome` reads the
  answer. `hpke.ts`'s `sealBaseFromFixedKey` and `encapsulate` take a fixed
  ephemeral key for test vectors; `.oxlintrc.json` keeps them out of
  production imports. `relayLevel` always returns `"active"` (Time Sensitive
  is kept outside iOS 1.0); the push relay still accepts `time-sensitive` for
  older-gate wire compatibility and always emits the generic original APNs
  alert at `active` (`docs/design/push-relay.md` §4).
  `Notifier` posts it with redirects refused: the push relay's 410 with
  `{"error":"unregistered"}` removes the device while it holds that relay
  token, and any other 410 is logged; its 403 `expired`, or a
  `relay_expires_at` already past, which the gate does not send, keeps it
  and logs a count. `docs/testdata/notice_hpke.json` pins the seal for the
  native app's tests.
- `lapse-notices.ts`: a legacy (`notice_version = 0`) subscription or APNs device
  gets one notice, to that device only (`Notifier.notifyDevice`), 7 days before
  its 30-day lapse, naming the date (`lapse_noticed_at`); a visit puts the lapse
  out again. A signed iOS v1 (`notice_version = 1`) registration strictly uses
  `Notifier.sendSignedAlert` (never unsigned v0) with a fixed iOS 1.0 alert:
  7 days before inactivity lapse (gated once per `seen_at` via
  `lapse_noticed_at` when staged, or once for the fixed `created_at + 30 d`
  deadline when enforced, with sign-in-again copy) or 24 hours before
  `relay_expires_at` (gated once per `relay_expires_at` via
  `relay_lapse_noticed_for`), updating those columns only after `sent` without
  bumping `seen_at`. Production only: `runtime.ts` polls it every hour.
- `handlers.ts`: `GET /api/push/key`, `POST /api/push/subscribe` (answers
  the kinds the device mutes), `/api/push/muted` (sets them; only this
  session's), `/api/push/unsubscribe` (only this session's), `POST
  /api/push/apns` (the native app's registration at each launch; answers the
  device's id and mutes, 400 for an expired relay token, 409 when the session
  cannot register that device key, or 503 without a push relay), `/api/push/apns/muted`,
  `/api/push/apns/unregister` (only this session's), `GET /api/push/devices`
  (each device's name, "scro app" or from `lib/device.ts`'s `deviceName`, its passkey, when
  it turned on, its last visit, whether its session is signed in, and until
  when it gets lock alerts only once its passkey left the list) and `POST
  /api/push/devices/stop` (this session's own device only, a `push.stop`
  audit row; another device's answers 403, C272), all behind a session. The page
  subscribes again after each sign-in (`subscribedHere`).
- `OutboundFetch` is the HTTP client; tests record its requests.

## Security headers

`src/server/security-headers.ts` sets these on every response:

- `Content-Security-Policy` with a per-response nonce for scripts and styles,
  and `frame-ancestors 'none'`. The router stamps the nonce on every script and
  stylesheet it renders. Inline `style` attributes and inline scripts without
  the nonce are blocked.
- `Permissions-Policy: publickey-credentials-get=(), publickey-credentials-create=()`: the UI origin never calls WebAuthn (C3).
- `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.

## Test a vault ceremony

`test/software-authenticator.ts` exports `SoftwareAuthenticator`, the vault
page's passkey in tests. It answers `create(options)` and `get(options)`
with WebAuthn JSON: ES256 keys, "none" attestation, a signature counter.
`adopt(passkey)` takes over a passkey `scro-proxy-testkit` registered.

- `userVerified = false` makes the next response report presence only.
- `get(options, { origin })` signs for another origin.
- `credentialIds` lists the credentials it holds. `aaguid` is random per
  instance.

`test/harness.ts` drives the handlers the way the pages and the vault page
do:

- `testLayer`: the app over an in-memory database, on `http://localhost:3000`,
  with the vault page at `https://vault.example`.
- `TestVault`: the proxy process's passkey list, fresh per layer build.
  `enroll(authenticator, kind)` lists a passkey; `unlist(id)` removes one.
- `TestBrowser`: one cookie jar. `get(handler, path)` and
  `post(handler, path, body)` build the request when the effect runs, run the
  handler and return `{ status, body, setCookie }`. One effect can run twice.
- `vaultCall(name, body)` calls `/v1/vault/{name}` as the relay does;
  `begin`, `tap` and `ceremony` play the vault page.
- `setUp` (enroll, then sign in), `signIn`, `signPolicy`, `signDraft`,
  `approve`, `liftFreeze`: whole flows.
- `decode(Schema)`: decodes a reply body.

```ts
it.effect("a registered passkey signs in", () =>
  Effect.gen(function* () {
    const phone = newAuthenticator()
    yield* enroll(phone)
    const reply = yield* signIn(new TestBrowser(), phone)
    assert.strictEqual(reply.status, 200)
  }).pipe(Effect.provide(testLayer)),
)
```

- Provide `testLayer` per test. Each test then gets a fresh database.
- `TestWorld` is what lies outside the gate process: `github` (the resolver's data;
  `setPullRequest` changes it mid-test), the policy (`"signed"` reads the
  signed policy in force; the default pins `defaultPolicy(["octo"])`), and
  `sent`, every Web Push and ntfy request (`notices` are the ntfy bodies).
  `worldLayer(world)` is `testLayer` over that world.
- `brokerCall(request)` sends the proxy process's authorize call for an agent request
  and decodes the answer; `callFor` builds the call; `brokerPost` sends raw
  JSON with any bearer.
- `approve(browser, authenticator, id, grant?)` approves the way the page does.
  `queue`, `approvalDetail`, `pendingApprovals` read the approval API.
- A held call runs in a forked fiber. `holding(n)` waits until `n` calls hold;
  `runOutHold(n)` then moves `TestClock` past the hold. `pendingApprovals`
  waits until an approval is pending. All three wait on
  `ApprovalSignals.nextListen`, the next time a call starts to listen, never
  on a count of event-loop turns: a call's Web Crypto digests run on libuv's
  thread pool, which a busy CI machine runs any number of turns late. Wait for
  anything a call does with `untilListened(check)`; `settle` covers only the
  few turns from a listen to the hold's timer.
- `it.effect` runs on `TestClock`. Move time with `TestClock.adjust` to expire
  ceremonies, sign-in codes and sessions.
- `vault/vault.test.ts` covers the relay's transport, the assertion check,
  sign-in and the re-sign; `vault/render-model.test.ts` checks the render
  model vectors in `../proxy/docs/testdata/render-model.json`.
  `audit-exports/serializer.test.ts` and `audit-exports/audit-exports.test.ts`
  cover self-scoped approval list pagination, the redaction allowlist,
  exact creator binding, gate-side snapshot freeze, cursor binding, and
  single-collection lifecycle. Pending export requests appear in `Now → Waiting`
  and hand off from `/audit-exports/$id` (no key icon) to the vault page's
  `#audit-export=<id>` navigable `<section class="view">`.
  `authorize/authorize.test.ts`, `approvals/approvals.test.ts` and
  `notify/notify.test.ts` cover the authorizer, the approval API and
  notifications.
- Import `test/` only from `*.test.ts` files.
