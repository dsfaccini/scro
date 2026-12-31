# UI states

The owner approved §8 as recommended (U1 to U6, 2026-11-26). Steps 1 to 3
of §6 are built (C180, C181, C188 to C192); the **Today** columns of §4 say
what is built.
§1 describes the code at `7da81ea`, before them.

Each UI flow of scro's two web surfaces, the vault page
(`proxy/internal/admin/assets/`) and the gate app (`gate/apps/web/`), as
states and transitions: what each screen shows, where today's code shows
stale or impossible content, how the code should hold the states, how tests
derive from them, and the order to build the approved design-review
decisions and approval options on them.

## 1. What goes wrong today

The owner's trigger (feedback 2026-11-26, item 23): on his iPhone he approved
on the vault page, tapped the in-app browser sheet's X, and landed on the
app's view of the request he had just approved, still offering Approve.
The state cases of his feedback (items 3, 8, 17, 18 and 23) trace to three
causes in the code; items 13, 21 and 22 say what the states should show
(§4). Item 5 is built (C178).

**A. The page that hands off has no state for "handed off".** Every gate
page that opens the vault page calls `handOff` or `signOnVault`
(`gate/apps/web/src/lib/client.ts`), which runs `window.location.assign` and
returns at once; the page then reloads its data, before the person has tapped
anything, and never reads it again. On an iPhone home-screen app the vault
page opens in a sheet over the app, whose page stays as it was (C178). C178
gave only two pages a way back: `/login` and `VaultLockBanner` read
`GET /api/session` when the page comes back into view (`useSessionWatch` in
`components/VaultLock.tsx`). No other page reads the object it handed off.

| Page | Hand-off | After the person comes back | Code |
|---|---|---|---|
| Approval | approve, lift the machine's block | "waiting for you" and Approve, after the approval (the trigger) | `Approval` in `routes/approvals.$id.tsx`: `run` calls `load` right after `approveOnVault` |
| Proposal | sign | the proposal open, its Sign button offered, after it applied | `Proposal` in `routes/proposals.$id.tsx`, `run` |
| Policy | sign a version | Reviewing with its Sign button, the old version in force | `PolicyPage` in `routes/policy.tsx`, `sign` |
| Onboarding | sign version 1 | the four steps and Sign, after version 1 is signed | `Onboarding` in `routes/onboarding.tsx`, `sign` |
| AWS policy | sign a version | as the policy page | `AwsPolicyPanel` in `components/AwsPolicyPanel.tsx` |
| Queue, activity | lift a block or a freeze | the block or freeze, after the lift | `Approvals` in `routes/approvals.index.tsx`, `Activity` in `routes/activity.tsx` |
| Overview, setup needed | open the vault page to set up | "Welcome to scro … Open the vault page" | `routes/index.tsx`, the `setupRequired` branch |

**B. A finished state keeps the content of the state before it.** The screen
is whatever elements the code remembered to hide. The vault page holds its
state in 28 module-level `let`s and two phase objects (`imp`, `ik`), and
changes the screen through 95 lines that set `.hidden` and 78 that call
`replaceChildren` in `app.js`. The gate pages hold `detail`, `busy`, `error` and
sometimes `notice` side by side, so any combination can render.

| What the person saw | Cause | Code |
|---|---|---|
| The success notice off screen after the tap (item 8) | `#ceremony-done` sits above `#ceremony-body` (`index.html`) and is focused with `preventScroll: true`; the page stays scrolled where the button was | `tapCeremony` in `app.js` |
| A failed tap's message off screen | same: `#ceremony-error` above the body, `preventScroll: true` | `showCeremonyError` |
| The warnings and the signed rows after Approved (F3) | the done view hides only the foot; the address warning, signed rows and gate box stay | `tapCeremony`, `renderTap` |
| A decided approval keeps "A first time" and the same-address warning (F3) | rendered for every status | `ApprovalView` in `components/ApprovalView.tsx` (`FirstTime`, `SameAddressNotice`) |
| A Sign button for a proposal with no effect (F13) | the button renders whatever the diff holds | `ChangesAndSign` in `components/ReviewAndSign.tsx` |
| A disabled Remove on the only passkey (F17) | rendered disabled instead of left out | `renderStatus`, the passkey list |
| Seal greyed out with no reason (item 18) | `submit.disabled` from five conditions, the locked vault and "none ticked" among them, none shown | `updateIntake` |
| No way back to the intake (item 18) | "Store with the GitHub flow" opens the credential form, and leaving the intake step drops the intake's key pair | `storeIntakeGitHub` → `chooseCredential` → `showCredentialStep("form")` → `resetIntake` |
| "Mint a token" after storing a credential meant for an existing token (item 18) | the notice offers Mint whenever no token names the new id | `putCredential` |
| "Back to scro" lands on the app's root, not the approval | the link is `status.ui_origin` | `tapCeremony` |

Item 3, a passkey button still offered after its tap, was Mint again's
second tap; `token.replace` removed it (C176). The class remains: F13 and
F17 above, and the trigger itself, across origins.

**C. Impossible content.** A missing value reaches the DOM as text.
`replaceChildren` turns a `null` argument into the text "null", which the
comment in `tap()` notes and the `h()` helper filters; three calls pass one
anyway:

| Where | `null` when | Seen |
|---|---|---|
| `tapCeremony`: `done.replaceChildren(h(…), backup, back)` | `backup` is `null` for every policy version, lift and sign-in, and for an approval once two passkeys unlock | item 17, "Signed. Version 2 is the policy in force." then "null" |
| `goBack`: `back ? h(…) : null` | `SCRO_PROXY_UI_ORIGIN` unset | not reported |
| `renderIntakeDone`: three `cond ? … : null` children | no GitHub token left, nothing left on the machine, or not sealed | not reported |

Errors are dead ends in the same way: a refused approval shows no button
(F4, `startHandoff`, `ceremonyChecks`), an error banner leads with a code
(F18, `showError`), and the gate's unreadable-intent banner offers nothing
(`Approval`, the `Result.isFailure(intent)` branch).

**What already works**, and is the pattern to extend: the server lifecycles
are machines (`gate/packages/core/src/approval.ts` and `proposal.ts`, the
proxy's `internal/vault` and `internal/intake`); the policy page and the AWS
panel hold a `Step` union (`Viewing | Editing | Reviewing`); the intake and
the import hold a `phase`; the vault lock is a union (`VaultLock` in
`lib/vault-lock.ts`); an approval's status maps to its words in one switch
(`approvalStatus` in `lib/approval-status.ts`); sign-in watches for its
outcome after its hand-off. Each stops at the hand-off or at "done".

## 2. Research

Each source was opened for this design on 2026-11-26. Quotes are verbatim.

**Statecharts and XState.**

- A statechart is "a beefed up state machine", and with one "the behaviour
  can be tested independently of the component"
  ([statecharts.dev](https://statecharts.dev/)). Harel's 1987 paper extends
  state-transition diagrams "with essentially three elements"
  ([Recurse Center on Harel 1987](https://www.recurse.com/blog/59-paper-of-the-week-statecharts-a-visual-formalism-for-complex-systems)).
  SCXML has been a "W3C Recommendation" since 1 September 2015
  ([W3C](https://www.w3.org/TR/scxml/)).
- XState's stable line is 5.33.4 (2026-11-07); 6.0.0-beta.5 came out
  2026-11-23 ([npm](https://registry.npmjs.org/xstate)), and "XState v5 is
  still supported, so there's no rush to migrate"
  ([Stately, v6 beta](https://stately.ai/blog/2026-11-05-xstate-v6-beta)).
  `xstate@5.33.4` is 14,547 B gzip
  ([bundlephobia](https://bundlephobia.com/api/size?package=xstate@5.33.4)).
- v5 types a machine with casts: `context: {} as { count: number }`
  ([Stately, setup](https://stately.ai/docs/setup)), which the gate's lint
  forbids (`consistent-type-assertions`, `gate/.oxlintrc.json`). v6 replaces
  them with `types<T>()` or a Standard Schema
  ([XState agent guide](https://github.com/statelyai/xstate/blob/next/docs/agents.md)),
  and `@xstate/effect` targets "XState v6 beta and Effect 4" but "is
  experimental"
  ([README](https://github.com/statelyai/xstate/blob/next/packages/xstate-effect/README.md)).
- For small cases Stately itself points away from machines: XState's actors
  "may be more than simple use cases need, which is why @xstate/store
  exists" ([Stately, store](https://stately.ai/docs/xstate-store)).

**Typed unions.**

- "Use a state machine or an enum. Not a boolean," against "booleans that
  cannot represent all of the actual states our code can be in" ([Kent C.
  Dodds](https://kentcdodds.com/blog/stop-using-isloading-booleans)); the
  phrase "make impossible states impossible" comes from Richard Feldman's
  Elm Conf talk ([Dodds](https://kentcdodds.com/blog/make-impossible-states-impossible),
  [talk](https://www.youtube.com/watch?v=IcgmSRJHu_8)).
- TypeScript can "rely on `never` turning up to do exhaustive checking in a
  `switch` statement" ([handbook](https://www.typescriptlang.org/docs/handbook/2/narrowing.html)).
- Effect 4 has the same for tags: `Match.tagsExhaustive` "requires handling
  of all possible cases" ([Effect, Match](https://effect.website/docs/v4/api/effect/Match)),
  and `Data.taggedEnum` gives "`$match`, exhaustive pattern matching"
  ([Effect, Data](https://effect.website/docs/v4/api/effect/Data)). The
  gate's core already writes its lifecycles as plain tagged unions with a
  `switch` (`approval.ts`).

**Libraries for a page with no build step.** Robot is "a small functional
and immutable Finite State Machine library"
([GitHub](https://github.com/matthewp/robot)), 1,340 B gzip, one file with
no imports ([bundlephobia](https://bundlephobia.com/api/size?package=robot3@1.4.0),
[jsDelivr](https://cdn.jsdelivr.net/npm/robot3@1.4.0/machine.js)). Zag's
core is "a minimal implementation of XState FSM" for its components
([README](https://github.com/chakra-ui/zag/blob/main/packages/core/README.md)).
XState's ESM build imports sibling chunks; only its 47 kB UMD file is one
file ([jsDelivr](https://data.jsdelivr.com/v1/packages/npm/xstate@5.33.4)).

**Server-driven state.** In hypermedia, "what actions are possible varies
as the state of the resource varies and this information is encoded in the
hypermedia" ([htmx, HATEOAS](https://htmx.org/essays/hateoas/)); Turbo's
morph refresh has "the server broadcasts a single general signal, and pages
smoothly refresh" ([Turbo](https://turbo.hotwired.dev/handbook/page_refreshes)).
Airbnb's server-driven UI "passes both the data and its UI representation
to the client" ([InfoQ](https://www.infoq.com/news/2021/07/airbnb-server-driven-ui)).
→ scro keeps React and the vault page, and takes the part that cures
staleness: the screen follows a fresh read of the server's lifecycle, not
the page's memory (R3, R4).

**URL as state.** TanStack Router holds that "search params represent
application state" and types them with `validateSearch`, which takes an
Effect Schema ([TanStack Router](https://tanstack.com/router/latest/docs/framework/react/guide/search-params));
nuqs stores state "in the URL query string", "the URL is the source of
truth" ([GitHub](https://github.com/47ng/nuqs)). → scro puts the address in
the URL and not the state: a link must never carry an approval option
(approval-options §6.9), and a link an agent writes must never land past a
choice.

**Model-based testing.**

- `@xstate/test` 0.5 is deprecated; 2.0, in beta for XState v6, "walks the
  machine's state graph and runs every path it finds" and drives Playwright
  with `createPlaywrightSut`
  ([README](https://github.com/statelyai/xstate/blob/next/packages/xstate-test/README.md)).
  On v5, `getShortestPaths` "returns the shortest path from the initial state
  to every reachable state" ([Stately, graph](https://stately.ai/docs/graph)).
- Without a library, fast-check's `fc.commands` "compiles them to produce a
  scenario" against a hand-written model
  ([fast-check](https://fast-check.dev/docs/advanced/model-based-testing/)).
  → §5.3 takes the cheap half: the tables give coverage and shortest paths;
  the walks stay hand-written.

**Coming back to a page.** `visibilitychange` fires when the person
"switches to a different app" on mobile
([MDN](https://developer.mozilla.org/en-US/docs/Web/API/Document/visibilitychange_event));
after a back-forward cache restore, data "needs to be updated or cleared",
told apart by `pageshow`'s `persisted`
([web.dev](https://web.dev/articles/bfcache)); TanStack Query's default
refetch on focus listens to `visibilitychange`, not `focus`
([TanStack Query](https://tanstack.com/query/latest/docs/framework/react/guides/window-focus-refetching)).

**The iPhone's home-screen app.**

- Verified: "links outside the scope will open in Safari View Controller"
  ([Apple, WWDC23](https://developer.apple.com/videos/play/wwdc2023/10120/));
  the in-app browser for out-of-scope links exists since iOS 12, and storage
  is not shared with Safari ([firt.dev, 2026-10-13](https://firt.dev/notes/pwa-ios/)).
- One WebKit bug log, from a simulator and an iPhone on iOS 18.7: opening
  the sheet gives `visibilitychange visibility=hidden hasFocus=false`, and
  coming back `visibility=visible hasFocus=false`
  ([WebKit 329593](https://bugs.webkit.org/show_bug.cgi?id=329593)). So
  `visibilitychange` fires and `focus` does not.
- From 2019 (iOS 12.2): "The In-App browser shares storage context with the
  opener PWA", and a link back into scope makes "the PWA close the browser
  and load the content in the standalone window"
  ([firt.dev](https://firt.dev/ios-12.2/)). A 2026 report of an OAuth round
  trip agrees on the cookies ([issue](https://github.com/bhh1893/health-tracker/issues/126)).
- A hazard for passkey prompts: "The Face ID prompt appears in a different
  Home Screen web app" ([WebKit 291258](https://bugs.webkit.org/show_bug.cgi?id=291258)).
- Not verified on iOS 26 or 27 from a primary source: whether the vault
  origin's sheet shares the app's cookies, whether "Back to scro" closes the
  sheet today, whether `pageshow` fires on close. Step 0 of §6 checks them
  on the owner's phone.

**The AI-agent angle.**

- The most direct evidence is Stately's, which sells the tools. XState v6
  ships its docs in the package and a CLI whose commands "work on JSON
  machine definitions and return JSON"
  ([Stately](https://stately.ai/blog/2026-11-05-xstate-v6-beta)); its guide
  for agents says "Preserve the failing event sequence before editing"
  ([agent guide](https://github.com/statelyai/xstate/blob/next/docs/agents.md)).
  Its Claude skill, which makes "implicit state machines" explicit, found
  "17 of 20 known bugs on six unseen pull requests", on "small samples" with
  model judges ([Stately](https://stately.ai/blog/2026-11-23-stately-skill)).
- Research supports explicit specifications in general, not UI statecharts
  in particular: "explicit behavioral obligations nearly halved failures"
  ([Onagh and Nayebi, 2026](https://arxiv.org/abs/2611.20195)); among
  intermediate artifacts for code generation, "state machine modeling
  yielding the most substantial impact"
  ([Xing et al., 2025](https://arxiv.org/abs/2510.24019)); LLMVue builds a
  page transition graph from Vue source to guide GUI tests
  ([2026](https://arxiv.org/html/2606.27665)).
- Agent-tool guides recommend no state modeling; Anthropic's says "Give
  Claude something it can run that comes back pass or fail"
  ([Claude Code](https://code.claude.com/docs/en/best-practices.md)), which
  the table tests of §5.3 are.
- A practitioner made the same move with no library: "a discriminated union
  on `kind`… a pure transition function, `next(state, event)`", because
  "developers and coding agents cannot see these lifecycles anywhere"
  ([issue](https://github.com/Popoch39/typomaniac_v2/issues/158)).
- No tool prints Mermaid from a TypeScript union; Stately's `@statelyai/graph`
  does it for XState machines only ([GitHub](https://github.com/statelyai/graph)).
  §5.3's printer is a few lines over the table.

**Fit.**

| | Vault page (plain JS, no build, self-only CSP) | Gate app (React 19, TanStack, Effect 4, no `as`) |
|---|---|---|
| XState v5 | no: a 47 kB file, against the proxy's rule to add a dependency only when the standard library lacks the feature | no: its typing needs `as` casts; v6 and `@xstate/effect` are beta and experimental |
| Robot | possible, 1.3 kB, but it adds little over a table | — |
| Tagged union and transition table | **yes**: a frozen table and a `step` | **yes**: the idiom `approval.ts` and `gate/AGENTS.md` already use |
| URL | the hand-off fragment, read once and replaced (C150) | the path names the object; search params prefill only |
| Server-driven | the begin answer and `GET /v1/status` | a read of the object on return to view |
| Tests | tables in `node --test`, coverage in `browser.mjs` | tables in vitest, coverage in the browser runs |

Revisit XState when v6 is stable, if a flow grows parallel regions or
delayed transitions the tables do not carry.

## 3. The model

Three layers, each the single owner of one thing:

1. **The server lifecycle owns what happened.** An approval, a proposal, a
   policy version, the vault, an intake, a token. These are machines already
   (§1). A page never infers one; it reads it.
2. **A UI flow owns what the screen shows.** One module per flow: a state
   union, the events, a pure `next(state, event)` that rejects every move
   not in its transition table, the table itself, and one view per state.
   Events are the person's acts (Approve, Deny, pick an option), server reads
   (`Read`), and the page's return to view.
3. **The URL owns the address.** It names the object (`/approvals/apr_…`,
   `#approval=apr_…`) and the return path, never the state. A load or a
   return rebuilds the state from the address plus a server read. A link may
   prefill a form (C150) but never lands in a later state: no link opens a
   tap already chosen or a done view.

The rules every flow follows:

- **R1. One state, one view.** The screen is the view of the current state
  and nothing else. A state carries only the data its view needs, and a
  control exists only in the states that can act on it: the view of a
  decided approval has no Approve to hide.
- **R2. Illegal moves are rejected.** `next` returns nothing for a pair not
  in the table, as `transition` in `approval.ts` fails with
  `IllegalTransition`. The page keeps its state and reports the move; tests
  fail on it.
- **R3. A hand-off is a state, `HandedOff`, on the page that starts it.**
  Its outcome comes only from a server read: when the page comes back into
  view (`visibilitychange` to visible, `pageshow`) and every 3 s while
  visible for 10 min, C178's watch made general. `focus` does not fire on an
  iPhone (§2). A read that shows the object changed
  leads to the outcome; one that shows it unchanged keeps `HandedOff`, whose
  view offers the decision again. No page trusts the way back. From the tap
  until the page comes back into view, nothing moves (C218): the pressed
  button keeps its place and its words, disabled and `aria-busy`, every other
  control is disabled, and the page enters `HandedOff` only once it is back,
  or 5 s after it set off if it never left, then reads at once
  (`useOpening` in `ui-flows/opening.ts`). The vault page's address is read
  before the tap, so the page leaves as soon as what the tap needs is
  stored. The approval page is the exception: it has no `HandedOff`. Back
  from the vault page it shows what it showed before the tap, every control
  usable, and its `Deciding` or `PolicyReview` carries the watch
  (`handedOffAt`), so the person can change the pick and tap again
  (C-approval-page-return).
- **R4. Every page that shows a server object reads it again when it comes
  back into view**, handed off or not: an approval expires, another device
  decides it, a phone sleeps for an hour.
- **R5. An outcome replaces the screen.** A done state shows, at the top,
  scrolled there and focused: the outcome, what it covered, and the next step
  as an action (the next pending approval, Back to the page that sent the
  person). No warning, signed row or control of the decision stays. After
  the person's own decision on an approval the page goes on by itself, to the
  next request or the approvals list as their setting after a decision says,
  which starts with the outcome in one line (C217).
- **R6. Every error state has a way out.** At least one action: Try again,
  Unlock, Deny on scro, Back. The error code goes under Details (F18). The
  message sits next to the control that failed, not at the top of the page.
  A refusal after which the page begins again, such as a tap refused because
  the agent changed the request, says so at the top of the new screen,
  focused, as R5's outcome does.
- **R7. No value reaches the DOM unchecked.** The vault page fills elements
  through one helper that drops `null`, never a raw `replaceChildren`.
- **R8. Every hand-off carries its return path**, under C178's rule: `/` or
  segments of letters, digits, `_` and `-`, on `SCRO_PROXY_UI_ORIGIN` only.
  "Back to scro" goes there. An approval takes none: it goes back to
  `/approvals/<id>/next`, which goes on as R5 says (C217).

## 4. The map

Each diagram is one flow. The tables give each state's screen and, under
**Today**, what the code shows now. Diagrams name events in words; the
built tables name them in code (§5).

### 4.1 The hand-off, both origins

Two flows, one person. The app's flow does not see the vault page; it only
reads the object when the person comes back. The diagram is the other
pages' hand-off; the approval page's has no `HandedOff` and stays in
`Deciding`, as 4.2 shows.

```mermaid
stateDiagram-v2
  direction LR
  state "App: Deciding" as Deciding
  state "App: HandedOff" as HandedOff
  state "App: outcome" as Outcome
  state "Vault page: hand-off flow, 4.3" as Vault
  [*] --> Deciding: Read
  Deciding --> HandedOff: hand off with kind, id and return path
  HandedOff --> Vault: the vault page loads, in a sheet on an iPhone home-screen app
  Vault --> HandedOff: the person closes the sheet or taps Back to scro
  HandedOff --> HandedOff: Read, unchanged
  HandedOff --> Outcome: Read, changed
  HandedOff --> Deciding: the watch ends after 10 min
```

On an iPhone the app's page gets `visibilitychange` to hidden when the
sheet opens and to visible when the person comes back, with `focus` still
false (WebKit bug 329593, §2), so R3 reads on `visibilitychange` and
`pageshow` and does not count on `focus`. A link back into the app's scope
closed the sheet and loaded in the app's window on iOS 12.2 (§2); if it
still does, "Back to scro" reloads the object's page, which reads it fresh.
Neither is verified on the owner's phone (step 0); R3 works with either.

### 4.2 Gate app: an approval

`/approvals/$id`, GitHub's view (`ApprovalView`) and any other gate's
(`GateApprovalView`). The approval options of 4.12 extend `Deciding`.

```mermaid
stateDiagram-v2
  [*] --> Loading
  Loading --> Deciding: Read, pending
  Loading --> Decided: Read, decided
  Loading --> Unreadable: Read, intent unreadable
  Loading --> Failed: read failed
  Failed --> Loading: Try again
  Deciding --> Deciding: Review and approve, one or all, back from the vault page, the watch on
  Deciding --> Denying: Deny
  Loading --> MovingOn: Read, decided, at /approvals/id/next
  Deciding --> Decided: Read, decided elsewhere
  Deciding --> MovingOn: Read, decided, while the watch runs
  Deciding --> Deciding: the watch ends
  Unreadable --> Denying: Deny
  Denying --> MovingOn: denied
  Denying --> Deciding: deny failed
  Decided --> Loading: Next approval
  MovingOn --> MovingOn: Read, landing while the page leaves
  MovingOn --> [*]: the next request (no outcome line) or the Now page (with the outcome in one line)
  state Decided {
    Approved
    Consumed
    Denied
    Expired
  }
```

| State | Shows | Today |
|---|---|---|
| Loading | "Loading" | as designed |
| Deciding | the compact header (`ProviderLabel` mark/tag + provider/channel name `· asked <ago>` and `AgentWaitIndicator`), the sentence (with conditional `scopeDetail` subtitle on non-`Once` picks), the warnings (`.ask-notes`: calm `info` without icon, amber `warning`, red `danger`), the deciding facts (`.ask-facts`), Deny and Review and approve (`.ask-foot`: pinned at `bottom: 0` on phone only while every warning fits above it, else in normal flow after `.ask-facts` before `.ask-more`), then Request details (`.ask-more`); Deny opens its own screen (C-sentence-approval-form); back from the vault page, the same, every control usable, while the watch reads the approval (`handedOffAt`) | built (C180): "Review and approve" (D6); above it, "Review and approve all N" for the request's approval group (C487); the decision unchanged and disabled from the tap until the page is back in view (C218); no hand-off view of its own (C-approval-page-return) |
| Denying | the decision disabled, "Denying…" | built (C180) |
| Decided | the badge first, then what it covered (the grant), with the `approvalStatus` line only where the badge does not say it all (C506), and "Next: `label.manage` from ci-runner" when the agent has another pending approval, else "Back to approvals"; nothing else of the decision | built (C180, C192): the grant in force with **End now**, and what settled the approval; "Next" names the next request, of any agent, and only while the setting after a decision opens it (C217) |
| MovingOn | "Approved `label.manage octo/web`.", one line, while the page replaces itself with the next request, or with the approvals list when none waits or the setting says Show the list; active approval screens omit `Last approved:` / `Last denied:` from the header while `Now` keeps the decided entry | built (C217) |
| Unreadable | "This page cannot read this request, so it cannot show what you would sign." and **Deny** | built (C180) |
| Failed | what failed, **Try again** | built (C180) |
| (401) | the sign-in page with this approval as its return path | `load` assigns `/login?next=` |

### 4.3 Vault page: a hand-off

`#approval=`, `#approvals=`, `#policy=`, `#unfreeze=`, `#signin=`,
`#unlock=` (`parseHandoff` in `render-model.js`), run by `readHandoff`, `startHandoff`,
`renderUnlockStep`, `tapCeremony` and `goBack` in `app.js`.

```mermaid
stateDiagram-v2
  [*] --> reading
  reading --> refused: bad link, not set up, unreadable model, mismatch, failed check, no record
  reading --> unlockFirst: locked since the start, or an unlock hand-off on a locked vault
  reading --> readFirst: read tap needed
  readFirst --> reading: signed in to the vault
  reading --> ready: begun and checked
  reading --> goingBack: an unlock hand-off on an unlocked vault
  unlockFirst --> reading: unlocked, by this tap or elsewhere
  ready --> ready: pick a grant, tick the loosening confirm
  ready --> readFirst: policy or unfreeze review lost its vault session
  ready --> reading: status reports that the vault sign-in expired
  ready --> prompting: the verb's button, such as Approve with passkey
  prompting --> ready: prompt cancelled
  prompting --> finishing: assertion
  finishing --> done: finished
  finishing --> unlockFirst: passkeys_unavailable
  finishing --> readFirst: read tap needed
  finishing --> reading: intent_changed, the agent changed the request since the page showed it
  finishing --> failed: refused
  failed --> reading: Start again
  failed --> reading: status reports that the vault sign-in expired
  refused --> reading: status reports that the vault sign-in expired
  done --> goingBack: Back to scro, at once for a sign-in
  goingBack --> [*]
```

| State | Shows | Today |
|---|---|---|
| reading | "Loading the vault…" with the loader (C-brand-loaders) | show only the generic vault status while reading the hand-off |
| readFirst | "Sign in to the vault" and **Sign in with passkey** | explain the 30-day vault read and the separate approval tap. Cancellation leaves sign-in available. An expired sign-in removes the old review and protected status banners from the page. A successful read tap fetches the review again for the same hand-off fragment and reads fresh vault status |
| unlockFirst | "First, unlock the vault", the window, "Unlock for 1 d", then "you approve on this page: two passkey taps in all" | as designed (C178) |
| ready | first screen: the signing sentence (C-sentence-approval-form); "Everything here matches the proxy's own record." (in red, with the count, and open when a check fails); the verb's button. Below, one fold, "Everything the passkey signs" (D1) | built (C180, C192): the grant's reach in the sentence, its time a word to change there, and its end on the button; the offer's `chosen` preselected; Approve within 844 px of the approval-once vector, the gate's warning lines on the first screen and its whole box in the fold; after a tap refused because the agent changed the request, "The agent changed this request meanwhile, so nothing was approved. Check it, then approve again." at the top, focused (R6); an approval group lists each member's lines and fold in turn before one button, "Approve all N with passkey" (C487), and after such a refusal says "The agent changed one of these requests meanwhile, so nothing was approved. Check them, then approve again." |
| prompting | the button disabled, "Follow your device's passkey prompt." | `busy` |
| ready after a cancel | under the button: "The passkey prompt was cancelled. Nothing was signed." and **Try again** | built (C180), the verb's button the way to try again; a tap only a passkey that unlocks may make (a policy version, Unfreeze) says no such passkey answered and names the ones that unlock |
| finishing | "Signing…" with the loader (C-brand-loaders) | `busy` |
| failed | under the button: the refusal and **Start again** | built (C180), the code under Details |
| done | in place of everything: the outcome, with the finish of the loader that `finishing` showed, and **Back to scro** to the return path; no backup-passkey ask, which the gate's home page makes (C185) | built (C180, C185); an approval's goes to `/approvals/<id>/next` (C217), an approval group's to its first member's (C487) |
| refused | one sentence, "scro restarted after this request, so it cannot be approved. It ends within a minute, and the agent's next try asks again.", and **Deny on scro** (the approval's page) and **Back to scro** (F4) | built (C180), with what does not match; Back to scro goes to `/approvals`; the restart sentence since the restart check (C442) |
| goingBack | "Going back to scro…" and the link, while `location.replace` runs | built (C180) |

The unlock hand-off runs `reading → unlockFirst → reading → goingBack`.
A sign-in's `done` goes on at once to `/signin#code=…` (4.4).

### 4.4 Sign-in, both origins

The one flow that already watches for its outcome (C178). It is the model
for R3.

```mermaid
stateDiagram-v2
  direction LR
  state "/login: Ready" as Ready
  state "/login: HandedOff" as Away
  state "vault page: hand-off flow" as Vault
  state "/signin: Finishing" as Finishing
  state "/signin: Failed" as SigninFailed
  state "landed on the return path" as Landed
  [*] --> Ready
  Ready --> Away: Sign in on the vault page
  Away --> Vault: the vault page loads
  Vault --> Finishing: done, opens /signin with the code
  Finishing --> Landed: the code traded for a session
  Finishing --> SigninFailed: code used, late, or another browser
  SigninFailed --> Ready: Sign in again
  Away --> Landed: Read, signed in
  Away --> Ready: the watch ends
```

`Ready` has two views: "Sign in on the vault page", and while the vault is
locked since the start, "Unlock and sign in on the vault page" with "two
passkey taps". Today: as designed (`Login` in `routes/login.tsx`, `SignIn` in
`routes/signin.tsx`).

### 4.5 Gate app: signing a policy version

One flow for the pages that sign: the policy page, onboarding, a
proposal, the AWS panel and the JSON panels, and the store choice's page
(C365), which starts at Viewing and reviews once it knows the account. Each
starts where its page does.

```mermaid
stateDiagram-v2
  [*] --> Viewing
  Viewing --> Editing: Edit
  Editing --> Reviewing: Review
  Reviewing --> Editing: Back to the draft
  Reviewing --> Viewing: Close, no change in effect
  Reviewing --> HandedOff: Sign on the vault page
  HandedOff --> HandedOff: Read, no new version
  HandedOff --> Signed: Read, a version past the draft's base
  HandedOff --> Reviewing: the watch ends
  Signed --> Viewing: Done
```

| Page | Starts in | Signed shows | Today |
|---|---|---|---|
| Policy (`PolicyPage`) | Viewing; Reviewing from an "Always allow" link (D277) | "Signed. Version 8 is in force." over the policy | built (C181); the passkey that signed is named by its name on the proxy process's list (C189) |
| Onboarding (`Onboarding`) | the four steps | goes to the overview | built (C181) |
| Proposal (`Proposal`) | Open, or Stale ("Rebase onto version N"); Applied and Rejected are final | "Applied as version 8." | built (C181) |
| AWS panel (`AwsPolicyPanel`) | Viewing | as the policy page | built (C181); its return path is `/policy`, since a query is none |

`Signed` is read, not assumed: `GET /api/policy` names a version past the
draft's base. The gate removes the draft on `policy.finish`
(`server/vault/policy.ts`), so a version signed from another device reads
the same, which is right: the page shows the version in force.

### 4.6 Gate app: lifts and the other pages

A lift of a block, a frozen branch or a lock the person made, from the Now
page or an approval. For a block the page opens a link to the machine on
the vault page, whose lock icon lifts it, and watches it as a hand-off
(C-machine-block):

```mermaid
stateDiagram-v2
  [*] --> Blocked
  Blocked --> HandedOff: Lift on the vault page
  HandedOff --> HandedOff: Read, still blocked
  HandedOff --> Lifted: Read, lifted
  HandedOff --> Blocked: the watch ends
```

Built (C181): `ui-flows/lift.ts`, with `LiftStatus` on each page. A lock
the person made, under the Now page's Blocked for now, lifts the same way
with Unlock (C260).

A waiting item the Now page hands off to the vault page, a credential offer
to store, a credential request to answer, a token to renew, the vault to
unlock or its window to extend, moves the same way, its outcome read from
the waiting list (C260):

```mermaid
stateDiagram-v2
  [*] --> Waiting
  Waiting --> HandedOff: its button, on the vault page
  HandedOff --> HandedOff: Read, still waiting
  HandedOff --> Resolved: Read, gone from the list
  HandedOff --> Waiting: the watch ends
```

Built (C260): `ui-flows/resolve.ts`, with `ResolveStatus` on the Now page.

R4 applies to every page that shows a server object, lifts aside:

| Page | Reads again on return to view | Today |
|---|---|---|
| Queue (`Approvals`) | the queue | built (C181) |
| Overview (`routes/index.tsx`) | the overview | built (C181) |
| Activity (`Activity`) | grants, blocks, freezes | built (C181) |
| Passkeys (`routes/passkeys.tsx`) | the passkey list | built (C181) |

### 4.7 Vault page: the vault

The page derives this from `GET /v1/status`, read at load, after every flow
(`run` calls `refresh`) and every 15 s (`init`). It mirrors the proxy's
vault machine (`internal/vault`), so it is a derived state, not a flow: a
function of the status, never set by hand.

```mermaid
stateDiagram-v2
  [*] --> setupNeeded
  [*] --> lockedSinceStart
  [*] --> locked
  [*] --> unlocked
  setupNeeded --> locked: Set up, 2 taps, today
  setupNeeded --> unlocked: Set up, 2 taps, with D7
  lockedSinceStart --> unlocked: Unlock, 1 tap
  locked --> unlocked: Unlock, 1 tap
  unlocked --> unlocked: Extend, 1 tap
  unlocked --> locked: Lock, 1 tap, or the window ends
```

Today: `renderStatus` and `showView` derive the views from `status`, as
designed. After setup the notice says "Next: unlock it." as text (F19); with
D7 there is no next step. The header shows "state N" (F8).

### 4.8 Vault page: a change and its taps

Every change the page signs runs `signed` and `tap` in `app.js`: unlock,
extend, lock, renew, revoke, mint, mint again (`token.replace`, C176), edit
credentials, label, source CIDRs, folders, store a credential (2 taps), the
`.env` import (2), the intake's open (1), seal (2) and cancel (1), add a
passkey (3 or 4), add an offered passkey (1), remove a passkey (1).

```mermaid
stateDiagram-v2
  [*] --> form
  form --> confirm: submit, fields valid
  confirm --> form: Cancel
  confirm --> prompting: the verb's button
  prompting --> confirm: prompt cancelled, Try again
  prompting --> posting: assertion
  posting --> confirm: tap k of n done, next tap
  posting --> done: last tap committed
  posting --> form: refused, with its next step
  done --> [*]
```

| State | Shows | Today |
|---|---|---|
| form | the form; a field error at its field | as designed |
| confirm | the tap dialog: for a flow of several taps, each tap by name, those done marked done; what this tap signs; the verb's button, "Unlock with passkey" (D6) | built (C176, C180) |
| prompting, posting | the button disabled | `busy` |
| done | the floating notice with the next step as its button | `notice`; the next step is text after setup (F19); after storing a credential, Mint even when the goal was an existing token (item 18) |
| refused | the error with its next step as a button, the code under Details | the code under Details, Try again after a cancelled prompt and Unlock on `vault_locked` (C180); the other next steps wait for step 4 |

### 4.9 Vault page: credentials, the import and the intake

The credential dialog is one flow whose steps are `choose`, `form`,
`import` and `intake` (`showCredentialStep`). The import's phases
(`imp.phase`: paste, review, done) and the intake's (`ik.phase`) are already
named. The intake:

```mermaid
stateDiagram-v2
  [*] --> start
  start --> waiting: Open an intake, 1 tap
  waiting --> review: the upload arrived
  waiting --> start: the intake closed
  review --> review: tick, rename, pick a group
  review --> githubFlow: Store with the GitHub flow
  githubFlow --> review: stored, or Back
  review --> sealing: Seal n credentials, 2 taps
  sealing --> review: cancelled or refused
  sealing --> done: sealed
  done --> [*]: Close the intake, 1 tap
  waiting --> [*]: Cancel the intake, 1 tap
  review --> [*]: Cancel the intake, 1 tap
```

| State | Shows | Today |
|---|---|---|
| review | the rows; **Seal n credentials**, or why not and what to do: "Tick a credential to seal.", "Fix the rows marked in red.", "One seal stores at most 32.", "The vault is locked." with **Unlock** | Seal disabled, no reason (`updateIntake`) |
| githubFlow | the GitHub form prefilled with the entry, a Back to the intake; once stored, the review with that entry marked stored | **no edge back**: `showCredentialStep("form")` calls `resetIntake`, which drops the key pair; the intake becomes a stale intake the page can only cancel |
| done | the outcome; first, "Add them to token …" for a token of that agent that lacks them, else Mint | as designed (`renderIntakeDone`); no "null" since `fill` (C180) |

A credential stored alone (`putCredential`) ends in `done` whose next step
is, in order: "Let a machine use it" (Edit credentials of a machine) when one
exists, then "Add a machine for it". Today Mint only (item 18). A link to the
app's policy editor with the owner mapped (item 21) waits for item 19's
proposable mapping.

### 4.10 Vault page: mint, mint again, a mint request

```mermaid
stateDiagram-v2
  [*] --> closed
  closed --> form: Add a machine
  closed --> form: New token like this
  closed --> linkWaiting: a mint request link, vault locked
  closed --> form: a mint request link, vault unlocked
  linkWaiting --> form: unlocked
  form --> confirm: Add machine, or Add and revoke the old token
  confirm --> form: Cancel, or prompt cancelled
  confirm --> minted: tap, token.mint or token.replace
  minted --> closed: Done, hide the token
```

| State | Shows | Today |
|---|---|---|
| form, mint again | the prefilled form, "The old token": Revoke it with the same tap, or Keep it, neither picked; no tap until one is | built (C176) |
| linkWaiting | the vault view, "Unlock the vault, and the form to add … opens."; for an expiry alert's renew link, "Unlock the vault, and Renew opens." (C179) | built, but held in the global `linked`, which `unlock` reads: two flows coupled through a variable (`openLinked`, `unlock`) |
| minted | the setup command, once | 629 words, 3,972 px on a phone (F12); D2 replaces it (§6, step 5) |

With D2, `confirm → minted` becomes `confirm → collected`: "Done: the
machine collects its token." No secret on the page.

### 4.11 Rows whose state is derived

Two lists show a state per row that is a function of the record, never
stored: name it, and let each row's actions follow it.

| Row | States | Actions by state | Today |
|---|---|---|---|
| Token (`renderTokens`) | `active` (at least half of `max_token_ttl_s` left), `ending`, `expired` | Renew only when `ending` or `expired`, or when a renew link names the token (C179) | Renew by this rule since C176, computed inline in the row |
| Passkey (`renderStatus`) | `only`, `lastUnlocks`, `removable`, with the vault locked or not | Remove only when `removable` and unlocked; with F17, `only` shows one banner, "Only one passkey opens this vault. Add a second.", with Add inside it | a disabled Remove and its explanation |

### 4.12 Approval options

Built (C188 to C192): the option substate rides `Deciding` and `PolicyReview` as `pick` in `ui-flows/approval.ts`. Approved (`docs/design/approval-options.md`, all 12 as recommended). They
extend the approval flow of 4.2 and the hand-off flow of 4.3.

```mermaid
stateDiagram-v2
  [*] --> Loading
  Loading --> Deciding: Read, pending
  state Deciding {
    [*] --> Once
    Once --> ForAWhile: pick 2
    Once --> StopAsking: pick 3
    ForAWhile --> Once: pick 1
    StopAsking --> Once: pick 1
    ForAWhile --> StopAsking: pick 3
    StopAsking --> ForAWhile: pick 2
  }
  Deciding --> Deciding: Review and approve, Review allow until 18:40, Review the policy change; back from the vault page, choice kept
  Deciding --> PolicyReview: Review the policy change, high-impact
  PolicyReview --> PolicyReview: Sign on the vault page, back from it
  Deciding --> Decided: Read, decided elsewhere
  Deciding --> MovingOn: Read, decided, back from the vault page
  state Decided {
    Approved
    ApprovedWithGrant
    Settled
    Denied
    Expired
  }
```

Two rules of the approved design meet here, and the model says which
applies when: "just once" is selected on every open (Q3), and a sheet
closed without a tap shows the page "as it was, choice kept" (§6.11 of
approval-options). Entering `Deciding` from `Loading` starts at `Once`, or
at the width the gate preselects (C351); coming back from the vault page
keeps the option, which the person can still change. Under an iPhone's
sheet the page stays mounted and keeps it. A browser tab that comes back by
a load of the approval's own page, `/approvals/<id>` or
`/approvals/<id>/next`, as after a reload or the vault page's Back to scro,
reads it back from the tab's session storage, which holds the option and
its minutes, width or reach, checked against the options again
(`Loading`'s `kept`). An open from a list, from a notification, which the
service worker marks with `?from=notification`, or in a new tab starts with
the normal opening choice, `Once` or the gate's preselected grant; the mark
stays in the address until a read of the approval comes back, so it rides
a sign-in's return path. Only the document that handed off runs the watch; a new load of the
page reads the approval once, and again whenever it comes back into view
(C-approval-page-return).

On the vault page, `ready` preselects the offer's `chosen` (approval-options
§6.9) and its button names the reach, "Approve for 4 h with passkey"; `done`
names the grant or the version and links back to `/approvals/<id>/next`,
which goes on to the next request (C217); the approval's own page, whose
`Decided` shows "Approved. buildbox may push to main of pydantic-ai without
asking until 18:40. End now" and the next pending approval. `Settled` is a
new child of `Decided`: the UI's `ApprovalStatus` (`lib/approval-api.ts`)
gains `settled`; the agent API keeps reporting it as `approved`
(approval-options §6.10).

## 5. The code model

### 5.1 Gate app

One module per flow in `apps/web/src/ui-flows/`, in the idiom
`gate/AGENTS.md` already asks for, "a state union plus a transition function
that rejects illegal transitions", the one `approval.ts` uses. A sketch of
the approval page's:

```ts
// ui-flows/approval.ts: the approval page (docs/design/ui-states.md §4.2).
export type ApprovalPage =
  | { readonly _tag: "Loading" }
  /** `handedOffAt`: back from the vault page, the watch reads the approval since then. */
  | { readonly _tag: "Deciding"; readonly detail: ApprovalDetail; readonly handedOffAt: number | null }
  | { readonly _tag: "Denying"; readonly detail: ApprovalDetail }
  | { readonly _tag: "Decided"; readonly detail: ApprovalDetail; readonly next: ApprovalSummary | null }
  | { readonly _tag: "MovingOn"; readonly detail: ApprovalDetail }
  | { readonly _tag: "Unreadable"; readonly detail: ApprovalDetail }
  | { readonly _tag: "Failed"; readonly message: string }

export type ApprovalPageEvent =
  | { readonly _tag: "Read"; readonly detail: ApprovalDetail }
  | { readonly _tag: "HandOff"; readonly at: number }
  | { readonly _tag: "Deny" }
  | { readonly _tag: "WatchEnded" }
  | { readonly _tag: "Failed"; readonly message: string }

/** Every legal move. The tests, the browser coverage check and the doc's diagram read it. */
export const approvalTransitions = [
  ["Loading", "Read", "Deciding"],
  ["Deciding", "HandOff", "Deciding"],
  ["Deciding", "Read", "MovingOn"],
  ["Deciding", "WatchEnded", "Deciding"],
  // …
] as const

export const nextApproval = (page: ApprovalPage, event: ApprovalPageEvent): ApprovalPage | undefined => {
  switch (page._tag) {
    case "Deciding":
      switch (event._tag) {
        case "HandOff":
          return { ...page, handedOffAt: event.at }
        case "Read":
          if (!decided(event.detail)) return { ...page, detail: event.detail }
          return page.handedOffAt === null ? toDecided(event.detail) : toMovingOn(event.detail)
        case "WatchEnded":
          return { ...page, handedOffAt: null }
        // …
      }
    // …
  }
}
```

- **One hook runs every flow.** `useUiFlow(flow, read)` holds the state with
  `useReducer` over `next`; an illegal move keeps the state and reports it
  (a test fails on it, R2). Each flow names the reads a state keeps running:
  none, on return to view (R4), or the watch (R3). The watch is
  `useSessionWatch` made generic, so `/login` and `VaultLockBanner` move onto
  it unchanged.
- **The view is one exhaustive switch.** `ApprovalScreen({ page, send })`
  renders one component per state, and each gets only the handlers its state
  allows: `Decided`'s component takes no `onApprove`. A new state fails the
  typecheck at the switch.
- **Side effects stay out of `next`.** The click handler sends `HandOff` and
  calls `approveOnVault`; reads dispatch `Read`. `next` is pure and tested
  alone, as `transition` is in core.
- **The server's lifecycle maps to the screen in one function per flow**,
  such as `toDecided(detail)` over `ApprovalStatus`. It replaces the
  scattered `detail.status === "pending"` checks in `ApprovalView`.
- **The URL stays the address.** TanStack Router's path names the object;
  search params only prefill, as `?bot=` does on the policy page. The
  approval option travels with the session, never the link (approval-options
  §6.9).

### 5.2 Vault page

No framework, no build step, no dependency (`proxy/AGENTS.md`). The same
model in plain JavaScript:

```js
// ui-flows.js: pure, no DOM. A flow is a table: state → event → next state.
export class IllegalTransition extends Error {}

export function uiFlow(name, initial, table) {
  for (const [from, edges] of Object.entries(table)) {
    for (const to of Object.values(edges)) if (!(to in table)) throw new Error(`${name}: ${from} leads to no state ${to}`);
  }
  const step = (state, event) => {
    const to = table[state]?.[event];
    if (to === undefined) throw new IllegalTransition(`${name}: no ${event} from ${state}`);
    return to;
  };
  return Object.freeze({ name, initial, table, step });
}

// The hand-off flow (docs/design/ui-states.md §4.3).
export const handoffFlow = uiFlow("handoff", "reading", {
  reading: { begun: "ready", refused: "refused", locked: "unlockFirst", unlocked: "goingBack", unread: "readFirst" },
  unlockFirst: { unlocked: "reading", unlockFailed: "unlockFirst" },
  readFirst: { read: "reading" },
  ready: { choose: "ready", tap: "prompting", unread: "readFirst", reauthorize: "reading" },
  prompting: { cancelled: "ready", signed: "finishing" },
  finishing: { finished: "done", locked: "unlockFirst", changed: "reading", refused: "failed", unread: "readFirst" },
  failed: { restart: "reading", reauthorize: "reading" },
  done: { back: "goingBack" },
  refused: { reauthorize: "reading" },
  goingBack: {},
});
```

In `app.js`, each flow keeps one `{ state, data }`, and one `send` changes
it:

```js
function sendHandoff(event, data = ho.data) {
  ho.state = handoffFlow.step(ho.state, event);
  ho.data = data;
  $("ceremony").dataset.state = ho.state;
  fill($("ceremony-main"), ...HANDOFF_VIEWS[ho.state](data));
  if (OUTCOMES.has(ho.state)) showFromTop($("ceremony"));
}
```

- `HANDOFF_VIEWS` holds one function per state that builds the whole
  section; `done`'s builds no signed row, so none can stay (R1, R5).
- `fill(el, ...nodes)` drops `null` and is the only way the page fills an
  element (R7). A node test fails on a raw `replaceChildren(` in `app.js`
  outside `fill`.
- The existing phases become tables: `imp.phase` and `ik.phase` first, and
  `linked`, `cer`, `handoff`, `againToken` fold into the states of their
  flows.
- `ui-flows.js` is a page asset like `render-model.js`: the `//go:embed
  assets` in `page.go` serves it under `script-src 'self'`, and
  `internal/admin/ui-flows.test.mjs` joins `make test-js`, which `make check`
  runs with `node --test`.

### 5.3 Tests from the tables

The tables are the spec, so the tests read them:

1. **Every pair.** For each flow, every state against every event: a pair in
   the table goes where the table says; any other fails with
   `IllegalTransition` or `undefined`. One fixture per state for the gate's
   flows. (vitest; `node --test` for the vault page.)
2. **Shape.** Every state is reachable from the initial one; every state but
   the final ones has a way out (R6); every state has a view (gate: the
   switch; vault page: `app.js` checks `HANDOFF_VIEWS` against the table at
   load, which fails the browser check).
3. **Screens.** For each outcome and error state's fixture, the view holds no
   passkey or Approve button, holds the outcome first, and holds at least one
   action (R5, R6). The gate's `phone.browser.ts` already asserts Approve on
   the first 390 × 844 screen (gate D281); `browser.mjs` gains the same for
   `ready` (D1).
4. **Every transition driven by a browser check.** Each flow's root carries
   `data-flow` and `data-state`, and `send` sets `data-event`. The browser
   runs (`proxy/e2e/browser/browser.mjs`, `gate/apps/web/browser/*.browser.ts`)
   install a `MutationObserver` that logs each move, fast ones such as
   `prompting → finishing → done` included. At the end the run compares the
   log with the tables and lists every move no check drove, with the
   shortest event path from the initial state (a breadth-first search over
   the table), which is the test to write. Report only for the first
   release, then a failure. No new job: it runs inside today's browser runs.
5. **Diagrams from the tables.** A function prints a flow's table as
   `stateDiagram-v2`; a test compares it with the flow's diagram in a
   maintained doc, as C171 compares the skill with the code and C177
   `gate/docs/actions.md` with the actions. A changed table fails until the
   diagram matches.

Model-based testing in the full sense, generating walks from the model and
running them, is left out: each step of these flows needs a fake gate, a
fake proxy record or a virtual passkey, which the hand-written runs already
set up. Coverage of the tables gets the guarantee for a fraction of the
work.

### 5.4 What an agent reads

- **One file per flow, the table first.** "What happens when the person
  closes the sheet?" is the `HandedOff` rows of `ui-flows/policy-sign.ts`.
- **The state in the DOM.** An agent driving a browser reads
  `data-flow="approval" data-state="Deciding"` with one query of
  `[data-flow]`, and the name greps to the table. Accessibility snapshots do
  not show `data-` attributes, so the query is the way.
- **The diagram in the docs matches the code**, by test (5.3, 5).
- **The compiler lists the places to change.** A new state or event fails
  the typecheck at each exhaustive switch.
- **Tests named by move**, `Deciding --Read approved--> Decided`, so a
  failure names the transition.
- **The rule in `AGENTS.md`** (§6, step 7), so an agent adding a screen
  adds a flow, not a flag.

## 6. Build order

Each step is one commit series with its checks green and a decision: steps
1 to 3 are numbered entries, and each later step adds a file in `decisions/`.
Steps 1 and 2 fix the trigger and every stale page; the rest build
the approved decisions on the flows.

0. **Read the iPhone's behavior** (no code). On the owner's phone, from the
   home-screen app: does closing the vault page's sheet with X fire
   `visibilitychange` on the app's page, as WebKit bug 329593 logs; do its
   timers run under the sheet; does "Back to scro" close the sheet and load
   in the app, as on iOS 12.2; does the sheet share the app's cookies
   (C178's open questions, §2). Step 1 ships either way; if no event fires
   and timers stop, `HandedOff` gains "Check again".
1. **The approval, both sides.** The trigger, items 8 and 17, item 13 in
   part, D1, D6 (F2), F3, F4, F18.
   - Gate: `ui-flows/flow.ts` (`useUiFlow`, the generic watch from
     `useSessionWatch`), `ui-flows/approval.ts`; `routes/approvals.$id.tsx`
     renders `ApprovalScreen`; `ApprovalView` splits into the Deciding and
     Decided views, Decided with the next pending approval and without
     `FirstTime` and `SameAddressNotice`; `GateApprovalView` the same; "Review
     and approve" (D6).
   - Vault page: `ui-flows.js` with the hand-off flow; `startHandoff`,
     `renderCeremony`, `renderTap`, `tapCeremony`, `showCeremonyError` and
     `goBack` become its views; `ready`'s first screen and the fold (D1);
     `done` replaces the section and scrolls to it (item 8, F3); `fill` for
     every element (item 17 and the two other "null"s); `refused` with Deny
     on scro and Back (F4); errors under the button with their action and the
     code under Details (F18, `showError` too); verb buttons for every tap
     (D6, `tap`'s default); Back to `/approvals/<id>`.
   - Docs: `proxy/docs/vault-relay.md` §5.5 (the page's fold, D1),
     `proxy/docs/design/ui-merge.md` §4 "Links" (back to the object's page).
   - Tests: 5.3's 1 to 3 for both flows; `browser.mjs` asserts the
     approve button on the 390 × 844 first screen; the coverage log of 5.3, 4,
     report only.
2. **Every other hand-off and return.** F13, F15, item 21's return half.
   - Gate: `ui-flows/policy-sign.ts` for the policy page, onboarding, the
     proposal page (with Close for no change in effect, F13) and the AWS
     panel; `ui-flows/lift.ts` for lifts on the approval page, the queue and
     activity; R4 on the queue, overview, activity and passkeys pages.
   - Return paths (R8): `handOff` in `lib/client.ts` adds the page's path;
     `parseHandoff` in `render-model.js` takes `&return=<path>` on
     `#policy` and `#unfreeze` under `RETURN_PATH`, and the vault
     page's Back goes there. `vault-relay.md` and `ui-merge.md` §3 name the
     member; `GLOSSARY.md` "return path" widens to every hand-off.
   - F15: the policy page's Viewing folds its categories with counts, names
     the passkey that signed, lets ids break; `phone.browser.ts` drops its
     policy-page exception (C175).
3. **Approval options** (approval-options §12, Q1 to Q12). 4.12's states on
   the flows of step 1: the option substate with its history, PolicyReview
   for a high-impact "Stop asking", `Settled`, the vault page's `chosen` and
   the reach sentence. The bulk is server work, listed in approval-options
   §6.12; the flows add states and the tests that cover them.
4. **The vault page's own flows.** Item 18 and D7.
   - The change flow of 4.8 around `signed` and `tap`; each done state's next
     step as its button.
   - The intake as 4.9's table: the GitHub flow as a state that keeps the
     intake's key pair and returns to the review; Seal's reason and action;
     "Let a machine use it" before Add a machine after a credential is stored. The
     import's phases as a table.
   - Setup leaves the vault unlocked (D7), once the PRF is verified to
     evaluate in setup's second assertion on iOS (D7's condition, unverified).
   - Mint's `linkWaiting` replaces `linked`; token and passkey rows read
     their derived states (4.11), with no change on screen.
5. **D2: the machine makes its own token.** F12, F20, items 6 and 7.
   The CLI's `scro mint-request` gets its own small flow (requesting,
   waiting with the QR code and short code, collected, expired, refused) and
   F20's messages that name the next command; the vault page's mint flow
   gains the short-code match before `confirm` and `collected` in place of
   `minted`; `token.mint` takes the secret's hash. D2's own design, in
   design review F12, holds.
6. **D5: phone tasks first.** On a phone, both surfaces show the phone
   tasks of design review §3 at the first level and the rest under More. It
   moves screens, not states: the addresses stay, so the flows do not
   change.
7. **CE.** `gate/AGENTS.md` and `proxy/AGENTS.md`, section "Code": a screen
   with more than one state is a UI flow in `ui-flows/` (`ui-flows.js` on the
   vault page), a hand-off is a state whose outcome comes only from a server
   read, each
   flow's root carries `data-flow` and `data-state`, and the browser runs
   cover every transition. `gate/agent_docs/browser.md` and
   `proxy/agent_docs/testing.md`: the coverage log and how to read a missing
   move. `GLOSSARY.md`: UI flow, and the widened return path.

## 7. Scope decisions

Each deliberate:

- **No statechart library.** §2 weighs XState; the house idiom covers these
  flows, which have 4 to 12 states and no parallel regions that need a
  runtime, and the vault page cannot take a library at all.
- **No rewrite.** One flow at a time, the hand-off and the approval first;
  code outside a flow keeps working until its step.
- **No type checking of the vault page's JavaScript** (`// @ts-check`): the
  table tests and the browser coverage carry the guarantee without a
  TypeScript toolchain in `proxy/`.
- **No generated walks** (5.3): coverage of the tables instead, and no
  property-based tests (fast-check), which would add a dependency for moves
  the table tests already cover.
- **No abort of a pending passkey prompt when the page hides**, despite
  WebKit bug 291258 (§2): whether the OS passkey sheet itself hides the
  page is unverified, and an abort would then break every tap.
- **The iPhone's sheet behavior is not verified** here (step 0); R3 depends
  on no single event.
- **The CLI's flows** are modeled only where D2 changes them (step 5).
- **Design review fixes not yet decided** (F5 to F8, F10, F14, F16, F17,
  F19) are scheduled nowhere; the map shows the state where each would
  land.
- **Items 11, 12, 16, 19, 20 and 24** (force pushes, the questionnaire,
  policy in sentences, owner mapping, guided screens, policy navigation) are
  content and features, not states; the flows of 4.5 and 4.9 are where they
  land.

## 8. Decisions for the owner

Each a yes or no, with the recommendation.

1. **U1.** Model every UI flow in the house idiom, a state union, a transition
   table and a pure `next` with one view per state, in `ui-flows/` in the gate
   app and `ui-flows.js` on the vault page, with no statechart library?
   **Yes.**
2. **U2.** Make every hand-off a state, `HandedOff`, on the page that starts
   it, whose outcome comes only from a server read on return to view and
   every 3 s for 10 min,
   and have every page that shows a server object read it again when it comes
   back into view? **Yes.** It fixes the trigger whatever the iPhone does
   when the sheet closes.
3. **U3.** Carry a return path in every hand-off, under C178's rule, and send
   "Back to scro" there, an approval's own page by default? **Yes.** It
   widens C178's unlock-only return path and ui-merge.md's "the only link
   back is the UI origin" to a path on that origin.
4. **U4.** Mark each flow's root with `data-flow` and `data-state`, and make
   the browser runs fail when a transition in a table is driven by no check,
   report only for the first release? **Yes.**
5. **U5.** Print the diagrams from the tables and test that the maintained
   doc matches them, as C171 and C177 do? **Yes.**
6. **U6.** Build in the order of §6: the approval on both sides first (with
   D1, D6, F3, F4, F18), then every other hand-off (F13, F15), then the
   approval options, then the vault page's own flows (item 18, D7), then D2,
   then D5? **Yes.**
