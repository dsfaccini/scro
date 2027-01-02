# Decisions in force

Covers D1–D300 of `DECISIONS.md`. Each bullet is a decision in force now; an
arrow lists the entries it went through, the last one current (`D61→D207`).
Terms are in `../../GLOSSARY.md`. `DECISIONS.md` holds the reasons.

## Scope and topology

`[scope]` `[enforcement]` `[broker]` `[identity]` `[residual]` `[roadmap]`

- The gate process is the policy and approval layer; the proxy process vaults
  the token and attaches it. The gate process depends on the proxy process,
  not the reverse (D1).
- The initial security review recommendations are adopted except where D30–D32 say otherwise (D17).
- The gate decides on the HTTP request (REST route, GraphQL mutation, git ref
  update), never on `gh` command lines (D2).
- An unknown write is `ask`; a GraphQL document the gate cannot read is `deny`
  (D3).
- The agent API is reached only through the proxy process's agent host, which signs
  the machine name and agent addr (D33, D223→D234).
- The proxy process and the gate process keep separate passkeys (D32).
- One proxy process serves several owners through a credential group; the gate's
  `allow` names the credential (D154→D181).
- Accepted residual risk: a feature-branch push can run code in CI with the
  repo's secrets. Onboarding says so and recommends tokens without the
  Workflows permission (D34); the workflow scan lists unguarded secrets (D296).
- Roadmap, not built: agents under their own GitHub bot account or App (D179).

## Classify

`[classify]` `[actions]` `[push]` `[release]` `[intent]`

- The action taxonomy and its defaults live in `docs/actions.md` (D13, D46).
- Actions are named by effect, not transport: every way to move a ref is
  `git.push`, `branch.delete` or `tag.push` of the real ref (D20, D100).
  git's probe before a push over `http.postBuffer`, a receive-pack body of
  the flush packet alone, moves no ref and is a `read` (C298).
- The classifier reads security-relevant body fields (labels, base, review
  event, visibility); such a field missing or unreadable is `deny` (D21).
- Requests are canonical or denied: strict JSON, identity encoding (gzip only
  on git), no method override, only declared query parameters, no `;` in a
  write's query, a body hash that matches the bytes (D22, D91, D96, D138).
- `%2F` is allowed only inside a parameter that spans segments, a label name
  or an environment name, never as `.`, `..` or an empty piece (D94→D162).
- `/repositories/{id}` writes are denied; reads through id paths classify with
  no target (D95).
- The REST route table is generated from GitHub's published description,
  plus a few routes GitHub serves unpublished, kept by hand (C184); a
  path it does not know is `deny`, reads included (D93).
- Only security-relevant routes get named actions; every other write is
  `write.other:{operationId}`, `ask` (D23, D97).
- Locked actions: `credential.write`, `access.invite`,
  `workflow.token_permissions`, `webhook.write`, `codespace.access` (reads
  too), `repo.make_public`, `repo.transfer`, `repo.delete` (D15, D24, D47,
  D99, C34). The removals of keys, tokens and access are `credential.remove`
  and `access.remove`, `ask` (C34). Tests make every new REST or GraphQL
  operation near them a reviewed decision (D79, D98).
- GraphQL is parsed with graphql-js and validated; every operation is
  classified, whatever `operationName` says; more than 50 mutation fields is
  `deny` (D77, D80).
- A GraphQL query is `read` with no repo target (D78).
- A GraphQL label set replacement is diffed exactly by name into `label.add`
  and `label.remove` (D81→D190).
- Branch and tag names must pass `git check-ref-format --branch`, not start
  `refs/`, and not start with `heads`, `tags` or `remotes`; release tags and
  targets follow the same rule (D82→D137→D193, D202).
- A target the classifier cannot fill is `unresolved`, and an action with one
  is denied; a failed lookup for context only matters when a rule needs it
  (D49, D84).
- Hosts: api.github.com (REST, GraphQL), github.com (git, LFS),
  uploads.github.com (release assets); any other host is `deny` (D90).
  Attachment uploads are denied (D163). LFS upload is `git.create_object`;
  lock changes are denied (D164).
- A truncated body is allowed only on git RPCs and release asset uploads
  (D92).
- A repo create or fork that names no owner gets the token's user; a linked
  branch without a name has no branch, so branch rules deny it (D83, D89,
  D102).
- `git.create_object` covers git database objects and LFS uploads: `allow`,
  never granted (D161).
- A chatops command matches anywhere in a comment, review, issue or PR body,
  REST or GraphQL, after the fold, or only as a whole word when the policy
  marks it `word`, as the default does `/gemini`, or in exact repos listed in
  its owner-signed `wordRepos` (which also skips single-line inline backtick
  code spans); the request also carries the action the bot performs, except
  that on a confirmed non-PR a PR-only command emits `bot.invoke`
  (D68→D136→C187, D88, D101, D189, D191, C-chatops-issue-scope,
  C-chatops-word-repos).
- Making a bot or AI agent act (mention, assignment, review request, or a
  route that starts it, C-bot-start-routes) is
  `bot.invoke`: `ask`, no grant, high-impact; the default commands list the
  common bots. It names the bot and a short `command`, both rule conditions
  (D244, D277).
- A label rename also adds the new name, so a rename onto a gate label asks
  (D158).
- `workflow.rerun` looks the run up for its `event`; a rerun the gate cannot
  look up denies, and says when sending it again cannot help (D123→D169,
  C247). A run without a workflow file (`event: dynamic`) names its workflow
  by the last part of its path, `codeql` (C247). Its `tagRun` exclusion tells
  a tag's run, by the run's ref and a tag of a branch run's name; unknown
  asks (C230).
- `review.dismiss` and `comment.delete` name the review's or comment's author
  (`author`: a login pattern, `~BOT`, or `~SELF` for the vaulted account);
  `comment.delete` also distinguishes permanent deletion (`kind: "delete"`)
  from `minimizeComment` (`kind: "minimize"`). A rule naming an author denies
  when the author lookup fails, and `~SELF` denies when the vaulted account
  lookup fails (C231, C-comment-delete-conditions).
- `variable.write` targets one upper-cased variable and its store, shows old
  and new value, and gets no grant (D178→D205).
- A default-branch push or tag push of a commit GitHub does not have is
  unreviewable and denied; a new annotated tag's object is read from the pack
  (D142, D200, D201).
- `release.publish` pins the tagged commit and its assets (D198).
- A repository security advisory: drafting, editing, commenting and its
  private fork are `advisory.write`, `allow` in listed owners' repos;
  publishing and a CVE request are `advisory.publish`, which asks with a
  grant; an update naming collaborators is `advisory.collaborators`, which
  asks; a private vulnerability report is `advisory.report`, which asks. An
  update that does several is each action (C223).
- The intent is version 2: request summary, actions with targets, facts,
  agent text stripped of invisible characters, and the credential (D73→D186).
- Every deny message starts with `scro:` (D165).

## Policy

`[policy]` `[credentials]`

- A rule is `(action pattern, repo pattern, conditions) → mode`. Patterns are
  `*`, `prefix*` or exact; a repo pattern's owner is exact (D52).
- Specificity is per dimension: a rule wins alone only if it is at least as
  narrow everywhere and narrower somewhere; otherwise the strictest mode of
  the narrowest rules applies (D51).
- Context defaults are ordinary rules (`~DEFAULT_BRANCH`, `~GATE_LABEL`,
  `ownerListed: false`). A rule needing a target the action lacks denies; an
  action no rule matches is `ask` (D53).
- A rule that loosens a locked action or names a foreign condition does not
  decode; patterns hold printable characters, no separators, no edge
  whitespace (D54, D134→D192).
- Defaults: feature-branch push and branch delete `allow`, default branch and
  `release/*` `ask` (D16); `status.set` `ask` (D14); `workflow.rerun` `allow`
  only for `pull_request` runs (D123); `workflow.dispatch` `ask` on the
  default branch, `deny` off it unless a rule names the ref (D178→D195).
- Before the first policy version the default policy with no listed owners
  is in force; a request the gate cannot pick a token for is denied with "not
  set up yet" (D74, D283).
- A write on an owner the person did not list is `ask` by the rules, and
  `deny` while no credential covers that owner; the policy page shows both
  (D25, D270, D261).
- Every policy change needs a passkey signature; an agent only proposes (D8).
  A policy version is signed over its digest, which names its base; a stale
  base never applies (D75). The loosening confirm is checked by the server
  (D76).
- Chatops commands and merge labels are part of the policy; adding one
  tightens, dropping or remapping one, making a command `word`, or adding a
  repo to `wordRepos` loosens (D68, D266, C187, C-chatops-word-repos). Agent
  proposals cannot add or widen `wordRepos`.
- One fold for every case-insensitive match (D189).
- The credential map lives in the policy: each credential's one owner and an
  optional read credential (D181). The `allow` names the owner's credential,
  else the read credential for a read, else the only candidate; writes across
  owners are denied (D182). A GraphQL read takes the owners its top-level
  fields name (D183). Map changes show in the diff; adding access is
  loosening (D184).
- The credential check reads the token's GitHub user; it cannot prove which
  owner the token covers, and says so (D258, D268).
- Chatops discovery reads a repo's workflow files on the person's request and
  offers chatops commands, gate labels or `ask` rules as draft edits; what it
  cannot read fails closed as an `ask` rule. When `/deploy` is in the policy
  and no default-branch workflow tests it or fails closed on unreadable or
  any-text workflows, discovery offers adding the repo to `/deploy`'s
  `wordRepos` with a default-branch warning. An agent cannot run it
  (D245→D288, D289–D292, C-chatops-word-repos).

## Proposals

`[proposals]`

- An agent proposes edits, not a whole policy; a stale proposal rebases by
  applying the edits again (D70).
- Rejecting or rebasing needs a session; applying needs the policy signature,
  which names the proposal and the accepted edits. The person may accept some
  edits; a subset is checked again (D86, D220→D256).
- Per agent: at most 5 open proposals and 10 an hour (D85); a reason is at most
  2000 characters (D218); a reject reason at most 500 (D220).
- The diff evaluates both policies on samples per pattern class and lists
  changed cells, loosening first. It agrees with `evaluate` on every request
  it covers, a property test checks it, and past its work budget it reads
  "too large to compare" and counts as loosening (D58→D135→D215→D216, D69).
- A stale proposal shows no diff until rebased (D87).
- An edit that changes nothing is reported, not refused (D217).
- The edit format has one source, core's `editGuide` (D219).
- An agent's proposal can carry any high-impact change — making a high-impact
  action `allow` (merge, auto-merge, default-branch and `release/*` push,
  tags, releases, deployments, environment approvals, secrets, variables,
  dispatch, `workflow.manage`, `status.set`, `review.approve`,
  non-`pull_request` reruns, `workflow.approve`, `bot.invoke`, removals,
  advisory publishing and collaborators, and each other gate's high-impact
  actions), dropping an ask label or a merge label, allowing `label.add` or
  `label.remove` of an ask label, dropping a chatops command (a remap splits
  into a single-edit drop followed by an add once signed), or switching a
  chatops command other than `/gemini` to `word`, or giving an unmapped AWS
  credential its first account (`MapCredential`) — only as a single-edit
  proposal, so a red edit never hides inside a larger proposal (revising
  D177→D235→D249, D266, C187, C211, C284, C491,
  C-aws-initial-map-proposal). The proposal review shows it in red under "Only you
  can make this change" and keeps the sign button disabled until the person
  ticks "I reviewed the changes in red and want them". Bundling a high-impact
  edit with another edit or exceeding the diff work budget (`TooLarge`) is
  refused. `/policy?rules=` links are removed; `scro policy propose` is the one way
  an agent suggests a policy change.
- The first policy version is compared with the adopted defaults, so only
  what goes beyond them needs the loosening confirm (D258).

## Approval

`[approval]` `[authorize]` `[audit]`

- The person approves on the approver device with a passkey; the authorizer
  holds the proxy process's call up to 90 s, woken in process (D4, D5, D105).
- A late approval lets one retry through within 15 minutes; consuming it is
  atomic (D27).
- Fingerprint: SHA-256 of the machine name and the proxy process's `request_hash`
  (D57→D72→D122→D160).
- The challenge is length-prefixed intent, grant scope and nonce; the page
  computes it from what it shows, and the server checks the grant scope
  (D6→D50, D114).
- A pending approval expires after 1 h (D56). An agent may have 5 held
  approvals and 15 pending ones; one more is 429 (D106→D209→D237).
- A held call the proxy process aborts answers `abandoned` and consumes nothing;
  approving it lets one retry through (D246).
- The re-check: right before an approval or grant lets a request through,
  the gate classifies it again with fresh lookups and denies 409 if actions or
  targets differ; a merge pinned to a moved head fails (D19→D109→D196, D197).
- A deny covers its request only; "Deny, and don't ask me again for 1 h"
  makes it stand: the same request, by fingerprint or standing deny key, is
  denied at once without a new approval for 1 h (D208→D239→C187). The person
  may add a reason the agent reads (D273).
- Block: the proxy process refuses every request of a machine or a cloud job,
  or of one run, that would use a credential, for 1 h. The person starts it
  with the lock icon on the vault page; lifting it early takes a passkey that
  unlocks (D108→D210→C-machine-block).
- Same-address warning: red only on strong evidence, a quiet line on a shared
  public IPv4 phone; a hint, never a check (D222→D254).
- A dispatch pins its inputs and the commit its ref points to; a bare ref that
  is also a tag is denied (D247, D264, D293).
- A bot command carries its bot texts, shown whole above the decision and
  signed as agent text; an assignment shows the issue or PR text (D248).
- A gate label on a PR shows the PR as a merge does (D278).
- Authorize answers: 403 policy and person, 409 changed, 429 caps, 502
  unreadable call, 503 internal failure, 401 wrong secret (D110). One wire,
  the proxy process's v2 (D180→D234). An `allow` carries `request_hash`, which
  the proxy process recomputes over the bytes it sends (D71). A deny of GraphQL or a push is the status-200
  shape `gh` and git print (D187).
- The audit log stores each signed change with its signature in SQLite with a
  SHA-256 hash chain (`seq`, `prev_hash`, `entry_hash` in
  `apps/web/src/server/audit.ts`); decision rows name each action and target,
  never a body or a header value (D111, D269).

## Merge and frozen branches

`[merge]`

- A merge or auto-merge must pin the head SHA; unpinned is denied (D18).
- An allowed auto-merge, merge or approve chatops command, or merge label
  freezes the PR's head branch: pushes, deletes, merges into it, update-branch
  and retargets are denied (D176→D194, D236, D243, D266).
- A freeze ends when the PR merges or closes, when GitHub shows auto-merge off
  and the PR out of its merge queue, or the merge label gone, or when the
  person lifts it with a signature (D194, D243, D266, C225). The check reads
  the PR over REST and only the merge queue over GraphQL (C225).
- A bot command on a new PR or a merge label on a request that names no PR is
  denied (D243, D266), as is a PR-only chatops command on REST
  `issues/update-comment` (no `pr` target) or on a dual endpoint whose pull
  request lookup fails (`unresolved: ["base"]`). On a confirmed non-PR (an
  issue body or comment, discussion comment, or commit comment), a PR-only
  chatops command emits `bot.invoke` instead of denying for a missing PR base
  (C-chatops-issue-scope).
- Enabling Copilot's Agent Merge is `pr.auto_merge` and `bot.invoke`, and
  freezes the head branch until the PR closes (C-bot-start-routes).
- A freeze matches its repo by name; renaming a repo is `repo.settings`,
  `deny` by default (D295).

## Grants

`[grants]`

- A grant only turns `ask` into `allow`, ends at minutes or uses, whichever
  first, and spends one use per `ask` action, atomically (D26, D55, D159).
- A grant is offered only when exactly one action is `ask`; cap `none` means
  no grant (D48, D107).
- Widths: `exact` (default), `anyCommit`, `anyPr`, `wholeRepo`, signed in
  the scope; the page offers only the widths that cover more (D26, D155,
  D252, C190).
- Exclusions `forced`, `sensitive`, `fork`, `tagRun` as `false` targets:
  fixed for force pushes, fork PRs and reruns of a tag's run, and included on
  every newly offered merge, auto-merge and `git.push` grant for sensitive
  paths (C-sentence-approval-form, C-github-grant-scoping); an unknown fact
  never covers, and a rule naming one is at most `ask` (C190, C230, C251).
- Caps: 24 h and 100 uses for the actions a person does all day, 250 uses
  for `git.push`; 1 h and 20 uses for approving reviews, reruns, tag deletes
  and advisory publishing; `none` for tag pushes, dispatches and statuses;
  `docs/actions.md` lists each (C190, C223, C-github-grant-scoping).
- A gate label change gets only the exact grant, on a PR whose head is in the
  repo (D252→D265).
- Tag pushes, statuses and dispatches pin their commit and have grant cap
  `none` (while still offering Stop asking rules); release publishes and
  deletes get none (cap `none`). Merges get any PR into their base,
  auto-merges and default-branch pushes any commit, and `release/*` pushes
  that branch (`exact`). None of these ever gets a whole-repo grant
  (D121→D156, D203, D252, D264, C190, C-github-grant-scoping).
- An advisory publish's grant covers every advisory of its repo (C223).
- An action a chatops command triggers is never granted (D157). Nor is a
  rerun of a run GitHub names no branch for, as a fork PR's (C256).
- A grant stops covering when the policy tightens its cap or its width no
  longer holds (D55, D156).
- The person ends a grant with End on the Now page with the session (D251,
  C226). Blocking an agent ends its grants and its approved requests not
  yet sent (C226).

## Passkeys and sessions

`[passkeys]` `[passkey]` `[bootstrap]` `[crypto]` `[onboarding]`

- The first passkey needs the setup code: 12 characters, 15 minutes, printed
  only on the server console, stored hashed (D7, D28, D62).
- Passkeys are discoverable; sign-in sends no credential list (D63).
- Adding a passkey takes a session, a signature by a registered passkey over
  the change digest, then the new passkey: two taps. Removing one takes a
  signature. Every change notifies the devices. The proxy process's passkey add follows the same
  rule (D28, D45, D59, D60, D64, D67→D112).
- A session ends 24 h after its last request (`SCRO_GATE_SESSION_IDLE`, at
  most 7 days) or 7 days after sign-in (C154). It reads
  and narrows access only: approving, signing, passkey changes and lifts each
  take a passkey (D61→D207).
- Sign out everywhere ends every session and leaves every device's
  notifications (D240, C272).
- Recovery: the earlier `scro-gate-admin recover` / `/recover` flow (D279) was
  removed when the gate and proxy unified onto the proxy's passkey list;
  losing every passkey means starting over (`../../proxy/docs/deploy.md`,
  "Lost passkeys").
- Onboarding: owners, a credential id per owner
  with a check, the residual risk, then the adopted defaults signed as
  version 1; four steps numbered once (D104, D258, D280, D282). The backup
  passkey prompt waits for the first approval, on the overview (C155).

## Agent API and CLI

`[agent]` `[cli]` `[mcp]` `[skill]` `[docs]`

- One splat route checks the agent signature before routing; a missing, bad,
  stale or repeated one is 401 (D124). Seen signatures live in two 120 s
  windows (D125→D224).
- Limits: 120 calls a minute and 30 dry runs per agent (D225); a body over
  256 KiB is refused (D227).
- An agent sees only its own proposals and approvals; `approvals/{id}?wait=N`
  holds up to 60 s; `scro approval wait` repeats it (D128).
- The dry run classifies and evaluates without opening or spending anything.
  It looks up listed owners' repos by name only when the token holds the
  credential routed to that owner. It chooses from the calling token's GitHub
  credentials and reports a credential refusal before checking branch freezes.
  A freeze stays in force when its GitHub check fails, and the dry run shows
  freeze details only after a successful check (D127→D226, D188→D234, D253,
  C-dry-run-token-keys).
- CLI: exit codes 0 allow, 2 ask, 3 deny (D129); a nonce on every call (D126);
  `SCRO_GATE_URL` defaults to `https://scro.agent` through the proxy (D130);
  every string from the gate is escaped (D131); `approvals` prints each next
  step (D275); `whoami` names a block (D284); a 401 with `SCRO_GATE_URL`
  set says to unset it (D285).
- `scro mcp` serves the agent API as MCP tools, answering in tool names
  (D132, D275).
- The skill tells the agent to act on deny messages, pin merges, wait,
  propose, and never ask for a setup code or passkey (D133).
- A push rejection reads as sentences; the CLI prints the gate's message once
  (D250). Deny messages say what to do next after a failed lookup (D272); times are
  UTC to the minute with how far from now (D274).
- Docs: setup lines include the CA settings and `GH_TOKEN`;
  `GIT_HTTP_PROXY_AUTHMETHOD=basic` is optional (D221, D271→D287);
  getting-started names what expires and what renewing costs (D255); the
  README states the limits honestly (D263).

## Read-through fetch

`[resolver]` `[fetch]` `[config]`

- The gate reads GitHub with the vaulted token through the read-through fetch:
  POST only for persisted GraphQL documents by hash, GET only on the
  `FETCH_PATHS` globs (releases, variables, compare, workflow metadata,
  workflow files), shipped in `deploy/proxy-gate.env.example` and
  checked by a test (D31→D44, D115, D119, D143, D199, D206, D229, D247, D288).
- A leaked seam secret can read code through compares and workflow
  files; the proxy process budgets and audits each GET, and rotating the secret is
  the response (D242, D288).
- Lookups share one memo per decision; the re-check gets a fresh one (D116).
- Every lookup failure is `not-found` or `unavailable`; no redirects (D117).
- Settings: `SCRO_GATE_PROXY_FETCH_URL`, `SCRO_GATE_SEAM_SECRET`, optional
  `SCRO_GATE_PROXY_CREDENTIAL_ID` (unset, the proxy process's one GitHub
  credential, C149); no URL means every lookup fails and needing ones deny
  (D113→D116, D118).
- A lookup reads with the owner's credential, else the read credential
  (D185).
- PR files: up to 1000 from the file list; renames counted as unchecked
  (D141). A push's paths come from walking trees (D143).
- The workflow scan spaces its GETs 3 s apart and runs weekly or on demand
  (D296, D298).

## Notifications

`[notify]`

- Notifications go to every Web Push subscription and to ntfy when set; the
  text names the action and target only (D112).
- An agent's first ask in a minute notifies at once; later ones go out
  together at its end, or before the earliest hold among them ends, at most
  two notices a minute (D238→C-approval-notice-deadline).
- A push subscription outlives its session's idle end: it ends at that
  session's logout, that device's own Stop, a day after the passkey's
  removal (lock alerts only until then), or 30 days after the device's last
  visit, with a notice a week before (D241→D260, D267, C272).
- The passkeys page lists every notification device, with Stop on this
  browser's own (D267, C272).

## Web UI

`[ui]` `[web]`

- One stylesheet with light and dark tokens, components in `ui.tsx`, no
  Tailwind; the CSP has a nonce and no inline style (D65, D145, D170).
- Approve blue on the vault page; on the approval page Deny is grey beside
  the one filled button, and red on its own screen (C-sentence-approval-form);
  red with a warning icon only for what gives access away (D171).
- Attention is a word and an icon, never color alone; every page passes axe
  (WCAG A and AA) at phone and laptop size, light and dark, in CI (D174,
  D299→D300).
- Installable on a phone's home screen for iOS Web Push (D175).
- Approval page: the sentence whose words are the choices, waiting now,
  warnings, deciding facts, PR title and GitHub link, then every fact and the
  text the gate did not check in a fold, with the buttons at the bottom of the
  screen (C-sentence-approval-form, D29, D139, D172→D211, D173→D211, D276, D281).
- Facts: files, lines, sensitive paths (one list, submodules included), CI at
  the pinned head; the GitHub link is the compare at that head; a PR of at
  most 300 lines shows its patch (D139, D140, D212, D228, D294).
- Text from GitHub and text the agent wrote are boxed and labeled apart; a
  release shows its notes as agent text (D204, D214). First-time flags are computed on load (D144).
- After Approve the page says whether the command went through or the next
  retry will (D213).
- A notification tap signs in and returns to the approval (D120).
- Policy page: a three-column matrix per listed owner and other owners
  (D103, D270); on a phone the editor folds and filters, adds rules per
  action, warns about rules that do not decide and offers the fix, and offers
  condition tokens (D257, D262, D286).
- Now page, at `/approvals`: what waits for the person, what is allowed for
  now with End, what is blocked for now (blocks with Unblock, standing
  denies with Ask me again, frozen branches with Unfreeze), each one
  sentence (C226).
- History page: approval history, the grants that ended and why, the audit
  log, the workflow scan; the overview shows a red banner for unguarded
  secrets (D251, D297, C226).

## Deploy, CI and tests

`[deploy]` `[ci]` `[e2e]` `[test]` `[workflow]` `[tooling]` `[stack]` `[repo]` `[infra]`

- Stack: TypeScript on bun workspaces, Effect 4, TanStack Start served by
  srvx on Node 24, SQLite through `@effect/sql-sqlite-node`; strict TS with
  `as`, `any` and `!` banned by oxlint; one vitest config (D9, D36–D42, D66).
- The web image runs as `node` on `node:24-slim` with SQLite in `/data`
  (D146). Compose: one network, RP IDs from exact hosts, the proxy process reads the
  shipped fetch allowlists, Caddy answers 404 for `/v1` (D147–D150). Fly:
  three apps on private addresses (D152). `deploy/run-local.sh` runs the
  topology as processes (D153).
- CI runs check, both builds, smoke tests and the browser tests on pushes to
  `main`; a second workflow builds and smoke-tests the web
  image (D43, D151, D259).
- `bun run e2e` drives the real `gh`, `git` and CLI through the proxy process's test
  build to a fake GitHub; not in CI (D166, D167, D168→D230, D231, D232).
- Web tests wait for an authorize call by event, not by turns (D233).
- Integration workflow uses pull requests against `main`
  (superseding D10–D12, D35, D306).
