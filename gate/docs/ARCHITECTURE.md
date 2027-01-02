# gate process architecture

The gate process decides, per request across every gated service, whether an AI
coding agent may act now, must wait for a person's passkey, or is denied. The
credentials never reach the machine; they live in the vault of the proxy
process. Terms used here are defined in `../../GLOSSARY.md`.

## Topology

```
machine                          scro VM (docker compose)                   approver device
───────                          ────────────────────────                   ───────────────
gh / git / curl ──HTTPS_PROXY──▶ proxy process ──authorize──▶ gate process   phone or laptop
scro CLI / MCP ──HTTPS_PROXY───▶ agent host ──signed machine name──▶ gate process ◀── UI origin (no WebAuthn)
                                 gate process ◀──relay── vault page ◀── passkey (WebAuthn)
                                 proxy process ──token attached──▶ api.github.com / github.com
```

- The machine holds a machine token for the proxy process and placeholder
  credentials. It holds no GitHub token and no passkey.
- The proxy process terminates TLS, matches its allowlist, then calls the
  gate its credential carries across any of the 17 wired gates (`apps/web/src/server/gates.ts`) before it attaches the
  credential. An AWS request goes out signed `sigv4` with the vaulted pair
  (`proxy/docs/design/aws-proxy.md`).
- The gate classifies the request into actions, evaluates the policy, and answers
  `allow`, `deny`, or holds the call while it asks the approver device.
- The `scro` CLI and MCP server reach the gate process only through the proxy
  process's agent host, which signs the machine name onto each call.
- The approver device is the person's phone or one of their own machines,
  never an agent factory. Nothing can enforce that: the approval page
  warns when the approver's address matches the agent's, a hint. The OS of the machines the agents work on does not matter: Linux boxes, Macs and
  containers all work the same way.

## Enforcement point: HTTP, not CLI parsing

The gate enforces on the HTTP request the proxy process is about to send, not on a CLI
command line. Any client that uses the proxy works: `gh`, `git`, `curl`, and
octokit on Node 22.21 and 24 or later. Nothing to alias. Node 20 and Python's
`urllib` go direct (`agent-machine.md`, "Node, Bun and Python").

- **REST**: method plus path template. The set is finite and published in
  GitHub's OpenAPI description; a script regenerates the route table from it.
  A route GitHub serves but does not publish can be kept by hand beside it
  (`packages/core/src/github/classify/rest-routes-unpublished.ts`); none is now.
  Hand-named operations map to actions, every other write to
  `write.other:{operationId}`. A path no template matches → `deny`.
- **GraphQL**: parse the document with a real GraphQL parser and classify every
  operation, whatever `operationName` says. Queries are `read`; subscriptions are
  `deny`. Each mutation field, reached through fragments and named by field, not
  alias, maps to actions; `@skip`/`@include` do not hide it. Unknown mutation field
  → `write.other`. Unparseable or invalid document, multiple operations without
  `operationName`, or a truncated body → `deny`.
- **git smart HTTP**: `git-receive-pack` bodies start with pkt-line ref updates
  (`old new ref`). The gate reads those lines only. Each ref update is one
  `git.push`, `branch.delete` or `tag.push` action with the ref as target.
- **AWS**: the call's `signing` names the service model of the proxy
  process's sigv4 host table row. A protocol reader parses the body, query
  and headers strictly into the operation of the pinned botocore model and
  its members; the classifier maps each operation to actions, one per
  target (`docs/design/aws-gate.md` §3). An operation the model does not
  name, a presigned URL or a member the reader refuses → `deny`.
- One request can carry several actions (a GraphQL document with three mutations,
  a push of two refs). The strictest mode wins.

## Decision flow

1. The proxy process sends `POST /v1/authorize` with machine name, the candidate
   credentials and each one's credential stamp, method, URL, selected
   headers, the body preview (up to 64 KiB by default, 1 MiB for `github`,
   `azure` and `ssbroker`, configurable from 4 KiB to 4 MiB), and the
   SHA-256 of the full body. The AWS
   gate first drops from its credential map each candidate whose credential
   stamp its account check has not read in the mapped account, checking it
   inline once when the stamp is new, so that candidate's account is
   unknown for the rest of the call.
2. The gate classifies, resolves targets (repo, PR, base branch, label),
   evaluates the policy, and picks the credential from the policy's credential
   map: the token of the owner the request acts on. A request that
   would move a frozen branch is denied: letting an auto-merge through
   freezes its PR's head branch until GitHub shows the PR closed or merged, or
   auto-merge off and the PR out of its merge queue, because GitHub merges
   whatever that branch holds. A chatops
   command that makes a bot merge, queue or approve the PR freezes it the same
   way, until the PR closes, as does enabling Copilot's Agent Merge,
   and adding a merge label (a gate label a merge
   bot merges on) until the label is gone or the PR closes; the person can unfreeze any branch with a passkey that unlocks, and an agent can
   ask them to with `scro branch unfreeze <repo>#<pr>`, whose first ask
   notifies them. A freeze names its
   repo, and a push matches it by that name only. GitHub still takes pushes
   to a repo's old name after a rename, so renaming a repo with a frozen
   branch lets a push through under the other name. Renaming is
   `repo.settings`, `deny` in the default policy, so an agent cannot do it
   unless the policy lets it.
3. `allow` and `deny` return at once. `allow` names the credential and carries
   `request_hash` over it, the method, URL, forwarded headers and body hash;
   the proxy process recomputes it over what it sends. `deny` carries an
   error body in the gate's shape (for example GitHub's, AWS's protocol error
   template, Cloudflare's, Railway's, Fly.io's, Hetzner Cloud's, Slack's,
   Polar's, Google's, Azure's, `ssbroker`'s, or MCP JSON-RPC), which the proxy
   process returns verbatim so clients print the reason,
   and `pending_approval`: true only when the deny names a pending approval
   the call opened or joined (`proxy/docs/seam.md` §1).
4. `ask` creates an approval, notifies the approver device (at most two
   approval notices a minute per agent; approvals in between are announced
   together at the minute's end or 20 s before the earliest hold ends), and holds
   the response up to the gate module's hold limit (`holdMillis`, 90 s for
   GitHub). A module with no hold, as AWS's, answers the ask refusal at
   once, and a retry rides the approval. An approval the vault page could
   not show is `deny` at once. An agent has at most 15
   pending approvals, 5 of them held. Approved in time → `allow`, and
   the agent's command just completes. Not approved in time → `deny` with the
   approval URL and id. When the person approves later, the approval stays usable
   once for a retry of the same request fingerprint. A call the proxy process aborts,
   because the agent's connection or the window closed, stops holding at once and
   never consumes the approval, so a command the agent's harness killed never runs. A deny
   covers that request only, and the agent reads that it must not send it
   again. When the person picks "Deny, and don't ask me again for 1 h", the
   same request is denied at once for an hour, however it is worded (the same
   actions on the same targets), with no new approval and no notification.
5. Every decision appends an audit record.

## Policy

- A rule is `(action pattern, repo pattern, conditions) → mode`. Conditions:
  agent, base, branch, ref, tag, label, environment, workflow, event, context,
  secret, variable, bot, command, `ownerListed`, and the exclusions `forced`,
  `sensitive` and `fork` (`true` or `false`). A `command` condition is
  exact and never matches a bot text without a command. A condition only applies to actions that have that target
  (`docs/actions.md`, Conditions column).
- An exclusion is a fact the gate reads when the policy asks
  (`packages/core/src/github/exclusion-facts.ts`): whether a branch push drops
  commits, from the pack's commits, the API call's `force` flag or a compare
  of the branch with the new commit (or, for `tag.push`, whether it moves an
  existing tag instead of creating a new one, read from the request without a
  lookup); whether a push or PR changes a sensitive
  path; whether a PR's head is in a fork. The policy is then evaluated again
  with them. A rule whose exclusion fact the gate could not read decides at
  most `ask`.
- Patterns are `*`, `prefix*` or an exact value; no other wildcard. A repo
  pattern is `*`, `owner/*`, `owner/prefix*` or `owner/name`, never a glob in the
  owner. `~DEFAULT_BRANCH` in `branch`, `base` or `ref` matches the repo's
  default branch; `~GATE_LABEL` in `label` matches the policy's gate labels.
- Mode is `allow`, `ask` or `deny`. The most specific matching rule wins; ties go
  to the strictest mode.
- Locked actions (the credential or access grant category, plus `repo.delete`)
  are `deny` in every policy. No rule can loosen them.
- Defaults: reads, PR create/update, comments, reactions, issues, feature-branch
  pushes → `allow`. Merge, auto-merge, review approve/dismiss, default-branch
  push, releases, tags, workflow dispatch, deployments, unknown writes → `ask`.
  Repo settings, protection, admin → `deny`. The default policy writes the
  context-dependent defaults as ordinary rules: `ask` on `~DEFAULT_BRANCH` and
  `release/*` for pushes, branch deletes and retargets, `ask` on `~GATE_LABEL` for
  label add and remove, `allow` for rerunning a run a `pull_request` event
  triggered, and `ask` with `ownerListed: false` for every write that is
  allow by default or in such a context. With a credential map, a write on an
  owner no credential covers is denied whatever the rules say, and the
  policy page and `scro policy actions` show it as `deny`.
- Gate labels are a list of label patterns. Adding or removing a gate label is
  `ask`; other labels are `allow`.
- Grant cap overrides in a policy only tighten the cap in `docs/actions.md`.
- A policy may set `grantDurations`, the times in minutes the approval page
  and the vault page offer for a grant: 1 to 8 whole numbers from 1 to 1440, ascending, each
  once. Absent, they offer 15 min, 1 h, 4 h, 8 h and 24 h. Each approval offers
  those under its grant cap and the cap itself, so the field raises no limit
  and the evaluator ignores it. Only the person sets it, on the policy page:
  no proposal can change it.
- Chatops commands are texts like `bors r+`. A comment, issue body or PR body
  that contains one is classified as the action that posts it plus the action
  the bot performs. The match folds both sides with `fold`
  (`packages/core/src/fold.ts`): case, accents, compatibility forms, format
  characters and whitespace spelling are ignored. Gate labels match through
  the same fold. A command matches `anywhere`, the default, or as a `word`,
  where no letter, digit, `-`, `_` or `/` touches it; `anywhere` to
  `word` loosens.
- Chatops discovery: on the policy page the person names a repo, and the gate
  reads its `.github/workflows/` files on the default branch through the
  read-through fetch (`packages/core/src/github/chatops-discovery.ts`). Each command
  or label a comment-, review-, issue- or label-triggered job's `if:` tests
  is offered as a chatops command for `bot.invoke` or a gate label; a job
  whose `if:` the gate cannot read, or a file it cannot parse, offers `ask`
  rules on that repo for the actions that fire the trigger. The person adds
  them to a draft and signs it.
- Rule patterns, gate labels and chatops commands hold printable characters
  only, no line or paragraph separator, and no space at either end.

### Specificity

Each rule has a rank in every dimension; a higher rank matches a subset of a
lower one.

| Dimension | Rank |
|---|---|
| action | `*` 0; a dotted pattern counts its literal segments (`pr.*` 1, `pr.merge` 2); `write.other:{operationId}` 3 |
| repo and each string condition | absent -1; `*` 0; `prefix*` the prefix length; exact value or `~DEFAULT_BRANCH` ∞; `~GATE_LABEL` 0 |
| `ownerListed`, `forced`, `sensitive`, `fork` | absent -1; present 0 |

Rule A is more specific than rule B when A ranks at least as high in every
dimension and higher in at least one. Among the rules that match an action, the
winners are those no other matching rule is more specific than. If one rule is
narrower than all others it wins alone. Otherwise the winners tie and the
strictest mode applies, whether their ranks are equal or each is narrower in a
different dimension. So `deny * on o/prod` beats `allow pr.create on *` on
`o/prod`, and `allow * on o/sandbox` does not loosen `ask pr.merge on *`: to
loosen a cell, a rule must be at least as narrow as every rule that covers it.

An omitted field ranks `-1`, below `"*"` at `0` across every gate's
evaluator. For example, in a Cloudflare policy, an `allow` with
`"account": "<id>"` and no `resource` is incomparable with a `deny` carrying
`"account": "*"` and `"resource": "*"`: the `allow` is narrower on `account`,
the `deny` is narrower on `resource`, both win, and the `deny` applies to every
matching request until `"resource": "*"` is added to the `allow`. Policy review
and `scro policy show` emit a shadow warning whenever a rule in the policy can
never win against an incomparable stricter rule (and `scro policy propose`
warns whenever a proposal introduces one), naming the shadowing rule and the
missing `"*"` field(s) to add.

Fail closed: a locked action is `deny`; an action with unresolved targets is
`deny`; a rule that would match but needs a target the action lacks (a `branch`
condition on a push with no branch, `~DEFAULT_BRANCH` with no known default
branch) makes the action `deny`; an action no rule matches is `ask`. A request
takes the strictest mode over its actions, and a request with no actions is
`deny`.

### Proposal diff

The proposal page shows the effective diff, not rule text: every (action, repo
pattern, condition context) whose mode changes, loosening first. Because
patterns nest, one sample request per pattern covers every case. The sample for
"under this prefix and nothing narrower" is computed from both policies'
patterns, never a reserved character, and a target some rule conditions on
also gets a sample without it. Each action is compared only over the rules
that can match it, and only at samples where a rule one policy has and the
other lacks can match. The comparison has a fixed work budget (`maxDiffWork`);
past it the change is "too large to compare", counts as loosening, and the page
shows the raw edits. Every change the diff lists agrees with `evaluate` on
every request it covers, and every request whose mode changes is covered; a
property test checks both. The diff also lists grant caps and chatops commands
that change: a raised cap and a removed, remapped or `word` command loosen. Any
loosening change needs a second confirm before the passkey signs. A proposal
edit without which the policy decides every request the same is flagged to the
agent and on the page.

### Policy versions and proposals

- The policy in force is the latest signed policy version. Before the first
  one it is the default policy with no listed owners.
- Each version stores the canonical policy JSON, the canonical change its
  passkey signed (`{kind: "policy.version", base, policy, proposal, nonce}`,
  plus `edits`, the indexes of the proposal's edits the person accepted, when
  it applies a proposal) and the signature. `base` is the version it
  replaces; a signature over a stale base never applies.
- An agent proposes edits to the version in force. The person may accept
  some of them: the page shows the diff of the ones ticked, and the applied
  proposal names them. When a newer version lands first, the person rebases
  the proposal (re-applies the edits that still apply; the page names the
  others) or rejects it.

## Approvals and grants

- The approval page shows the intent. Facts the gate looked up when the agent
  asked come first: for a merge or a review approval, the PR's base, head,
  files changed, lines, sensitive paths and CI at the pinned head; for a
  default-branch push, the branch head, commits added and dropped, files
  changed, sensitive paths and CI at the pushed commit; for a tag push or a
  release publish, the commit the tag points to compared with the default
  branch, and a release's assets. Then the actions and targets and the request
  summary, and below them the text the agent wrote (PR title, commit messages)
  in a labeled box. The page also flags a repo the person never approved
  anything on and an agent that never asked before.
- A default-branch or tag push of a commit GitHub does not have is denied, not
  asked: the page could show only a SHA. The agent pushes to
  another branch first or, in a repo with no default branch yet, creates the
  default branch as the deny shows, since the first branch pushed becomes it.
- Before an approval or a grant lets a request through, the gate classifies it
  again with fresh lookups (the re-check) and denies it when its actions or
  targets changed since what was signed: a merge's base or head, a push's
  branch, a release's commit or assets, a label set's diff, an environment, a
  rerun's workflow.
- The approval page is one sentence whose last words are the option, at most
  three, narrowest first, "just once" picked on
  every open unless the gate preselects a grant or the same tab
  reloads the approval's page or comes back to it from the vault page, which
  keeps the pick made there: "just once"; "until 18:40", a grant whose
  pick `POST /api/approvals/choose` stores and the vault page's offer names
  as `chosen`; or "from now on" ("Stop asking"), a policy
  change `POST /api/approvals/stop-asking`
  drafts from the classified request (`packages/core/src/github/stop-asking.ts`)
  for the person to sign. The draft edits the rule that decided the request,
  or narrows the new rule to beat a tie, and is offered only when it allows
  the request and still asks for its exclusions. A high-impact change
  is reviewed on the approval page before the hand-off. An
  agent never picks an option. Deny opens its own
  screen: a note for the agent, and a picker with
  the other ways to say no, a deny that stands for 1 h, a block of the
  machine and the vault lock. The last two open the vault page, where they
  happen.
- Once the person decides, on the approval page or on the vault page, whose
  Back to scro goes to `/approvals/<id>/next`, the app goes on by itself: to
  the next request, the same agent's oldest other pending approval, else the
  oldest of any agent's, or to the Now page when none waits or the
  person's setting after a decision says Show the list (`person_settings`,
  one row, `POST /api/settings`). The Now page starts with one line, read from
  the server, of what the person decided (`?after=<id>`); active
  approval screens omit it.
- The person chooses on the approval page (and confirms on the vault page,
  which preselects and signs that choice): approve once, approve with a grant (this action on this
  repo for N minutes or N uses, capped per action, up to 24 h), or deny. A grant covers
  this target; the same kind of target on any issue or PR (fork PRs and PRs
  opened later included); for a merge, any PR into the same base; for a
  default-branch push or an auto-merge, any commit; or, in red, the whole
  repo; the scope states the width. A grant keeps out its exclusions: force
  pushes from every push grant, PRs from forks from every merge grant, and
  sensitive paths from every newly offered merge, auto-merge and `git.push`
  grant. A request its own
  grant would keep out gets no grant. A merge,
  auto-merge, default-branch or `release/*` push, or tag push never gets a
  whole-repo grant; `tag.push`, `workflow.dispatch`, and `status.set` have
  grant cap `none` because each pins its commit (tag and commit, ref and
  commit, commit and state), so the
  page offers no timed grant while still offering a Stop asking rule. A gate label gets
  only the grant for this PR, and none on a PR whose head branch is in a
  fork. An action a chatops command triggers, or a label
  rename, gets no grant. The Now page lists every grant in force, and End
  ends one with the session.
- The WebAuthn challenge is `SHA-256(canonical intent ‖ grant scope ‖ nonce)`,
  each JSON part length-prefixed; `packages/core/src/intent.ts` documents the
  exact bytes. The assertion commits to exactly what the person saw. A signed approval cannot be
  replayed for another intent or widened into a bigger grant.
- An approval moves through an explicit state machine:
  `pending → approved | denied | settled | withdrawn | expired`,
  `approved → consumed | withdrawn | expired`. A
  pending approval expires after 1 h; an approved one expires 15 min after the
  approval if no retry consumed it, and gets its 15 min once again from
  the unlock when a restart lock intervened (`approvals/restart-check.ts`). An agent may withdraw its own
  approval while it is pending, or approved and not yet sent
  (`POST /v1/agent/approvals/{id}/withdraw`, `scro approval withdraw`).
- **Restart check.** A pending approval has two halves: its row here, which
  names the request of the latest call that opened or joined it, and the
  proxy process's request record of that call, in memory, which the vault
  page approves against. A proxy restart drops every record. At its start
  and every 15 s, the gate asks the proxy process, for each pending approval,
  whether it still holds that record (the request record read,
  `proxy/docs/seam.md` §11). When the proxy reports TTL expiry in the same
  process (`{"kept": false, "reason": "expired"}`), the gate expires the
  approval normally without reason `restart`; otherwise it ends each one whose
  record is gone as `expired` with reason `restart` and an `approval.expire`
  audit record, unless a retry joined it since the read or its hour ran out,
  which its
  deadline ends (`approvals/restart-check.ts`).
  The read answers only while the vault is unlocked, and every proxy start
  locks it, so such an approval ends within one poll of the unlock. The
  person reads "Ended: scro restarted before you decided"; the agent reads
  `expired` with `expiredBy: restart`, `scro approval wait` exits 4, and its next try
  opens a new approval.
- A grant or policy version the person signs settles the other waiting
  approvals it lets through, judged on their stored intents and facts: the
  agent's own for a grant, every agent's for a version. The vault page lists
  them before a policy tap. A held call whose approval settles starts over
  from the top of `decideCall` and goes through by the grant or the rule, or
  asks again when its request changed; the agent reads a settled approval as
  `approved`.
- A new grant ends the agent's yeses it contains: its grants whose every
  request the new one covers, and its approved approvals not sent yet that
  the new one lets through, in the transaction that stores it, each as
  `replaced`. The vault page names them before the tap ("Replaces"). One
  agent never holds two yeses where one is inside the other.
- A policy version ends each yes it makes pointless or no longer permits,
  judged on the request the yes was made for: `policy` when the version
  allows that request, `forbidden` when it denies it or caps the grant
  below its time or uses. The vault page names each before the tap.
  A teardown grant ends only when the version denies the create or its delete,
  or caps the delete lower.
  A deny that stands for an hour wins over both a later grant and a
  policy version: it is checked before any yes and before the policy's
  allow (`decideOnce` in `flow.ts`), and a version that would allow its
  request cannot be drafted or signed while it stands. The policy review
  lists each such deny with Ask me again, which ends it.
- Coalescing and retries match on the request fingerprint:
  `HMAC-SHA-256(retry key, machine name ‖ request_hash)`, or with an instance id
  `HMAC-SHA-256(retry key, machine name ‖ NUL ‖ instance id ‖ request_hash)`, where `request_hash` is the proxy process's hash
  of the credential it attaches, the exact method, URL, forwarded headers and
  full-body hash it sends upstream. A retry that differs upstream
  in any of them, the token included, is a new request. A gate module may
  give a retry digest to hash in place of `request_hash`, which leaves out
  what its client fills afresh on each call: AWS idempotency tokens; of
  a git push, the pack, which git builds again on each push, so the GitHub
  gate keys a push on its ref updates; and of a secret write,
  `encrypted_value`, which `gh` seals anew on each run.
  The re-check still classifies the retry as sent. The fingerprint is
  keyed, as the intent's body HMAC is, so nothing the gate stores lets a
  reader test guesses at a secret in a body.

## Tamper resistance

- All gate process state lives on the scro VM. The agent cannot log into the VM.
- One passkey list: the proxy process's. The gate process keeps no
  passkeys, no setup code and no recovery code. It reads the list from `GET
  /v1/passkeys` for every assertion check and fails closed when the read
  fails. The proxy process's setup code registers the first passkey; losing
  every passkey that unlocks means a fresh setup.
- Every passkey tap runs on the vault page. The UI origin never calls
  WebAuthn, and its `Permissions-Policy` turns WebAuthn off. The vault page
  reaches the gate process through the relay, which only the proxy process
  can call, with the seam secret. The gate checks each assertion's origin
  against the vault origin and its RP ID hash against the vault host, and
  refuses a sign count at or below its own last-seen value.
- A UI session reads and narrows access: deny, revoke, sign out. It
  approves nothing. Sign-in is a `ui.session` tap on the vault page, traded
  for a session with a single-use code bound to a cookie of the browser that
  started it. A session ends once its passkey leaves the list.
- Every policy change, passkey add/remove and grant is signed by a registered
  passkey over the canonical change. The gate stores the signer's public key
  with each signature. The policy in force must match the latest
  signed policy version, or the gate fails closed.
- The audit log is append-only in SQLite with a SHA-256 hash chain (`seq`,
  `prev_hash`, `entry_hash`, anchored at `"genesis"` in
  `apps/web/src/server/audit.ts`) and stores each passkey signature with the
  intent, grant scope and nonce it signed, so both row integrity and every
  approval can be re-checked offline with the registered public keys.
- Agents can propose policy changes through the CLI or MCP. A proposal does
  nothing until a person signs it on the approver device.
- Permission-fatigue defense: identical pending requests coalesce into one
  approval; the requests an agent holds waiting for the person are capped at
  five; the person may deny a request for an hour, a standing deny; they may block a machine for an
  hour on the vault page, and lifting that block early takes a passkey that
  unlocks.
- A session cookie lasts up to 7 days, so it only reads and narrows access:
  approving, signing a policy, adding or removing a passkey and lifting a block
  each take their own passkey signature, on the vault page.

## Components

| Path | What | Stack |
|---|---|---|
| `packages/core/src` | the generic core: modes, the policy evaluator, grants, the approval state machine and fingerprint, the intent, the re-check and standing deny, proposals, the `GateModule` interface; `@scro/core` | TypeScript, Effect |
| `packages/core/src/github` | the GitHub gate module: action table, targets, rules, classifier, resolver, credential map, grants, intent facts, proposals; `@scro/core/github` | TypeScript, Effect, graphql-js |
| `apps/web` | authorize API, approval pages, policy editor, the vault relay's gate ceremonies | TanStack Start, SQLite |
| `apps/web/src/server/notify` | notifications to every device that does not mute their kind, by Web Push, and to ntfy: approval notices, proposal notices (`proposal-notices.ts`), each push with the pending approvals, which the service worker badges and sweeps stale notifications by, the lock alerts' poller (`lock-alerts.ts`), which reads the vault state read every minute and alerts when the window nears its end, when the vault locks, and when the proxy process cannot be reached, and the expiry alerts' poller (`token-alerts.ts`), which reads the token expiry read every minute and alerts when a machine token reaches one of its expiry alerts | Effect, web-push |
| `apps/web/src/server/telemetry` | telemetry, off by default: the hourly step that adds up the week's counts, the weekly report and its log, and the sender, which has no address in any build; the closed lists and the report's schema are `packages/core/src/telemetry`, `@scro/core/telemetry` | TypeScript, Effect, SQLite |
| `apps/web/src/server/github` | the GitHub gate's edge: deny shapes, the resolver over the read-through fetch, frozen branches, chatops discovery, the workflow scan, and the served gate (`gate.ts`) | TanStack Start, SQLite |
| `packages/core/src/aws` | the AWS gate module: vendored service models, protocol readers, action table, classifier, policy, grants, intent and presenter, lookups, proposals; `@scro/core/aws` | TypeScript, Effect |
| `apps/web/src/server/aws` | the AWS gate's edge: deny shapes, the resolver over the read-through fetch, its stores and page hooks, and the served gate (`gate.ts`) | TanStack Start, SQLite |
| `apps/cli` | `scro` CLI and MCP server for agents and people | TypeScript, Effect CLI, bun compile |
| `deploy/` | compose with the proxy process and Caddy, `run-local.sh` (the same topology as processes), the image CI job; `apps/web/Dockerfile` builds the web image; guides in `docs/deploy/` | Docker, Caddy |
| `e2e/` | the real `gh` and `git` through the proxy process's test build and the gate process to a fake GitHub | TypeScript, vitest, graphql-js |

## Gate modules

The gate process runs every gate through one interface, `GateModule` in
`packages/core/src/gate-module.ts` (`docs/design/scro.md` §4). The
generic core names no service; a gate module supplies the vocabulary:

- its gate id and hosts;
- its action table, with each action's default mode, grant cap, conditions,
  whether it is locked, and its loophole warning, which the policy page and
  the vault page's policy ceremony show beside a rule that allows it;
- its rule scope and conditions, which the evaluator ranks after the generic
  action pattern and `agent` condition (`PolicyRules`);
- its classifier, deny shapes, credential routing, grant coverage, intent and
  re-check.

The generic authorize flow (`apps/web/src/server/authorize/flow.ts`) runs a
`ServedGate`: a module plus its edge, the resolver over the read-through
fetch, what it holds back before an `allow` (the GitHub gate's frozen
branches; the AWS gate holds nothing back), the policy as one call sees it
(`policyFor`: the AWS gate's account check), and the stores that hold
its policy, approvals and grants.
`apps/web/src/server/gates.ts` is the wiring for all 17 shipped gates, keyed
by gate id:

- `github` (`github/gate.ts`)
- `aws` (`aws/gate.ts`)
- `gcp` (`gcp/gate.ts`, `docs/design/google-cloud.md` §4)
- `googleworkspace` (`googleworkspace/gate.ts`), which reads the event or file a call names through the read-through fetch
- `azure` (`azure/gate.ts`)
- `cloudflare` (`cloudflare/gate.ts`, `docs/design/cloudflare.md` §8)
- `railway` (`railway/gate.ts`)
- `fly` (`fly/gate.ts`)
- `hetzner` (`hetzner/gate.ts`)
- `slack` (`slack/gate.ts`)
- `ssbroker` (`ssbroker/gate.ts`)
- `polar` (`polar/gate.ts`)
- `llm` (`llm/gate.ts`, opt-in direct LLM gate)
- `mcp` (`mcp/gate.ts`, remote HTTP/OAuth and `stdio` MCP gate)
- `pg` (`pg/gate.ts`, opt-in named PostgreSQL operations gate, default off)
- `ssh` (`ssh/gate.ts`, vaulted SSH logins)
- `route` (`route/gate.ts`, generic ask-rule gate for presets without a dedicated service gate)

A call goes to the gate its `gate` names, and a call for a gate this process does
not run is denied 403 `no-gate`. A gate's classifier denies a host
it does not serve. A lint rule
in `.oxlintrc.json` keeps the generic files from importing a gate module.

The policy, proposal, approval and grant stores keep every gate's records,
keyed by gate id: each gate numbers its own policy versions.
`apps/web/src/server/gate-registry.ts` `Gates` lists the served gates; the
Now page, the approval, policy and proposals pages, the History page, the vault
page's approval and policy ceremonies and the agent API read each gate's
records through its `ServedGate`'s stores and page hooks (`pages`,
`policyPages`), so a new gate adds an entry to `gates.ts` and no page code.

## Contract with the proxy process

The gate process needs four things from the proxy process. Tracked in
`../../proxy/docs/seam.md`.

1. An authorize call per request on a credential with a gate, naming that
   gate: call the gate process with the request, wait for the answer, attach
   the credential only on `allow`.
2. A gate's deny bodies returned to the agent verbatim with the gate's status.
3. A read-through fetch for the gate, so the gate can resolve GraphQL node
   ids and look up the approval page's facts (PR files, CI, a push's compare)
   with the vaulted token.
4. The agent identity of the machine token, sent on every authorize call.
