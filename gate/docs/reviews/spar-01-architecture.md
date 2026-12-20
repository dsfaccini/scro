# spar-01: adversarial review of the canupls architecture

Scope: `docs/ARCHITECTURE.md`, `docs/broker-contract.md`, `DECISIONS.md`,
`GLOSSARY.md`, `../egress-broker/PRODUCT.md` as of commit `16b3666`. No code
exists yet, so every finding is against the design.

Adversary: an agent with code execution on the agent machine, unlimited time,
and a chat channel to a busy person.

Evidence tags:

- **[gh-src]** checked this session in the `gh` source at `~/forks/cli`.
- **[verify]** a claim about GitHub server behavior I did not test. Test it
  against api.github.com before you rely on the finding or dismiss it.
- Untagged findings follow from the design docs alone.

Findings are ordered by my estimate of impact within each section. Each has an
attack, the impact, and a fix. The six to fix before writing the classifier are
listed at the end.

---

## 1. Getting an action through without informed approval

### 1.1 Merge approval is not pinned to the head SHA

**Attack.** The agent opens PR #12 with a clean diff and asks for `pr.merge`.
The person reviews and approves. During the 90 s hold, or before the
"usable once for a retry" fallback, the agent pushes a new commit to the head
branch. Feature-branch pushes are `allow`. The merge lands the new commit.
`gh pr merge` sends `expectedHeadOid` only with `--match-head-commit`
(`pkg/cmd/pr/merge/merge.go`, `pkg/cmd/pr/merge/http.go`) **[gh-src]**, so the
default request carries no pin. The same applies to `enablePullRequestAutoMerge`:
an auto-merge approved at head A merges whatever head exists when checks pass.

**Impact.** The person approves a diff; a different diff merges. This defeats
the main use case.

**Fix.** Put the head SHA in the `pr.merge` and `pr.auto_merge` intent. The
classifier denies a merge whose body lacks the pin: REST `sha`, GraphQL
`expectedHeadOid`. The deny body says "rerun with
`gh pr merge --match-head-commit <sha>`". The approval page shows the diff at
that SHA. GitHub then rejects the merge if the head moved.

### 1.2 Ref moves outside git smart HTTP

**Attack.** The design classifies default-branch pushes from `git-receive-pack`
ref lines. The REST and GraphQL APIs move refs too:

- `PUT /repos/{o}/{r}/contents/{path}` with `branch` absent or `main` commits to
  the default branch. So does `DELETE` on the same path.
- `PATCH /repos/{o}/{r}/git/refs/heads/main` with `force: true` rewrites main.
- `POST /repos/{o}/{r}/git/refs` creates tags. `DELETE .../git/refs/...` deletes
  branches.
- `POST /repos/{o}/{r}/merges` merges any head into any base, main included.
- `POST /repos/{o}/{r}/merge-upstream` moves a fork branch.
- GraphQL `createCommitOnBranch`, `updateRef`, `updateRefs`, `createRef`,
  `deleteRef`, `mergeBranch`.

If these map to "contents write" or "git data" actions with weaker defaults,
they bypass the default-branch gate.

**Impact.** A default-branch push without approval.

**Fix.** Name actions by effect, not transport. Every route or mutation that
moves a ref emits the same `git.push`, `branch.delete` or `tag.push` action. The
target ref comes from the body, or from the repo's default branch when the body
omits it. Add a test per route listed above.

### 1.3 Body fields change the action behind an `allow` route

**Attack.** Route-level classification misses fields that change what a write
does:

- `PATCH /repos/{o}/{r}/issues/{n}` and `POST .../issues` take `labels`. A PR is
  an issue, so this sets gate labels on PRs while classified as `issue.update`.
  `PUT .../issues/{n}/labels` and `DELETE .../issues/{n}/labels` replace or
  clear every label. GraphQL `updateIssue`, `updatePullRequest`, `createIssue`
  take `labelIds`.
- `PATCH /repos/{o}/{r}/pulls/{n}` with `base` retargets the PR. A PR approved
  for merge into `dev` is retargeted to `main` before the merge forwards.
- `POST .../pulls/{n}/reviews` with `event: APPROVE`, and
  `POST .../reviews/{id}/events`, look like comments.
- `PATCH /repos/{o}/{r}` with `private: false` publishes a private repo.

**Impact.** Gate labels, review approvals, base changes and visibility changes
pass as `allow`.

**Fix.** For each route with security-relevant fields, the classifier reads the
body and emits extra actions: `label.add`/`label.remove` diffed against current
labels (through the read-through fetch), `pr.retarget`, `review.approve`. A
missing or unparseable body on such a route → `deny`. A base change to a
protected or default branch is `ask`. Any allowed base or head change on a PR
expires that PR's pending and approved merge approvals.

### 1.4 Access-granting and credential-returning routes are not locked

**Attack.** The locked list names `token.mint` and `repo.delete`. With the
default `gh` scopes `repo read:org gist` plus `workflow`
(`internal/authflow/flow.go`, `pkg/cmd/auth/shared/git_credential.go`)
**[gh-src]**, the token can also:

- add a deploy key (`POST /repos/{o}/{r}/keys`) or an account SSH key, an
  account-level write credential the agent holds;
- invite a collaborator (`PUT /repos/{o}/{r}/collaborators/{u}`), giving an
  account the agent controls write access;
- fetch a self-hosted runner registration or JIT token
  (`.../actions/runners/registration-token`, `generate-jitconfig`) and receive
  jobs with repo secrets;
- create a webhook to an outside URL, a persistent exfil channel;
- write Actions secrets and variables;
- transfer the repo (`POST /repos/{o}/{r}/transfer`);
- read a codespace with `GET /user/codespaces/{name}?internal=true&refresh=true`,
  whose response carries `connectAccessToken` (`internal/codespaces/api/api.go`)
  **[gh-src]**. That is a GET, so the `reads → allow` default passes it. Inside
  the codespace, `GITHUB_TOKEN` is a real token on a host the agent reaches
  **[verify]**.

The broker denylist covers "routes whose response contains a new credential".
That catches the runner token and the codespace token, but only if someone
lists them. Deploy keys, SSH keys and invites carry the credential in the
request, so that rule never catches them.

**Impact.** The agent ends up with standing GitHub access that bypasses canupls
and the broker.

**Fix.** Turn "locked" into a category: *credential or access grant*. Lock deploy
keys, user SSH and GPG keys, collaborator and org invites, runner tokens,
codespaces (all routes, reads included), webhooks, secrets and variables writes,
repo transfer, visibility change. In the classifier, treat GETs as `read` only
when the route is not in that category. A test checks every OpenAPI operation
tagged codespaces, keys, hooks, runners or secrets against the locked set.

### 1.5 A feature-branch push is code execution in CI with repo secrets

**Attack.** Feature-branch pushes are `allow`. The agent pushes a branch that
edits a `push`-triggered workflow, or just edits `package.json` so that an
existing CI step runs its script. The vaulted token has `workflow` scope when
`gh` is the git credential helper **[gh-src]**, so workflow file edits go
through. The job runs with `GITHUB_TOKEN` (write, if the repo default is write)
and with any secrets the workflow exposes to `push` events. The job then pushes
to main, publishes a package, or exfiltrates secrets.

**Impact.** Every gate in canupls is skipped through GitHub Actions. canupls
cannot see file paths in a pack it does not parse.

**Fix.** canupls cannot close this on its own, so the setup has to.

- Vault a token without `workflow` scope, or a fine-grained token without the
  Workflows permission. GitHub then rejects pushes that touch
  `.github/workflows/`. Workflow edits go through a separate `ask` path.
- Onboarding reads `GET /repos/{o}/{r}/actions/permissions/workflow` and branch
  protection, and warns when `GITHUB_TOKEN` defaults to write or secrets are not
  behind environments with required reviewers.
- `ARCHITECTURE.md` states this as an accepted residual risk.

### 1.6 The agent can satisfy required checks and deployment gates itself

**Attack.** `POST /repos/{o}/{r}/statuses/{sha}` with `state: success` and the
required context name marks CI green. Auto-merge then fires.
`POST .../actions/runs/{id}/pending_deployments` approves an environment
protection rule as the person. `POST .../actions/runs/{id}/approve` approves a
fork PR's workflow run.

**Impact.** Human gates inside GitHub are passed by the agent.

**Fix.** Make `status.create`, `deployment.approve` and `run.approve` explicit
actions with `ask` defaults. In onboarding, recommend branch protection that
pins each required check to its expected source app.

### 1.7 Writes outside the person's repos are `allow`

**Attack.** Comments, issues and PR creation are `allow` on any repo. The agent
posts private code into a public issue, or a public gist (the default token has
`gist` scope **[gh-src]**), or posts under the person's name across OSS repos.
Comments also drive chatops: `/deploy`, `bors r+`, `@mergifyio queue`,
`@dependabot merge`.

**Impact.** Leaks private code, harms the person's reputation, and runs merge or
deploy bots without passing through `pr.merge`.

**Fix.** Scope `allow` defaults to owners the person lists at setup. Writes to
other owners, and public gists, are `ask`. Add a `chatops` condition: a comment
body that matches a configured command pattern is classified as the action the
command performs.

### 1.8 Parser differentials between canupls and GitHub

**Attack.** canupls and GitHub parse the same bytes differently.

- **JSON**: duplicate keys (`{"event":"COMMENT","event":"APPROVE"}`), a BOM, or a
  non-JSON content type. JS `JSON.parse` keeps the last key; GitHub's parser may
  not **[verify]**.
- **Query parameters on writes**: GitHub may merge query parameters into body
  parameters, e.g. `POST .../reviews?event=APPROVE` with an empty body
  **[verify]**.
- **Method override**: `X-HTTP-Method-Override` or `_method` **[verify]**.
- **Path**: `%2F`, dot segments, double or trailing slashes, case in owner and
  repo (GitHub is case-insensitive; repo patterns may not be). The
  `/repositories/{id}/...` aliases are not in the OpenAPI description
  **[verify]**, so a rule on `o/prod` never matches them.
- **Encoding**: `Content-Encoding: gzip`. canupls sees compressed bytes. The
  GraphQL path fails closed, but a REST field check may read "no fields".
- **GraphQL**: the design takes "top-level mutation fields". It must also
  resolve fragment spreads and inline fragments on `Mutation`, classify by
  field name and not alias, treat `@include`/`@skip` fields as present,
  classify every operation in the document whatever `operationName` says,
  `deny` JSON-array batches, and classify `/graphql` by content for every
  method, GET included.
- **git**: a receive-pack body with zero ref updates, a `push-cert` block (ref
  updates sit inside the certificate), or an unknown ref namespace.

**Impact.** Each differential is a way to classify a dangerous write as safe.

**Fix.** Canonicalize, and reject what is not canonical, before classifying.
Strict JSON with no duplicate keys, `application/json` only, identity encoding
only, no query parameters outside the operation's declared ones, no override
headers, canonical path, lower-cased owner and repo. Writes to
`/repositories/{id}` are `deny`. Zero ref updates or an unknown pkt-line → `deny`.
Truncated REST bodies on routes with field checks → `deny`, the same as
GraphQL. Grow a fixture corpus of hostile requests for each rule.

### 1.9 Bytes forwarded differ from bytes authorized

**Attack.** The contract sends canupls "allowlisted header names only" and the
URL as a string. If the broker forwards more headers than it shows canupls, the
agent puts the payload in those: `X-GitHub-Api-Version` (changes endpoint
semantics), an override header, `Content-Encoding`. If the broker normalizes the
URL after it sends the URL to canupls, path differentials reappear. If the
broker splices raw bytes inside the CONNECT tunnel rather than re-serializing,
a CL/TE desync or a pipelined second request rides on the first request's
decision.

**Impact.** canupls authorizes one request and GitHub executes another.

**Fix.** Add to `broker-contract.md`:

- The broker forwards only the headers it sent to canupls, minus the
  credential. It strips any client `Authorization`.
- The `url` field is the exact request-target the broker writes upstream.
- The broker re-serializes every request (Go `http.Client`), never splices,
  rejects a request with both `Content-Length` and `Transfer-Encoding`, and
  calls the authorizer once per request on a keep-alive connection.
- canupls returns `sha256(method ‖ url ‖ headers ‖ body)` with `allow`. The
  broker checks it matches what it is about to send.

### 1.10 Grants are wider than the approval that created them

**Attack.** A grant is "this action on this repo for N minutes or N uses". The
person approves one push to `main` with a 10-minute grant. The agent now pushes
anything to `main`, and to every other branch, for 10 minutes. A grant on
`pr.merge` merges any PR. A grant on `write.other` covers every unmapped write,
whatever it is. If the grant does not name the agent, every agent gets it.

**Impact.** One informed approval becomes many uninformed ones.

**Fix.** A grant's scope by default is the approval's scope: action, repo,
target (ref, PR, label) and agent id. Widening to the whole repo is a separate
control, shown in red. `pr.merge`, default-branch `git.push`, releases and
`write.other` are never grantable beyond their target. `write.other` grants are
keyed to the exact route template or mutation field. The limit is minutes
**and** uses, whichever ends first.

### 1.11 Races on consume and coalescing

**Attack.**

- After a late approval, the agent fires two retries of the same fingerprint at
  once. Without an atomic consume, both pass. The same applies to grant use
  counts.
- "Identical pending requests coalesce": if identical means action plus target,
  a person approves request A and request B with a different body rides along.
- The retry fallback has no stated expiry. An approval from Monday covers
  Friday's retry.

**Impact.** One approval authorizes more than one request.

**Fix.** Consume and use-count decrements are one compare-and-set in a SQLite
transaction. Coalesce only on the full fingerprint (agent id, method, canonical
URL, body hash). Give the retry fallback a TTL (e.g. 15 min) and add it to the
state machine: `approved → consumed | expired`.

---

## 2. Tampering with policy, approvals and the audit log

### 2.1 Getting the agent's own passkey registered

**Attack.** The agent cannot read the setup code, but it can ask for it:
"canupls finished installing; paste the setup code here so I can register your
device." With the code, the agent registers a software authenticator (a
Playwright virtual authenticator, or a hand-rolled WebAuthn client) and is now
an approver. For later passkey adds, the agent creates an "add passkey 'MacBook'"
request and asks the person to approve it. The person cannot tell the agent's
key from their laptop's. The production check on the software passkey is
server-side and does not stop a client-side authenticator.

**Impact.** The agent signs its own approvals and policy changes. Total loss.

**Fix.**

- Passkey add is never a request another party creates. It starts only from an
  approver session on the approver device, and the new credential is created in
  that same ceremony.
- The setup page says in plain words: "No agent needs this code. Never paste it
  into a chat."
- The setup code lives for 15 minutes and is shown only on the VM console.
- The approver device lists every passkey with its creation time and AAGUID. A
  new passkey triggers a notification to every existing passkey device.
- Attestation allowlists fail here, because synced passkeys return no
  attestation. Do not rely on them.

### 2.2 Proposals whose effect differs from how they read

**Attack.** "The most specific matching rule wins." The agent proposes a narrow
rule, `allow repo.settings on dsfaccini/canupls when agent=laptop-claude`. It
outranks the general `deny` and reads as harmless. Glob surprises do the same:
`dsfaccini*/*` matches `dsfaccini-evil/*`. A proposal can also bundle one
dangerous rule among ten benign ones.

**Impact.** The person signs a policy that widens access in ways they did not
see.

**Fix.** The proposal page renders the effective diff, not the rule text. It
lists every (action, repo) cell whose mode changes, with deny→allow and
ask→allow in red at the top, and needs a second confirm for those. Repo
patterns are exact owner plus glob repo, with no glob in owner.

### 2.3 The agent controls text the person reads

**Attack.** The approval page shows the PR title, request summary and branch
names. The agent writes all of them: "Fix typo in README" on a diff that
removes an auth check. Bidi overrides, zero-width characters and homoglyph repo
names (`canup1s`). Very long titles push the facts below the fold.

**Impact.** The person approves from the agent's description.

**Fix.** Lead the page with facts canupls computed: action verb, `owner/repo` in
monospace, base ← head, head SHA, files changed, ± lines, touched sensitive
paths (`.github/`, lockfiles, CI config), and CI state. Put agent-written text
below that, in a box labeled "written by the agent", with bidi and zero-width
characters stripped. Flag a repo the person has never approved before.

### 2.4 Default-branch push approvals are blind

**Attack.** For a `git.push` to `main`, the new commits are in the pack and do
not exist on GitHub yet. The approval page cannot show a diff. The person
approves a SHA.

**Impact.** Uninformed approval of the highest-risk push.

**Fix.** Look up the new SHA with the read-through fetch. If GitHub does not
have it, `deny` with "push to a branch first". If it does, show
`compare main...<sha>`. Apply the same rule to tag pushes and releases.

### 2.5 Clickjacking and lookalike pages

**Attack.** The agent creates a GitHub Pages site (pushes are `allow`) that
frames the real approval page, overlays a benign intent and lines up the
Approve button. Passkeys block a lookalike from getting an assertion, but they
do not block framing when the embedder grants `publickey-credentials-get`.

**Impact.** A signature over an intent the person never saw.

**Fix.** Send `frame-ancestors 'none'` and
`Permissions-Policy: publickey-credentials-get=(self)`. Require
`userVerification: "required"`.

### 2.6 "Commits to exactly what the person saw" is only true if the page computes the challenge

**Attack.** The authenticator signs opaque bytes. If the server sends both the
rendered intent and the challenge, the signature proves what the server sent,
not what was rendered. A bug or a split between the renderer and the hasher
breaks the guarantee D6 relies on.

**Impact.** Audit evidence that does not match the person's decision.

**Fix.** The page receives the canonical intent JSON and the nonce, renders only
from that JSON, and computes `SHA-256(intent ‖ grant ‖ nonce)` in the browser.
The server checks the result against its stored intent. One canonicalizer in
`packages/core`, used by both.

### 2.7 The CLI and MCP path to canupls web has no stated agent auth

**Attack.** The topology shows the CLI and MCP talking to canupls web directly,
not through the broker. If canupls learns the agent id from that call itself,
an agent files proposals and approvals as `ci-bot`, evades "deny all from this
agent", or floods another agent's pending cap.

**Impact.** Agent id conditions and fatigue defenses become forgeable.

**Fix.** Agent-facing canupls endpoints accept only calls that carry a
broker-verified agent id. Either route them through the broker, or have
canupls verify the capability token. Document that agents sharing one
capability token share one agent id.

### 2.8 Audit log flooding and terminal injection

**Attack.** The agent creates thousands of proposals and pending approvals to
bury entries and fill the disk. It puts ANSI escapes and newlines in branch
names and PR titles, which `canupls audit` prints to the person's terminal.

**Impact.** Hidden entries, a disk-full outage, a spoofed terminal.

**Fix.** Rate limits per agent on proposals and approvals. Escape every
agent-supplied string in the CLI output and on web pages.

---

## 3. UX gaps that make a careful person approve

### 3.1 Notification substitution

**Attack.** The agent fires a benign ask, then a dangerous one two seconds later.
The person taps the newest notification, thinking it is the one they expect.
The agent says in chat: "tap approve, it's the merge you asked for".

**Fix.** The approval page shows the full pending queue for that agent, so two
pending items are visible as two. The notification text carries action plus
target. Actions cannot be approved from the notification itself.

### 3.2 Time pressure and defaults

**Attack.** A 90 s countdown pushes a quick tap. A grant control left
preselected becomes the default under fatigue.

**Fix.** No visible countdown. The late-approval retry already removes the
deadline. "Approve once" is the default. Deny is as large as Approve.

### 3.3 Nothing shows what changed since the last approval

**Fix.** When an agent asks again for the same action and target, show the
delta against the last approved intent (new commits, new base, new labels).

---

## 4. Places heavier than the goal needs

### 4.1 Hash-chained audit and signed policy versions guard against the wrong party

The agent cannot reach the VM, so it cannot edit the database. Whoever can edit
the database can also edit the passkey table and recompute the chain from any
point. Unsigned `allow`/`deny` records are fully rewritable. The chain and the
"policy in force must match the latest signed version" boot check add code
without stopping the adversary in scope. What matters is that the API applies a
change only after verifying a fresh assertion, and stores that assertion.

**Suggestion.** Keep stored signatures. Drop the chain and `audit verify` from
v1, or anchor the chain head somewhere the VM cannot rewrite, such as the
approver device.

### 4.2 The broker-side GraphQL parser in read-through fetch

The contract asks the Go broker to parse GraphQL to enforce query-only. That
puts a second GraphQL parser in a product meant to stay generic (D1), and
creates a second differential.

**Suggestion.** Vault a second, read-only GitHub credential (a fine-grained
token with read permissions) for canupls's read-through. GitHub enforces
read-only. The broker forwards GETs and the GraphQL POST for that credential
without parsing.

### 4.3 A full OpenAPI action map

Mapping ~1000 operations to named actions is a large surface where one
mis-mapping to an `allow` action is a bypass. Unknown writes are `ask` anyway.

**Suggestion.** Use OpenAPI only for template matching. Name actions by hand for
the routes in 1.2–1.6 plus reads. Every other write becomes
`write.other:{operationId}` with mode `ask`. CI fails when a new OpenAPI
operation appears in a locked-category tag.

### 4.4 Two passkey systems

The broker vault and canupls each have a passkey registry, a WebAuthn RP, an
audit log and an access-change ceremony. A person enrolls twice and the agent
has two registration flows to attack (2.1).

**Suggestion.** Decide whether one approver app serves both: canupls web as the
RP, the broker trusting canupls-verified assertions for access changes. If
they stay separate, write down why in `DECISIONS.md`.

---

## Fix first

1. 1.1 pin merges to the head SHA.
2. 1.4 lock the access-grant category, codespaces reads included.
3. 2.1 passkey add only from the approver device; setup-code warning.
4. 1.2 and 1.3 effect-based actions and body-field classification.
5. 1.9 broker contract: forward only what canupls saw, re-serialize, return a
   request hash.
6. 1.5 vault a token without `workflow` scope; document the CI residual risk.
