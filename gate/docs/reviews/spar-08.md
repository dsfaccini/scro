# spar-08: hardening-2/3, consume re-check, credential groups, persona fixes

Scope: canupls `origin/overnight` at `4cd047b`, read against egress-broker
`overnight` at `f0b05b4`. New since spar-07 (6b80811): D176–D232. Out of scope:
H4, H5 and v1 removal (final-hardening).

Same adversary as before: an agent with code execution on the agent machine, a
chat channel to the person, and patience. For the session question, add a
stolen session cookie. **[verify]** marks GitHub behavior I did not test.

Probes: `apps/web/src/server/authorize/spar-08.test.ts` (scratchpad copy:
`<scratchpad>/spar-08.test.ts`).
Each test passes while its gap is open. All three pass at `4cd047b`.

---

## Did anything reopen an earlier finding?

I re-ran my spar-03, spar-05 and spar-06 probes against `4cd047b`. Every probe
for a fixed finding still fails, as it should. The only probes that pass are
the controls and spar-05's rerun probe, which passes by design (run 123 is a
`pull_request` run). No classifier finding reopened.

Three changes partly reopen earlier findings:

| Earlier finding | Reopened by | Section |
|---|---|---|
| spar-07 H1 (auto-merge merges a head nobody saw) | The freeze misses `pr.retarget`, and a chatops merge never freezes the branch | 1, 2 |
| D106 / spar-07 H4 (approval fatigue) | D209: a held call that ends frees its place under the cap | 3 |
| spar-02 §5 / broker D47 (a compromised authorizer reads every repo) | D229: the compare `FETCH_PATH` | 5 |

---

## 1. A frozen PR can still be retargeted (H1, partly open)

**Code.** `frozen-branches.ts` `touched` checks `git.push`, `branch.delete`,
`pr.merge`/`pr.auto_merge` into the branch, and `pr.update_branch`. It never
checks `pr.retarget`, and the default policy allows `pr.retarget`
(`actions.ts`).

**Attack.** The person approves auto-merge of PR 12 into `main` at head X.
The agent then sends `PATCH /pulls/12 {"base":"release"}`. GitHub's docs say
a base switch turns auto-merge off only when someone **without** write access
makes it. The agent writes with the maintainer's token, so auto-merge stays
on **[verify]**. The approved head then merges into a branch the person never
approved: a release branch, a deploy branch, or one with weaker protection.

D196's re-check does not help, because the enable request already went
through. The approval pinned `base: main`, but nothing compares it again
afterwards.

**Probe.** Test 1 in `spar-08.test.ts`: after the auto-merge, a push to
`feature-12` is denied, but the retarget is allowed.

**Fix.** Add `pr.retarget` to `touched` through `ofPullRequest`. While the
freeze holds, a retarget is denied with the same message. Also deny `pr.close`
followed by `pr.reopen` of a frozen PR **[verify]** whether reopening keeps
auto-merge. Closing already ends the freeze through the re-read, which is fine.

## 2. A chatops merge never freezes the branch (H1, open for bots)

**Code.** `freezesFor` skips any `pr.auto_merge` with a `command`. A chatops
`pr.merge` (`bors r+`, `/merge`) is not `pr.auto_merge`, so it never freezes
either. D194 explains the auto-merge case: GitHub does not show a bot's queue,
so a re-read could never end the freeze.

**Attack.** This is H1 again, through a bot. The person approves the comment
`@mergifyio queue` (or `bors r+`) on PR 12 at head X. The agent pushes Y to
the head branch, which is allowed. The bot merges whatever the branch holds
once its conditions pass. Mergify re-evaluates a queued PR after a push rather
than dropping it **[verify per bot]**.

**Probe.** Test 2: once `@mergifyio queue` is allowed, a push to `feature-12`
is allowed straight after.

**Fix.** Freeze on chatops merge and queue commands too. The PR's state is
readable, so end the freeze when the PR merges or closes. Since the bot's
queue cannot be read, the person can also end the freeze themselves. Ending it
loosens access, so that takes a passkey (D207's rule). If that is too heavy,
use a fixed lifetime instead, such as 24 h, stated in the deny message.

## 3. D209 turns the pending cap into a notification rate (D106 reopened)

**Code.** `authorize.ts` `openApproval` counts only approvals that
`ApprovalSignals.held` reports as held. A hold ends with the call:
`holdMillis` is 90 s. The approval itself stays pending for an hour, and every
new approval notifies (`holdOn` → `Notifier.notify`). Nothing throttles
notifications.

**Attack.** The agent sends five distinct asks, waits out the 90 s hold, and
repeats. That is 200 pending approvals and 200 phone notifications an hour from
one agent. D209 says "up to 5 stale approvals per 90 s". At that rate the
person has two choices: tap through approvals without reading them (the
fatigue H4 is about), or turn notifications off and lose the alarm for real
asks. Deny-all is the only brake, and it lasts an hour.

D208 does not slow this down either. A deny stands per fingerprint
(`agentId ‖ requestHash`), so changing `commit_title` or `merge_method` makes
a new fingerprint and a new notification.

**Probe.** Test 3: four rounds of five merges leave 20 pending approvals and
send 20 notifications.

**Fix (cheapest first).**
- Cap all pending approvals per agent, held or stale, at about 15. Past that,
  answer 429 with the D106 message.
- Coalesce notifications per agent: at most one every few minutes, saying
  "agent X has N waiting".
- Key the standing deny on the agent plus the re-check's comparable form
  (`recheck.ts` `comparable`: action and targets), not on the request hash.
  "The person said no to merging #12" then survives a reworded commit title.

## 4. Sessions: can a stolen cookie loosen anything?

**No.** I checked every route under `routes/api/`. Each widening step needs a
fresh assertion whose challenge commits to the change:
- approve: intent bytes, grant scope and nonce, with the grant scope
  recomputed from the policy at verify (`approvals/handlers.ts` `signVerify`);
- policy and proposal signing;
- passkey add, which needs a signature from an existing passkey before
  registration;
- passkey remove;
- agent unblock, which signs `until`.

Ceremonies are bound to the session hash, and the person's authenticator signs
only the challenge its own page asked for. With the cookie alone the attacker
can deny, block an agent, reject or rebase a proposal, and read everything.
Rebase only re-applies the same edits to the signed policy in force, and
`proposalSignOptions` refuses a stale proposal.

What a stolen cookie does get is longer and stickier than before D207:

- **4a. No way to end other sessions.** `logout` ends only the caller's
  session. Sessions end only when the passkey that started them is removed,
  and `PasskeyStore.remove` refuses the last passkey. So a person with one
  passkey cannot end a stolen session at all. It lives up to 7 days, as long
  as the thief sends one request every 12 h. Fix: a "sign out everywhere"
  route that deletes every session. That only narrows access, so a session
  suffices. Show active sessions (created time, last seen, client address) on
  `/passkeys`.
- **4b. A push subscription outlives the session.** `pushSubscribe` stores the
  endpoint against the passkey, with `ON DELETE CASCADE` on the passkey only.
  A thief registers its own endpoint, and from then on it receives every
  "approval needed" notice (summary and link, for all agents) and every
  "passkey added" notice. That continues after the session ends and after
  logout, until a passkey is removed. `ON CONFLICT (endpoint) DO UPDATE` also
  lets anyone who knows the person's endpoint swap its keys, which silences
  that device. Fix: store `session_hash` with the subscription and delete it
  when that session ends. Never let an upsert re-key another session's
  endpoint.
- **4c. Reads now include code and variable values.** With D206, D228 and
  D229, an approval page carries the PR patch, variable values (old and new)
  and release notes. That is acceptable for the person. But a stolen cookie
  reads them for every agent's approvals, including repos where the thief's
  own agent has `read` denied. 4a and 4b are what keep this short.

## 5. Is the compare `FETCH_PATH` an acceptable read exposure?

**Acceptable only with a narrower glob and a budget, and D229 understates
it.**

**What changed.** Until D229, a leaked authorizer secret could fetch only
content-free data:
- the persisted GraphQL documents (names, ids, metadata, never blob
  contents);
- release bodies (D199);
- variables (D206).

`/repos/*/*/compare/*` returns patches. Patches are code.

**How much.** I read `fetch.go` `checkPolicy` and `allowlist.Match`.
- The glob matches any repo, on any credential the authorizer names
  (`credential unknown or not named by the calling authorizer` is the only
  check).
- `pathSegments` drops the query before matching, but the upstream request
  keeps it, so `?page=` paging of the commit list goes through.
- With `{first-commit}...{head}`, or `{c^}...{c}` per commit, the holder reads
  the current tree and the history of every repo the vaulted tokens see,
  limited by GitHub's 300-file cap and omitted large patches.
- The broker puts no rate limit on fetch, which leaves the response cap
  (8 MiB) as the only bound.

That is close to the exposure broker D47 was written to prevent ("without it a
compromised authorizer reads every repo the token sees").

**Who holds the secret.** canupls's env, the broker's config, and their
backups, on one VM (spar-07 trust item 4). A compromised canupls gains nothing
from this, because it can already answer `allow` to the agent's own reads. A
leaked secret alone (a backup, `docker inspect`, a pasted env file) now reads
code. Before D229 it could not.

**Fixes, cheapest first.**
1. **The broker refuses a query string on fetch `GET`.** canupls sends none
   on any of its `GET` paths. A one-line check next to the POST rule closes
   paging and any query-driven variant of every glob.
2. **Narrow the glob to what canupls asks for.** The broker allowlist has
   only `*` and literals. A segment pattern
   `{sha40}...{sha40}` (or a broker rule "compare segment is two 40-hex SHAs")
   stops branch names, `owner:branch` cross-fork forms and short refs. It does
   not stop history reads with real SHAs, so on its own it is weak.
3. **Give fetch `GET` a budget per authorizer** (for example 120 a minute) and
   log each fetch path to the audit log. A leak then shows up as a spike
   instead of passing silently.
4. **Fetch the patch only when it will be shown.** That is `pr.merge`,
   `pr.auto_merge` and `review.approve` in `ask` mode with at most 300 lines.
   It is already gated that way (`inlinePatch`), which is right.
5. **Restate D229 honestly**: "a leaked authorizer secret can read the code
   and history of every repo any vaulted token sees". Add to `vm.md`:
   rotating the authorizer secret is the response to a leak, and it also
   rotates the agent signature key (`proxy.AgentSignature` is still keyed
   by the authorizer secret).

The alternative D229 rejects is right to reject. Reading `/pulls/N/files`
between two head reads has an ABA race the agent controls, because it can
force-push X→Y→X.

## 6. Smaller items

- **Dispatch on a bare `ref` that is also a tag.** `dispatchWorkflow` treats a
  bare `ref: "main"` as the branch: the facts say "the default branch: yes"
  and run no compare. If the agent first gets a tag named `main` approved, a
  `tag.push` on a tired day, GitHub may run the tag's workflow and scripts
  **[verify GitHub's resolution order]**. Fix: deny a `tag.push` whose name
  equals the default branch or any existing branch. Or resolve a bare dispatch
  ref against both `refs/heads/` and `refs/tags/` and deny it when both exist.
- **Submodule bumps pass as a one-line patch.** A gitlink change shows as
  `Subproject commit X → Y`. That pulls in arbitrary code that neither the
  patch nor the sensitive-path list covers. Fix: treat a gitlink change (mode
  160000; in compare, a file with no `patch` whose path is listed in
  `.gitmodules`) as a sensitive path.
- **The freeze ignores repo renames.** Freezes match `repo` exactly. GitHub
  redirects git pushes to a renamed repo, so a push to the old name is not
  matched. That needs the head repo to have been renamed, which the agent
  cannot do without a settings action. Note it, no change needed.
- **`clientAddress` trusts the rightmost `X-Forwarded-For` even with no
  proxy.** That only weakens a hint (D222 says as much). Fine as is, but
  `vm.md` should say the banner needs the reverse proxy.

## Checked and holding

- The consume re-check (`recheck.ts`, D196/D197): direct merges must pin the
  head (`unpinned-merge`), and the re-check compares every target except
  `defaultBranch`. A fresh classification with an unresolved target never
  matches. Grants re-check against the actions they matched.
- Release and tag pinning (D198, D201, D203). The annotated-tag reader
  inflates at most 64 KiB, checks the SHA-1 against the pushed id, and takes
  `object` only when `type commit`.
- Branch rename classifies as `branch.delete` of the old name, so a frozen
  branch cannot be renamed away. Repo names are lower-cased on both sides of
  the freeze lookup.
- Credential choice (D182–D186): writes across owners or with no owner are
  denied. Proposals cannot edit the map. Map changes show as loosening.
- Agent API: constant-time replay windows (D224), rate limits (D225), dry-run
  lookups only for listed owners (D226), a byte-counted body cap (D227).
- Variable writes (D205): a rename covers both names, and the grant cap is
  `none`.

## Fix first

1. §1: `pr.retarget` in the freeze. One case in `touched`.
2. §3: a hard cap on pending approvals plus per-agent notification
   coalescing.
3. §5.1 and §5.3: no query on fetch `GET`, and a fetch budget, in the broker.
   Then restate D229.
4. §4a and §4b: sign out everywhere, and push subscriptions tied to their
   session.
5. §2: freeze on chatops merges, ended by the PR closing or by a passkey.
