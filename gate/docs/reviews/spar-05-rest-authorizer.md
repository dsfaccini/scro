# spar-05: REST and git classifier, and the authorizer

Scope: `origin/overnight` at `3287273`, read in a detached worktree that has
since been removed.

- `packages/core/src/classify`: `index.ts`, `canonical.ts`, `json.ts`,
  `rest.ts`, `rest-match.ts`, `rest-actions.ts`, `act.ts`, `git.ts`, `refs.ts`.
- `apps/web/src/server/authorize/authorize.ts`.
- `apps/web/src/server/approvals`: `handlers.ts`, `store.ts`,
  `grant-store.ts`.

Goal: concrete inputs that get a dangerous action to `allow`, an approval or
grant that covers more than the person saw, or a classifier reading that
differs from GitHub's.

**[tested]** findings have a vitest probe that passed against `3287273`; each
asserts the wrong behavior, and the file is at the end. **[verify]** marks
GitHub behavior I did not test.

## Status of spar-03-core

`3287273` adds D121 and D122 to `DECISIONS.md` only. On this commit:

- `grant.ts` still has no `sha` or status-state pinning.
- `approval.ts` `requestFingerprint` still covers the canonical URL and
  upper-cases the method, rather than hashing `request_hash`.
- spar-03-core §1 (diff sample), §2 (chatops at line start) and §3 (`HEAD`
  branch) are unchanged. Findings 1 and 2 below show §2 and §3 reach the REST
  path too.

I take it the hardening subagent's work has not landed yet.

---

## 1. A REST write to branch `HEAD` is an allowed push **[tested]**

**Code.** `refs.ts` `isValidRefName` follows `git check-ref-format` without
`--branch`, so it accepts `HEAD`. `parseBranchName` feeds every body branch
field: `contentsWrite` (`branch`), `repos/merge` (`base`),
`repos/merge-upstream` (`branch`), `pulls/create` (`base`), `pulls/update`
(`base`), `repos/rename-branch` (`new_name`), and `commitAutofix`
(`target_ref`).

**Input.** `PUT /repos/acme/web/contents/README.md` with
`{"message":"x","content":"eA==","branch":"HEAD"}`.

**Wrong output.** One `git.push` with branch `HEAD`, mode `allow`. The same
body with `"branch":"main"` is `ask`. This is a bypass if GitHub resolves
`HEAD` to the default branch for a body `branch` field **[verify]**.
`POST /merges {"base":"HEAD"}` has the same shape.

**Fix.** A `parseBranchName` for body fields that also rejects `HEAD` and
names starting with `-`, as `git check-ref-format --branch` does. Keep
`isValidRefName` for qualified refs, where `refs/heads/HEAD` is a literal ref.

## 2. Chatops still matches only at line start, on REST comments too **[tested]**

**Input.** `POST /repos/acme/web/issues/12/comments` with
`{"body":"ok, /deploy now"}`.

**Wrong output.** `comment.create` only, mode `allow`. This is spar-03-core
§2, reached through `act.ts` `chatops`. The fix is the same: match anywhere
in the body.

## 3. A release publish is not pinned, so an approval covers whatever the draft becomes

**Code.** `createRelease` and `updateRelease` emit `release.publish` with
`tag` only. `classifyUpload` makes an asset upload to a draft
`release.draft` (`allow`). `authorize.ts` `consumeApproved` and
`spendGrants` re-check only merges (`mergeChanged`).

**Attack.**

1. The agent creates a draft (allowed) and uploads a clean asset (allowed).
2. It asks to publish: `PATCH /releases/5 {"draft":false}` is `ask`. The
   person reviews the draft and approves.
3. Before retrying, it deletes the clean asset and uploads a malicious one to
   the still-draft release. Both are allowed draft writes **[verify the delete
   classifies as `release.draft` on a draft, not `release.delete`]**.
4. The retry has the same bytes and the same `request_hash`, so it consumes
   the approval and publishes the swapped asset.

The same holds for `target_commitish`. `POST /releases
{"tag_name":"v9","target_commitish":"feature"}` creates the tag at whatever
`feature` points to when the request runs **[tested: classifies as
`release.publish` with no `sha`]**. Feature-branch pushes are `allow`, so the
agent moves `feature` after the approval.

**Impact.** A published release, the artifact users download, that differs
from what the person approved. This is D18's merge-head problem for releases.

**Fix.**

- Put the target commit SHA and the draft's asset digests (name, size,
  `updated_at` or id) in the `release.publish` intent.
- Deny a publish whose `target_commitish` is not a 40-hex SHA, with a deny
  message that shows `--target <sha>`.
- Before allowing (consume, grant or policy), re-read the release and deny if
  its assets or target changed. That generalizes `mergeChanged` into a
  "still what was approved" check per action kind.
- Alternatively, an asset write to a draft with a pending or approved publish
  expires that approval.

## 4. Re-running a workflow run is `allow`

**Code.** `actions/re-run-workflow`, `re-run-workflow-failed-jobs` and
`re-run-job-for-workflow-run` map to `workflow.rerun`, which defaults to
`allow`. The run's workflow, event and branch are not resolved, so it carries
no `workflow` target.

**Input.** `POST /repos/acme/web/actions/runs/123/rerun`, where run 123 is a
past `workflow_dispatch` deploy or a `push` to `main` that publishes
**[tested: `allow`]**.

**Impact.** The workflow re-runs with its original inputs and the repo's
secrets: a redeploy or republish, without the `ask` that `workflow.dispatch`
gets. Environment protection rules still apply where the repo has them.

**Fix.** Resolve the run (`GET /actions/runs/{id}`: `path`, `event`,
`head_branch`) into `workflow`, `ref` and `defaultBranch` targets. Make
`workflow.rerun` `ask` when the run's event is anything other than `push` or
`pull_request` on a non-default branch, or simply `ask` by default. An
unresolved run denies.

## 5. Approvals re-check only merges at consume time

**Code.** `consumeApproved` and `spendGrants` run `mergeChanged`. Every other
kind of action is allowed on fingerprint match alone.

**Impact.** Any approved request whose effect depends on GitHub state
canupls resolved at ask time can do something else at consume time:

- `issues/set-labels`: the label removals were diffed against the labels at
  ask time.
- Release publish (finding 3).
- `pulls/update` retarget: allowed, but the PR's head can move.

**Fix.** At consume, re-classify the request with a fresh resolver. Compare
the resulting actions and targets with `record.intent.actions`, and deny on
any difference. `mergeChanged` then becomes one instance of that check.

## 6. A label rename can apply a gate label to many PRs

**Code.** `labelManage` emits `label.manage` for the old and new names. The
default is `ask`. **[tested]**

**Impact.** `PATCH /labels/bug {"new_name":"lgtm"}` puts `lgtm` on every
issue and PR labeled `bug`. The intent reads as "manage label", not "add a
gate label to N PRs".

**Fix.** When the new name matches a gate label, also emit `label.add`
(label: the new name) so the gate-label rule and the intent show it. Better,
resolve the count of labeled issues and show it on the approval page.

## 7. Smaller items

- **`;` in queries.** `queryChars` admits `;` and the parser splits only on
  `&`. If GitHub's query parser also splits on `;` **[verify]**,
  `?a=1;b=2` reads as one pair to canupls and two to GitHub. Writes only pass
  declared keys, so the risk is a declared key whose value smuggles a second
  key. Denying `;` costs nothing.
- **An empty exact grant scope looks like a whole-repo scope.**
  `checkGrantScope` infers `wholeRepo` from `Object.keys(scope.targets).length
  === 0`. An exact scope for an action whose grant targets are all absent
  (`review.dismiss`, `comment.delete`) is therefore read as whole-repo. Today
  this costs only a mislabel. Once D121 adds "never whole repo" flags it will
  wrongly refuse exact grants for those actions. Send `wholeRepo` explicitly
  in `SignOptionsRequest`.

## Checked and holding

- **Canonicalization.**
  - Needless or unknown percent escapes are refused.
  - `%2F` is allowed only in greedy parameters, and dot or empty pieces are
    refused.
  - Methods are exact uppercase. Method-override headers and `_method` are
    refused.
  - Duplicate headers by case are refused.
  - `gzip` is allowed only for git RPCs, and a truncated body only for git
    and asset uploads.
  - The body hash is checked when the body is whole.
- **Strict JSON.** Keys equal ignoring case, lone surrogates and unsafe
  integers are refused. `__proto__` is safe through `Object.fromEntries`.
  `objectBody` also refuses a case variant of a field the handler reads.
- **Routing.**
  - The OpenAPI route table matches with integer parameter checks.
  - Equal-rank templates all classify, so the strictest wins.
  - No match denies. `/repositories/{id}` writes are denied.
  - Writes take only declared query keys, once each.
- **git.**
  - Ref updates are parsed up to the flush.
  - `push-cert`, push options, non-SHA-1, an unknown pkt-line, a duplicate
    ref and a no-op update all deny.
  - Only `refs/heads/` and `refs/tags/` are accepted.
  - gzip is decompressed up to 1 MiB.
- **Merges.** `sha` is required. Unknown `merge_action` denies.
  `bypass_rules` adds `repo.protection`. `mergeChanged` re-reads base and
  head on every allow path.
- **Authorizer.**
  - Bearer compare is constant-time.
  - The call is size-capped and schema-decoded; `wellFormed` checks the
    method, header names and the body hash.
  - Every error path answers `deny`.
  - Agent blocks are checked before classification.
  - A policy `deny` never reaches the approval or grant lookup.
  - Approval consume is a conditional `UPDATE` on status. Grant use is a
    conditional increment in one transaction, counting duplicates.
  - The pending cap and fingerprint coalescing work as specified.
- **Approval signing.**
  - The challenge is over the stored intent bytes and the server-checked grant
    scope.
  - The ceremony is bound to the session.
  - The page recomputes the challenge and refuses a mismatch
    (`routes/approvals.$id.tsx`).

## Probe file

Saved at
`<scratchpad>/spar-05.test.ts`.
Place it at `packages/core/src/classify/spar05.test.ts`. All five tests pass
on `3287273`.

```ts
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { defaultChatops, defaultPolicy, evaluate } from "../policy"
import { ChatopsCommands } from "./chatops"
import { classify } from "./index"
import { request, resolverLayer } from "./test-request"

const r = "https://api.github.com/repos/acme/web"
const policy = defaultPolicy(["acme"])
const run = (method: string, url: string, body?: Parameters<typeof request>[2]["body"]) =>
  Effect.gen(function* () {
    const actions = yield* classify(yield* request(method, url, body === undefined ? {} : { body }))
    return { actions, mode: evaluate(policy, { agentId: "laptop-claude", actions }).mode }
  }).pipe(Effect.provide(resolverLayer), Effect.provideService(ChatopsCommands, defaultChatops))

describe("spar-05 REST", () => {
  it.effect("contents PUT to branch HEAD is an allowed git.push; main is ask", () =>
    Effect.gen(function* () {
      const head = yield* run("PUT", `${r}/contents/README.md`, { message: "x", content: "eA==", branch: "HEAD" })
      assert.deepStrictEqual(head.actions.map((a) => [a.action, a.targets.branch]), [["git.push", "HEAD"]])
      assert.strictEqual(head.mode, "allow")
      assert.strictEqual((yield* run("PUT", `${r}/contents/README.md`, { message: "x", content: "eA==", branch: "main" })).mode, "ask")
    }),
  )
  it.effect("a mid-line chatops command in a REST comment is a plain allowed comment", () =>
    Effect.gen(function* () {
      const c = yield* run("POST", `${r}/issues/12/comments`, { body: "ok, /deploy now" })
      assert.deepStrictEqual(c.actions.map((a) => a.action), ["comment.create"])
      assert.strictEqual(c.mode, "allow")
    }),
  )
  it.effect("re-running a workflow run is allowed with no workflow target", () =>
    Effect.gen(function* () {
      const c = yield* run("POST", `${r}/actions/runs/123/rerun`, {})
      assert.deepStrictEqual(c.actions.map((a) => a.action), ["workflow.rerun"])
      assert.strictEqual(c.mode, "allow")
    }),
  )
  it.effect("renaming a label to a gate label is one label.manage, no label.add", () =>
    Effect.gen(function* () {
      const c = yield* run("PATCH", `${r}/labels/bug`, { new_name: "lgtm" })
      assert.deepStrictEqual(c.actions.map((a) => [a.action, a.targets.label]), [["label.manage", "bug"], ["label.manage", "lgtm"]])
    }),
  )
  it.effect("a published release names its target by branch, not commit", () =>
    Effect.gen(function* () {
      const c = yield* run("POST", `${r}/releases`, { tag_name: "v9", target_commitish: "feature" })
      assert.deepStrictEqual(c.actions.map((a) => [a.action, a.targets.sha]), [["release.publish", undefined]])
    }),
  )
})
```
