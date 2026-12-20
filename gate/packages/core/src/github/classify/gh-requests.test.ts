/**
 * The GraphQL requests `gh` sends for its write commands, byte for byte.
 *
 * `gh-requests.fixture.json` was recorded by running gh's own request functions
 * (cli/cli at 5056c0a8e) against a transport that captures each body; the
 * inventory is `docs/research/gh-api-usage.md`. Node ids map to `acme/web` in
 * `graphql-resolver.fixture.ts`; label `LA_…D` is `bug` and `LA_…E` the gate
 * label `lgtm`.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { schemaErrors } from "./github-schema.fixture"
import requests from "./gh-requests.fixture.json"
import { classify, head, ids, names } from "./graphql-resolver.fixture"

type Label = keyof typeof requests

/** Action names per request, in the order gh sends them. */
const expected: { readonly [L in Label]: ReadonlyArray<ReadonlyArray<string>> } = {
  "pr-merge-squash-pinned": [["pr.merge"]],
  "pr-merge-squash": [],
  "pr-merge-auto-squash-pinned": [["pr.auto_merge"]],
  "pr-merge-disable-auto": [["pr.edit"]],
  "pr-review-approve": [["review.approve"]],
  "pr-review-request-changes": [["review.request_changes"]],
  "pr-review-comment": [["review.comment"]],
  "pr-comment-create": [["comment.create"]],
  "issue-comment-create": [["comment.create"]],
  "comment-update": [["comment.edit"]],
  "comment-delete": [["comment.delete"]],
  "pr-edit-title-base": [["pr.retarget", "pr.edit"]],
  "pr-edit-add-labels": [["label.add", "label.add"]],
  "pr-edit-remove-label": [["label.remove"]],
  "issue-edit-title": [["issue.edit"]],
  "issue-edit-add-label": [["label.add"]],
  "pr-edit-add-assignee": [["pr.edit"], ["pr.edit"]],
  // Requesting Copilot's review makes the bot act (spar-07 H5).
  "pr-edit-add-reviewers": [["pr.edit", "bot.invoke"]],
  "pr-create-labels": [["pr.create"], ["label.add"]],
  "pr-create-assignee-reviewers": [["pr.create"], ["pr.edit"], ["pr.edit"]],
  "pr-close": [["pr.close"]],
  "pr-reopen": [["pr.reopen"]],
  "pr-ready": [["pr.edit"]],
  "pr-ready-undo": [["pr.edit"]],
  "pr-update-branch": [["pr.update_branch"]],
  "pr-update-branch-rebase": [["pr.update_branch"]],
  "pr-revert": [["pr.create"]],
  "issue-create-labels": [["issue.create", "label.add", "label.add"]],
  "issue-create-parent": [["issue.edit"]],
  "issue-edit-parent": [["issue.edit"]],
  "issue-create-blocked-by": [["issue.edit"]],
  "issue-create-type": [["issue.edit"]],
  "issue-close-not-planned": [["issue.close"]],
  "issue-close-completed": [["issue.close"]],
  "issue-close": [["issue.close"]],
  "issue-close-duplicate": [["issue.close"]],
  "issue-reopen": [["issue.close"]],
  "issue-delete": [["issue.delete"]],
  "issue-lock": [["issue.edit"]],
  "issue-lock-reason": [["issue.edit"]],
  "issue-unlock": [["issue.edit"]],
  "issue-pin": [["issue.edit"]],
  "issue-unpin": [["issue.edit"]],
  "issue-transfer": [["read"], ["write.other:transferIssue", "write.other:transferIssue"]],
  "repo-create": [["repo.create"]],
  "repo-create-template": [["read"], ["repo.create"], ["repo.settings"]],
  "repo-archive": [["repo.settings"]],
  "repo-unarchive": [["repo.settings"]],
  "issue-develop-named": [["git.push"]],
  "issue-develop": [["git.push"]],
  "release-create-tag-check": [["read"]],
  "discussion-create-labels": [["read"], ["write.other:createDiscussion"], ["label.add", "label.add"]],
  "discussion-edit-title": [["write.other:updateDiscussion"]],
  "discussion-edit-labels": [["label.remove"], ["label.add"]],
  "discussion-comment-add": [["comment.create"]],
  "discussion-comment-reply": [["comment.create"]],
  "discussion-comment-update": [["comment.edit"]],
  "discussion-comment-delete": [["comment.delete"]],
  "projectv2-items-update": [["write.other:addProjectV2ItemById", "write.other:deleteProjectV2Item"]],
}

const isLabel = (name: string): name is Label => Object.hasOwn(requests, name)

const sent = (label: Label) => requests[label].requests

/** Every action of every request a gh command sends, in order. */
const classifyAll = (label: Label) =>
  Effect.forEach(sent(label), (request) =>
    classify({
      query: request.query,
      ...("variables" in request && request.variables !== null ? { variables: request.variables } : {}),
    }),
  )

/** The `index`th action of the `request`th request a gh command sends. */
const actionOf = (label: Label, request = 0, index = 0) =>
  classifyAll(label).pipe(Effect.map((all) => all[request]?.[index]))

describe("gh requests", () => {
  it("cover every recorded command and are valid against GitHub's schema", () => {
    assert.deepStrictEqual(Object.keys(expected).sort(), Object.keys(requests).filter(isLabel).sort())
    for (const label of Object.keys(requests).filter(isLabel)) {
      for (const request of sent(label)) assert.deepStrictEqual(schemaErrors(request.query), [], label)
    }
  })

  for (const label of Object.keys(expected).filter(isLabel)) {
    if (expected[label].length === 0) continue
    it.effect(`${requests[label].command} → ${expected[label].map((r) => r.join(", ")).join(" ; ")}`, () =>
      Effect.gen(function* () {
        const actions = yield* classifyAll(label)
        assert.deepStrictEqual(actions.map(names), expected[label])
      }),
    )
  }

  it.effect("gh issue transfer acts on the issue's repo and the repo it moves to, each from its node id", () =>
    Effect.gen(function* () {
      const [, transfer] = yield* classifyAll("issue-transfer")
      assert.deepStrictEqual(transfer, [
        { action: "write.other", operation: "transferIssue", targets: { nodeId: ids.issue, repo: "acme/web", pr: 3 }, unresolved: [] },
        { action: "write.other", operation: "transferIssue", targets: { nodeId: ids.otherRepo, repo: "acme/other" }, unresolved: [] },
      ])
    }),
  )

  const transferTo = (issueId: string, repositoryId: string) =>
    classify({
      query: sent("issue-transfer")[1]?.query ?? "",
      variables: { input: { issueId, repositoryId } },
    })

  it.effect("a transfer to another owner's repo is denied: GitHub transfers only within one owner", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(transferTo(ids.issue, ids.foreignRepo))
      assert.strictEqual(error.reason, "cross-owner")
      assert.include(error.message, "octo/elsewhere")
    }),
  )

  it.effect("a transfer whose issue or repo does not resolve leaves that repo unresolved", () =>
    Effect.gen(function* () {
      const unknownIssue = yield* transferTo(ids.missing, ids.otherRepo)
      assert.deepStrictEqual(unknownIssue.map((a) => a.unresolved), [["repo"], []])
      const notARepo = yield* transferTo(ids.issue, ids.pr)
      assert.deepStrictEqual(notARepo.map((a) => a.unresolved), [[], ["repo"]])
    }),
  )

  it.effect("gh pr merge without --match-head-commit is denied (D18)", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(classifyAll("pr-merge-squash"))
      assert.strictEqual(error.reason, "unpinned-merge")
      assert.include(error.message, "--match-head-commit")
    }),
  )

  it.effect("gh pr merge pins the head and carries the base and default branch", () =>
    Effect.gen(function* () {
      const merge = yield* actionOf("pr-merge-squash-pinned")
      assert.deepStrictEqual(merge?.targets, {
        nodeId: "PR_kwDOAAABc84AAAAB",
        repo: "acme/web",
        pr: 12,
        base: "dev",
        defaultBranch: "main",
        headSha: head,
      })
      assert.deepStrictEqual(merge?.unresolved, [])
    }),
  )

  it.effect("gh pr review --approve carries the PR base", () =>
    Effect.gen(function* () {
      const approve = yield* actionOf("pr-review-approve")
      assert.strictEqual(approve?.targets.base, "dev")
    }),
  )

  it.effect("gh pr edit --base retargets onto the new base", () =>
    Effect.gen(function* () {
      const retarget = yield* actionOf("pr-edit-title-base")
      assert.strictEqual(retarget?.targets.base, "release/1.0")
      assert.strictEqual(retarget?.targets.defaultBranch, "main")
    }),
  )

  it.effect("gh pr edit --add-label names each label, so the gate label is seen", () =>
    Effect.gen(function* () {
      const actions = (yield* classifyAll("pr-edit-add-labels"))[0]
      assert.deepStrictEqual(
        actions?.map((a) => a.targets.label),
        ["bug", "lgtm"],
      )
    }),
  )

  it.effect("gh pr create --label adds only labels the new PR does not have", () =>
    Effect.gen(function* () {
      const create = yield* actionOf("pr-create-labels")
      const label = yield* actionOf("pr-create-labels", 1)
      assert.strictEqual(create?.targets.base, "main")
      assert.strictEqual(label?.targets.label, "lgtm")
    }),
  )

  it.effect("gh issue develop pushes the named branch at the given commit", () =>
    Effect.gen(function* () {
      const named = yield* actionOf("issue-develop-named")
      assert.deepStrictEqual(named?.targets, {
        nodeId: "R_kgDOAAABcw",
        repo: "acme/web",
        branch: "feature-2",
        sha: head,
        defaultBranch: "main",
      })
      const generated = yield* actionOf("issue-develop")
      assert.isUndefined(generated?.targets.branch)
    }),
  )

  it.effect("gh repo create acts under the viewer, or the owner it names", () =>
    Effect.gen(function* () {
      const create = yield* actionOf("repo-create")
      assert.strictEqual(create?.targets.owner, "dsfaccini")
      const template = yield* actionOf("repo-create-template", 1)
      assert.strictEqual(template?.targets.owner, "dsfaccini")
    }),
  )
})
