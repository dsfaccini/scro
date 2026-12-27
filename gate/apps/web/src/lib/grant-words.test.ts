import { assert, describe, it } from "@effect/vitest"
import { grantReach, grantScopeText, stillAsksWords } from "./grant-words"

const limit = { minutes: 15, uses: 5 }

describe("grant words", () => {
  it("say what a grant covers, from the targets it pins", () => {
    const scope = { agentId: "laptop", repo: "octo/hello", limit }
    assert.strictEqual(
      grantScopeText({ ...scope, action: "label.add", wholeRepo: false, targets: { pr: 12, label: "deploy-staging" } }),
      "label.add in octo/hello: label deploy-staging on #12",
    )
    assert.strictEqual(
      grantScopeText({ ...scope, action: "label.add", wholeRepo: false, targets: { label: "deploy-staging" } }),
      "label.add in octo/hello: label deploy-staging on any issue or PR, fork PRs and PRs opened later included",
    )
    assert.strictEqual(
      grantScopeText({ ...scope, action: "pr.merge", wholeRepo: false, targets: { pr: 6, headSha: "0404040".padEnd(40, "0") } }),
      "pr.merge in octo/hello: on #6 at head 0404040",
    )
    assert.strictEqual(
      grantScopeText({ ...scope, action: "label.add", wholeRepo: true, targets: {} }),
      "label.add on anything in octo/hello",
    )
    assert.strictEqual(
      grantScopeText({ ...scope, action: "comment.delete", wholeRepo: false, targets: {} }),
      "comment.delete on anything in octo/hello",
    )
    assert.strictEqual(
      grantScopeText({ ...scope, action: "git.push", wholeRepo: false, targets: { branch: "fix‮" } }),
      "git.push in octo/hello: branch fix⟨U+202E⟩",
    )
    assert.strictEqual(
      grantReach({ ...scope, action: "review.dismiss", wholeRepo: false, targets: { pr: 12, author: "coderabbitai[bot]" } }),
      "dismiss or delete any review by coderabbitai[bot] of pull request 12 in octo/hello",
    )
    assert.strictEqual(
      grantReach({ ...scope, action: "review.dismiss", wholeRepo: false, targets: { author: "coderabbitai[bot]" } }),
      "dismiss or delete any review by coderabbitai[bot] of any pull request in octo/hello",
    )
    assert.strictEqual(
      grantReach({ ...scope, action: "review.dismiss", wholeRepo: true, targets: {} }),
      "dismiss or delete any review of any pull request in octo/hello",
    )
    assert.strictEqual(
      grantReach({ ...scope, action: "git.push", wholeRepo: true, targets: { forced: false, sensitive: false } }),
      "push to any branch of octo/hello but its default branch or release/*",
    )
    assert.strictEqual(stillAsksWords("comment.delete", "otherAuthors"), "comments by other people")
    assert.strictEqual(stillAsksWords("review.dismiss", "otherAuthors"), "reviews by other people")
  })
})
