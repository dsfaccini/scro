import { assert, describe, it } from "@effect/vitest"
import { lookupFailedNextStep } from "./agent-words"
import type { ClassifiedAction, Targets } from "./classified-action"
import { recheckDifference, standingDenyKey } from "./recheck"

const shaA = "a".repeat(40)
const shaB = "b".repeat(40)

const fresh = (action: ClassifiedAction["action"], targets: Targets, unresolved: ClassifiedAction["unresolved"] = []) => ({
  action,
  targets,
  unresolved,
})

const merge = { repo: "octo/hello", pr: 12, base: "main", headSha: shaA }

describe("the re-check (spar-05 §5)", () => {
  it("passes the same actions with the same targets, in any order", () => {
    const actions = [fresh("pr.merge", merge), fresh("repo.protection", { repo: "octo/hello" })]
    assert.isUndefined(recheckDifference([...actions].reverse(), actions))
  })

  it("ignores the default branch, which is context", () => {
    const push = { repo: "octo/hello", branch: "main", sha: shaA }
    assert.isUndefined(
      recheckDifference([fresh("git.push", { ...push, defaultBranch: "main" })], [fresh("git.push", { ...push, defaultBranch: "trunk" })]),
    )
  })

  it("names the first target that changed", () => {
    assert.strictEqual(
      recheckDifference([fresh("pr.merge", merge)], [fresh("pr.merge", { ...merge, base: "release" })]),
      "scro: denied pr.merge octo/hello#12 base main: its base was main and is now release",
    )
    assert.strictEqual(
      recheckDifference(
        [fresh("release.publish", { repo: "octo/hello", tag: "v1", sha: shaA, assets: `sha256:${"1".repeat(64)}` })],
        [fresh("release.publish", { repo: "octo/hello", tag: "v1", sha: shaA, assets: `sha256:${"2".repeat(64)}` })],
      ),
      `scro: denied release.publish octo/hello tag v1: its asset list was sha256:${"1".repeat(64)} and is now sha256:${"2".repeat(64)}`,
    )
    assert.strictEqual(
      recheckDifference(
        [fresh("tag.push", { repo: "octo/hello", tag: "v1", sha: shaA })],
        [fresh("tag.push", { repo: "octo/hello", tag: "v1" })],
      ),
      `scro: denied tag.push octo/hello tag v1: its commit was ${shaA} and is now absent`,
    )
  })

  it("lists actions the request now performs and those it no longer does", () => {
    const issue = { repo: "octo/hello", pr: 3 }
    assert.strictEqual(
      recheckDifference(
        [fresh("label.add", { ...issue, label: "lgtm" }), fresh("label.remove", { ...issue, label: "bug" })],
        [
          fresh("label.add", { ...issue, label: "lgtm" }),
          fresh("label.remove", { ...issue, label: "bug" }),
          fresh("label.remove", { ...issue, label: "wip" }),
        ],
      ),
      "scro: denied the request: it no longer does what was approved\nNow also: label.remove octo/hello#3 label wip",
    )
    assert.strictEqual(
      recheckDifference([fresh("label.add", { ...issue, label: "lgtm" })], [fresh("label.remove", { ...issue, label: "lgtm" })]),
      "scro: denied the request: it no longer does what was approved\nNow also: label.remove octo/hello#3 label lgtm\nNo longer: label.add octo/hello#3 label lgtm",
    )
  })

  it("never passes a target it could not look up again", () => {
    assert.strictEqual(
      recheckDifference([fresh("pr.merge", merge)], [fresh("pr.merge", { repo: "octo/hello", pr: 12, headSha: shaB }, ["base"])]),
      `scro cannot re-check pr.merge octo/hello#12: it could not look up its base on GitHub\n${lookupFailedNextStep}`,
    )
  })
})

describe("the standing deny key (spar-08 §3)", () => {
  it("is one key for the same actions on the same targets, in any order and whatever the default branch", () => {
    const actions = [fresh("pr.merge", merge), fresh("comment.create", { repo: "octo/hello", pr: 12 })]
    assert.strictEqual(
      standingDenyKey("laptop", actions),
      standingDenyKey("laptop", [...actions].reverse().map((a) => ({ ...a, targets: { ...a.targets, defaultBranch: "main" } }))),
    )
  })

  it("differs by agent, action, head or PR", () => {
    const key = standingDenyKey("laptop", [fresh("pr.merge", merge)])
    for (const other of [
      standingDenyKey("ci", [fresh("pr.merge", merge)]),
      standingDenyKey("laptop", [fresh("pr.auto_merge", merge)]),
      standingDenyKey("laptop", [fresh("pr.merge", { ...merge, headSha: shaB })]),
      standingDenyKey("laptop", [fresh("pr.merge", { ...merge, pr: 13 })]),
      standingDenyKey("laptop", [fresh("pr.merge", merge), fresh("label.add", { repo: "octo/hello", pr: 12, label: "x" })]),
    ]) {
      assert.notStrictEqual(other, key)
    }
  })
})
