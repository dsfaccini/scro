// The approval page's options for a rerun, built from the classified action (approval-options §6.4).
import { assert, describe, it } from "@effect/vitest"
import { buildIntent, defaultPolicy, evaluate, type Targets } from "@scro/core/github"
import { approvalOptions } from "./approval-options"

const policy = defaultPolicy(["pydantic"])

/** A rerun of a run a review started on a PR's branch, which asks by default, as the gate looks it up. */
const rerun: Targets = {
  repo: "pydantic/pydantic-ai",
  runId: 45927084740,
  workflow: "pydantic-ai-pr-review.lock.yml",
  event: "pull_request_review",
  ref: "openai-chat-tools-reasoning-gpt5",
  tagRun: false,
}

const intentOf = (targets: Targets) => {
  const decision = evaluate(policy, { agentId: "buildbox", actions: [{ action: "workflow.rerun", targets, unresolved: [] }] })
  assert.deepStrictEqual(decision.actions.map((a) => a.mode), ["ask"])
  return buildIntent({
    agentId: "buildbox",
    request: { method: "POST", url: "https://api.github.com/x", sentUrl: "https://api.github.com/x", bodyHmac: "0".repeat(64), bodyTruncated: false },
    decision,
    facts: [],
    agentText: [],
    credential: { id: "github-pydantic", owner: "pydantic" },
  })
}

describe("the options of a rerun", () => {
  it("the exact width's chip says it covers the workflow on the branch, not one run (approval-scopes G4)", () => {
    const forAWhile = approvalOptions(policy, intentOf(rerun))?.forAWhile
    assert.deepStrictEqual(forAWhile?.widths.map((w) => w.chip), ["This workflow and branch", "This workflow on any branch", "Any rerun"])
  })

  it("Stop asking names the workflow and the event its rule keeps, and drops owner/* (approval-scopes G3, N3)", () => {
    const reaches = approvalOptions(policy, intentOf(rerun))?.stopAsking?.reaches ?? []
    assert.deepStrictEqual(
      reaches.map((r) => r.sentence),
      [
        "Changes your policy: every agent, not only buildbox, may rerun runs of pydantic-ai-pr-review.lock.yml started by pull_request_review, on any branch of pydantic/pydantic-ai until you change it back. Still asks: reruns of runs on a tag.",
      ],
    )
    assert.deepStrictEqual(
      reaches[0]?.machines?.map((m) => [m.reach, m.chip]),
      [
        ["thisMachine", "Only buildbox"],
        ["everyMachine", "Every machine"],
      ],
    )
  })

  it("offers anyWorkflow with 24 h / 20 uses cap when rerun matches an open same-repo PR", () => {
    const withPr = approvalOptions(policy, intentOf({ ...rerun, pr: 14887 }))?.forAWhile
    assert.deepStrictEqual(
      withPr?.widths.map((w) => [w.key, w.cap]),
      [
        ["exact", { minutes: 60, uses: 20 }],
        ["anyWorkflow", { minutes: 1440, uses: 20 }],
        ["anyRef", { minutes: 60, uses: 20 }],
        ["wholeRepo", { minutes: 60, uses: 20 }],
      ],
    )
  })
})

describe("the options of a tag push (#6)", () => {
  it("Stop asking offers any non-release tag on the repo and owner, translating tokens into plain words", () => {
    const tags = defaultPolicy(["dsfaccini"])
    const targets: Targets = { repo: "dsfaccini/herdr", tag: "box-118a9d200f8b", forced: false }
    const decision = evaluate(tags, { agentId: "buildbox", actions: [{ action: "tag.push", targets, unresolved: [] }] })
    assert.deepStrictEqual(decision.actions.map((a) => a.mode), ["ask"])
    const intent = buildIntent({
      agentId: "buildbox",
      request: { method: "POST", url: "https://api.github.com/x", sentUrl: "https://api.github.com/x", bodyHmac: "0".repeat(64), bodyTruncated: false },
      decision,
      facts: [],
      agentText: [],
      credential: { id: "github-dsfaccini", owner: "dsfaccini" },
    })
    const [repo, owner] = approvalOptions(tags, intent)?.stopAsking?.reaches ?? []
    assert.strictEqual(
      repo?.sentence,
      "Changes your policy: every agent, not only buildbox, may push any tag to dsfaccini/herdr until you change it back. Still asks: moving an existing tag, release tags (v*).",
    )
    assert.strictEqual(
      owner?.sentence,
      "Changes your policy: every agent, not only buildbox, may push any tag to every dsfaccini repo until you change it back. Still asks: moving an existing tag, release tags (v*).",
    )

    // Token translation for review.approve / pr.retarget on the default branch (never prints raw ~DEFAULT_BRANCH).
    const approveDecision = evaluate(tags, {
      agentId: "buildbox",
      actions: [{ action: "review.approve", targets: { repo: "dsfaccini/herdr", pr: 1, base: "main", defaultBranch: "main" }, unresolved: [] }],
    })
    const approveIntent = buildIntent({
      agentId: "buildbox",
      request: { method: "POST", url: "https://api.github.com/x", sentUrl: "https://api.github.com/x", bodyHmac: "0".repeat(64), bodyTruncated: false },
      decision: approveDecision,
      facts: [],
      agentText: [],
      credential: { id: "github-dsfaccini", owner: "dsfaccini" },
    })
    const [approveRepo] = approvalOptions(tags, approveIntent)?.stopAsking?.reaches ?? []
    assert.strictEqual(
      approveRepo?.sentence,
      "Changes your policy: every agent, not only buildbox, may approve PRs into the default branch of dsfaccini/herdr until you change it back.",
    )
    assert.deepStrictEqual(
      approvalOptions(tags, approveIntent)?.forAWhile?.widths.map((w) => w.chip),
      ["This PR", "Anything in the repo"],
    )
  })
})

describe("readable ruleReach phrasing and PR chip labels", () => {
  const tags = defaultPolicy(["acme"])
  const askIntent = (action: Parameters<typeof evaluate>[1]["actions"][number]["action"], targets: Targets) => {
    const decision = evaluate(tags, { agentId: "buildbox", actions: [{ action, targets, unresolved: [] }] })
    assert.deepStrictEqual(decision.actions.map((a) => a.mode), ["ask"], action)
    return buildIntent({
      agentId: "buildbox",
      request: { method: "POST", url: "https://api.github.com/x", sentUrl: "https://api.github.com/x", bodyHmac: "0".repeat(64), bodyTruncated: false },
      decision,
      facts: [],
      agentText: [],
      credential: { id: "github-acme", owner: "acme" },
    })
  }

  it("renders readable Stop asking sentences for workflow.dispatch, status.set, branch.delete, comment.delete, and advisory.publish", () => {
    const dispatch = askIntent("workflow.dispatch", { repo: "acme/app", workflow: "deploy.yml", ref: "main", defaultBranch: "main", sha: "a".repeat(40) })
    assert.isNull(approvalOptions(tags, dispatch)?.forAWhile ?? null)
    assert.strictEqual(
      approvalOptions(tags, dispatch)?.stopAsking?.reaches[0]?.sentence,
      "Changes your policy: every agent, not only buildbox, may trigger workflow deploy.yml on the default branch of acme/app until you change it back.",
    )

    const statusSet = askIntent("status.set", { repo: "acme/app", context: "ci/lint", state: "success", sha: "a".repeat(40) })
    assert.isNull(approvalOptions(tags, statusSet)?.forAWhile ?? null)
    assert.strictEqual(
      approvalOptions(tags, statusSet)?.stopAsking?.reaches[0]?.sentence,
      "Changes your policy: every agent, not only buildbox, may set status check ci/lint in acme/app until you change it back.",
    )

    const delBranch = askIntent("branch.delete", { repo: "acme/app", branch: "release/1.0", defaultBranch: "main" })
    assert.strictEqual(
      approvalOptions(tags, delBranch)?.stopAsking?.reaches[0]?.sentence,
      "Changes your policy: every agent, not only buildbox, may delete branch release/* of acme/app until you change it back.",
    )

    const delComment = askIntent("comment.delete", { repo: "acme/app", pr: 12, kind: "minimize", author: "coderabbitai[bot]" })
    assert.strictEqual(
      approvalOptions(tags, delComment)?.stopAsking?.reaches[0]?.sentence,
      "Changes your policy: every agent, not only buildbox, may minimize comments by any bot in acme/app until you change it back. Still asks: permanent comment deletions, comments by other people.",
    )

    const advisory = askIntent("advisory.publish", { repo: "acme/app" })
    assert.strictEqual(
      approvalOptions(tags, advisory)?.stopAsking?.reaches[0]?.sentence,
      "Changes your policy: every agent, not only buildbox, may publish security advisories or request CVEs in acme/app until you change it back.",
    )
  })

  it("uses This PR / Any PR chips on review actions while keeping This issue or PR on labels", () => {
    const dismiss = askIntent("review.dismiss", { repo: "acme/app", pr: 12, author: "coderabbitai[bot]" })
    assert.deepStrictEqual(
      approvalOptions(tags, dismiss)?.forAWhile?.widths.map((w) => w.chip),
      ["This PR", "Any PR", "Anything in the repo"],
    )
    const label = evaluate(
      { ...tags, rules: [...tags.rules, { action: "label.add", repo: "acme/app", mode: "ask" }] },
      { agentId: "buildbox", actions: [{ action: "label.add", targets: { repo: "acme/app", pr: 12, label: "bug" }, unresolved: [] }] },
    )
    const labelIntent = buildIntent({
      agentId: "buildbox",
      request: { method: "POST", url: "https://api.github.com/x", sentUrl: "https://api.github.com/x", bodyHmac: "0".repeat(64), bodyTruncated: false },
      decision: label,
      facts: [],
      agentText: [],
      credential: { id: "github-acme", owner: "acme" },
    })
    assert.deepStrictEqual(
      approvalOptions({ ...tags, rules: [...tags.rules, { action: "label.add", repo: "acme/app", mode: "ask" }] }, labelIntent)?.forAWhile?.widths.map((w) => w.chip),
      ["This issue or PR", "Any issue or PR", "Anything in the repo"],
    )
  })
})
