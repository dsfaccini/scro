import { buildIntent, defaultPolicy, evaluate, type IntentFact, type Targets } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { githubLink } from "./github-link"

const sha = "a".repeat(40)
const before = "b".repeat(40)

const intentFor = (
  action: "pr.merge" | "review.approve" | "git.push" | "label.add" | "tag.push" | "workflow.dispatch",
  targets: Targets,
  facts: ReadonlyArray<IntentFact> = [],
) =>
  buildIntent({
    agentId: "laptop",
    request: { method: "POST", url: "https://api.github.com/x", sentUrl: "https://api.github.com/x", bodyHmac: "0".repeat(64), bodyTruncated: false },
    decision: evaluate(defaultPolicy([]), { agentId: "laptop", actions: [{ action, targets, unresolved: [] }] }),
    facts,
    agentText: [],
    credential: { id: "github-octo", owner: "octo" },
  })

describe("githubLink", () => {
  it("links a merge to its changes at the head commit it pins", () => {
    assert.deepStrictEqual(githubLink(intentFor("pr.merge", { repo: "octo/hello", pr: 12, base: "release/1.x", headSha: sha })), {
      url: `https://github.com/octo/hello/compare/release/1.x...${sha}`,
      label: "Open pull request 12 at aaaaaaa on GitHub",
    })
  })

  it("spar-07 H8: uses the compare scro read the patch from, pinned to the base branch head", () => {
    const pinned = `https://github.com/octo/hello/compare/${before}...${sha}`
    const diff = (value: string) => [{ key: "pr:octo/hello#12:diff", label: "PR #12 diff at aaaaaaa", value, code: false }]
    const merge = { repo: "octo/hello", pr: 12, base: "main", headSha: sha }
    assert.strictEqual(githubLink(intentFor("pr.merge", merge, diff(pinned)))?.url, pinned)
    // A diff fact for another head, or off GitHub, is not used.
    for (const other of [`https://github.com/octo/hello/compare/${before}...${before}`, `https://evil.example/compare/x...${sha}`]) {
      assert.strictEqual(githubLink(intentFor("pr.merge", merge, diff(other)))?.url, `https://github.com/octo/hello/compare/main...${sha}`)
    }
  })

  it("pins a PR action that names no head to the head scro looked up", () => {
    const facts = [
      { key: "pr:octo/hello#12:base", label: "PR #12 base branch", value: "main", code: true },
      { key: "pr:octo/hello#12:head", label: "PR #12 head commit", value: sha, code: true },
    ]
    assert.strictEqual(
      githubLink(intentFor("review.approve", { repo: "octo/hello", pr: 12 }, facts))?.url,
      `https://github.com/octo/hello/compare/main...${sha}`,
    )
    assert.strictEqual(githubLink(intentFor("review.approve", { repo: "octo/hello", pr: 12 }))?.url, "https://github.com/octo/hello/pull/12")
  })

  it("links a default-branch push to its compare from the branch head scro looked up, else to the commit", () => {
    const targets = { repo: "octo/hello", branch: "main", defaultBranch: "main", sha }
    const facts = [{ key: "push:octo/hello:main:base", label: "Push to main: main head now", value: before, code: true }]
    assert.strictEqual(githubLink(intentFor("git.push", targets, facts))?.url, `https://github.com/octo/hello/compare/${before}...${sha}`)
    assert.strictEqual(githubLink(intentFor("git.push", targets))?.url, `https://github.com/octo/hello/commit/${sha}`)
  })

  it("persona-02 §1: links a dispatch to its workflow file at the ref head scro looked up, else at the ref", () => {
    const targets = { repo: "octo/hello", ref: "staging", workflow: "deploy.yml", defaultBranch: "main" }
    const head = [{ key: "dispatch:octo/hello:staging:head", label: "Run on staging: staging head now", value: sha, code: true }]
    assert.deepStrictEqual(githubLink(intentFor("workflow.dispatch", targets, head)), {
      url: `https://github.com/octo/hello/blob/${sha}/.github/workflows/deploy.yml`,
      label: "Workflow file at aaaaaaa on GitHub",
    })
    assert.deepStrictEqual(githubLink(intentFor("workflow.dispatch", { ...targets, ref: "refs/tags/v1" })), {
      url: "https://github.com/octo/hello/blob/v1/.github/workflows/deploy.yml",
      label: "Workflow file on GitHub",
    })
  })

  it("links an issue action to the issue, and gives no link it cannot pin to a commit or an issue", () => {
    assert.strictEqual(
      githubLink(intentFor("label.add", { repo: "octo/hello", pr: 2, label: "deploy" }))?.url,
      "https://github.com/octo/hello/issues/2",
    )
    assert.isUndefined(githubLink(intentFor("tag.push", { repo: "octo/hello", tag: "v1.0.0" })))
  })

  it("persona-03 §5: links a gate label whose PR scro looked up to the PR's changes at its head", () => {
    const facts = [
      { key: "pr:octo/hello#2:base", label: "PR #2 base branch", value: "main", code: true },
      { key: "pr:octo/hello#2:head", label: "PR #2 head commit", value: sha, code: true },
    ]
    assert.deepStrictEqual(githubLink(intentFor("label.add", { repo: "octo/hello", pr: 2, label: "safe-to-test" }, facts)), {
      url: `https://github.com/octo/hello/compare/main...${sha}`,
      label: "Open pull request 2 at aaaaaaa on GitHub",
    })
  })
})
