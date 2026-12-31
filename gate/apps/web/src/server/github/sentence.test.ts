// What the approval page's sentence says of a GitHub request, its grants and its rules (C-sentence-approval-form).
import { type Sentence, sentenceText } from "@scro/core"
import { type ActionName, buildIntent, defaultPolicy, evaluate, type Policy, type Targets } from "@scro/core/github"
import { assert, describe, it } from "vitest"
import { approvalOptions } from "./approval-options"
import { requestSentence } from "./sentence"

const sha = "a".repeat(40)
const base = defaultPolicy(["octo"])

const intentOf = (action: ActionName, targets: Targets, policy: Policy) =>
  buildIntent({
    agentId: "laptop",
    request: { method: "POST", url: "https://github.com/x", sentUrl: "https://github.com/x", bodyHmac: "0".repeat(64), bodyTruncated: false },
    decision: evaluate(policy, { agentId: "laptop", actions: [{ action, targets, unresolved: [] }] }),
    facts: [],
    agentText: [],
    credential: { id: "github-octo", owner: "octo" },
  })
const words = (parts: Sentence | undefined) => (parts === undefined ? undefined : sentenceText(parts))

const cases: Array<{ readonly action: ActionName; readonly targets: Targets; readonly request: string; readonly grants: ReadonlyArray<string> }> = [
  {
    action: "pr.merge",
    targets: { repo: "octo/hello", pr: 12, base: "main", headSha: sha, headRepo: "octo/hello", sensitive: false },
    request: "merge pull request 12 into main of octo/hello",
    grants: ["merge any pull request into main of octo/hello"],
  },
  {
    action: "git.push",
    targets: { repo: "octo/hello", branch: "main", defaultBranch: "main", sha, forced: false, sensitive: false },
    request: "push to main of octo/hello",
    grants: ["push to main of octo/hello"],
  },
  {
    action: "label.add",
    targets: { repo: "octo/hello", pr: 12, label: "needs-design" },
    request: "add the label needs-design to #12 in octo/hello",
    grants: [
      "add the label needs-design to #12 in octo/hello",
      "add the label needs-design to any issue or pull request, forks and later ones included in octo/hello",
    ],
  },
  {
    action: "workflow.rerun",
    targets: { repo: "octo/hello", runId: 7, workflow: "ci.yml", event: "push", ref: "main", tagRun: false },
    request: "rerun ci.yml started by push on main of octo/hello",
    grants: ["rerun ci.yml started by push on main of octo/hello", "rerun ci.yml started by push on any branch of octo/hello", "rerun any workflow on any branch of octo/hello"],
  },
]

cases.push(
  {
    action: "pr.auto_merge",
    targets: { repo: "octo/hello", pr: 12, base: "main", headSha: sha, headRepo: "octo/hello", sensitive: false },
    request: "turn on auto-merge for pull request 12 into main of octo/hello",
    grants: ["turn on auto-merge for pull request 12 at any head into main of octo/hello"],
  },
  {
    // A label is free text: in quotation marks it never reads as words of the sentence.
    action: "label.add",
    targets: { repo: "octo/hello", pr: 12, label: "x to #99 in ada/web” and" },
    request: "add the label “x to #99 in ada/web\" and” to #12 in octo/hello",
    grants: ["add the label “x to #99 in ada/web\" and” to #12 in octo/hello"],
  },
  {
    // A grant to approve covers the commits pushed later, which the one request does not.
    action: "review.approve",
    targets: { repo: "octo/hello", pr: 12, base: "main" },
    request: "approve pull request 12 into main in octo/hello",
    grants: ["approve pull request 12 at any head into main in octo/hello"],
  },
  {
    // The action also deletes a review, so a grant says both; the request says its own operation.
    action: "review.dismiss",
    targets: { repo: "octo/hello", pr: 12 },
    request: "dismiss a review on pull request 12 in octo/hello",
    grants: ["dismiss or delete any review of pull request 12 in octo/hello"],
  },
  {
    // With a resolved review author, exact and anyPr grants keep the author and still name both dismiss and delete.
    action: "review.dismiss",
    targets: { repo: "octo/hello", pr: 12, author: "coderabbitai[bot]", viewer: "octocat" },
    request: "dismiss a review by “coderabbitai[bot]” on pull request 12 in octo/hello",
    grants: [
      "dismiss or delete any review by “coderabbitai[bot]” of pull request 12 in octo/hello",
      "dismiss or delete any review by “coderabbitai[bot]” of any pull request in octo/hello",
      "dismiss or delete any review of any pull request in octo/hello",
    ],
  },
  {
    action: "comment.delete",
    targets: { repo: "octo/hello", pr: 12, kind: "minimize", author: "octocat", viewer: "octocat" },
    request: "minimize a comment by octocat on #12 in octo/hello",
    grants: [
      "minimize comments by octocat on #12 in octo/hello",
      "minimize comments by octocat in octo/hello",
      "delete or minimize any comment in octo/hello",
    ],
  },
  {
    action: "tag.delete",
    targets: { repo: "octo/hello", tag: "v1.2.3" },
    request: "delete tag v1.2.3 in octo/hello",
    grants: ["delete tag v1.2.3 in octo/hello", "delete any tag in octo/hello"],
  },
  {
    action: "label.manage",
    targets: { repo: "octo/hello", label: "bug" },
    request: "create, rename or delete label bug in octo/hello",
    grants: ["create, rename or delete label bug in octo/hello", "create, rename or delete any label in octo/hello"],
  },
  {
    action: "branch.delete",
    targets: { repo: "octo/hello", branch: "release/1", defaultBranch: "main" },
    request: "delete branch release/1 of octo/hello",
    grants: ["delete branch release/1 of octo/hello", "delete any branch of octo/hello"],
  },
  {
    action: "git.push",
    targets: { repo: "octo/hello", branch: "feature/x", defaultBranch: "main", sha, forced: false, sensitive: false },
    request: "push to feature/x of octo/hello",
    grants: ["push to feature/x of octo/hello", "push to any branch but the default branch or release/* of octo/hello"],
  },
)

describe("the sentence of a GitHub approval", () => {
  for (const { action, targets, request, grants } of cases) {
    it(`${request}: says the request, and each grant as wide as it is`, () => {
      const policy: Policy = { ...base, rules: [...base.rules, { action, repo: "octo/hello", mode: "ask" }] }
      const intent = intentOf(action, targets, policy)
      assert.strictEqual(words(requestSentence(intent)), request)
      const said = approvalOptions(policy, intent)?.forAWhile?.widths.map((w) => words(w.parts)) ?? []
      for (const grant of grants) assert.include(said, grant)
      assert.lengthOf(new Set(said), said.length)
    })
  }

  it("names a new repository and who can see it", () => {
    const intent = intentOf("repo.create", { owner: "octo" }, base)
    const facts = (visibility: string) => [
      { key: "repo-create:repo", label: "Repository", value: "octo/fresh", code: true },
      { key: "repo-create:visibility", label: "Visibility", value: visibility, code: false },
    ]
    assert.strictEqual(words(requestSentence({ ...intent, facts: facts("public") })), "create the public repository octo/fresh")
    assert.isUndefined(requestSentence({ ...intent, facts: facts("unknown") }))
  })

  it("offers no \"from now on\" for a pull request that itself changes CI, build or dependency files", () => {
    const merge = (sensitive: boolean) => intentOf("pr.merge", { repo: "octo/hello", pr: 12, base: "main", headSha: sha, headRepo: "octo/hello", sensitive }, base)
    assert.isNull(approvalOptions(base, merge(true))?.stopAsking ?? null)
    assert.isNotNull(approvalOptions(base, merge(false))?.stopAsking ?? null)
  })

  it("names in full ink what a lasting merge rule covers", () => {
    const intent = intentOf("pr.merge", { repo: "octo/hello", pr: 12, base: "main", headSha: sha, headRepo: "octo/hello", sensitive: false }, base)
    const reach = approvalOptions(base, intent)?.stopAsking?.reaches[0]
    assert.deepInclude(reach?.parts ?? [], { kind: "fact", text: "any pull request" })
  })

  it("writes none for a request with several actions or a new repository it cannot name, so the page shows its title and summary", () => {
    assert.isUndefined(requestSentence(intentOf("repo.create", { repo: "octo/fresh" }, base)))
    const two = intentOf("pr.merge", { repo: "octo/hello", pr: 12, base: "main", headSha: sha }, base)
    assert.isUndefined(requestSentence({ ...two, actions: [...two.actions, ...two.actions] }))
  })

  it("writes a readable sentence for variable.write and tag.push requests", () => {
    const varIntent = (method: string, targets: Targets) =>
      buildIntent({
        agentId: "laptop",
        request: { method, url: "https://api.github.com/x", sentUrl: "https://api.github.com/x", bodyHmac: "0".repeat(64), bodyTruncated: false },
        decision: evaluate(base, { agentId: "laptop", actions: [{ action: "variable.write", targets, unresolved: [] }] }),
        facts: [],
        agentText: [],
        credential: { id: "github-octo", owner: "octo" },
      })
    assert.strictEqual(
      words(requestSentence(varIntent("PATCH", { repo: "octo/hello", variableStore: "actions", variable: "NPM_REGISTRY" }))),
      "update Actions variable NPM_REGISTRY in octo/hello",
    )
    assert.strictEqual(
      words(requestSentence(varIntent("POST", { repo: "octo/hello", environment: "prod", variableStore: "actions", variable: "DEPLOY_HOST" }))),
      "create Actions variable DEPLOY_HOST in environment prod in octo/hello",
    )
    assert.strictEqual(
      words(requestSentence(varIntent("DELETE", { owner: "octo", variableStore: "actions", variable: "FOO" }))),
      "delete Actions variable FOO in octo",
    )
    assert.strictEqual(
      words(requestSentence(varIntent("POST", { repo: "octo/hello", variableStore: "agents", variable: "API_URL" }))),
      "create agent variable API_URL in octo/hello",
    )
    const tagPush = intentOf("tag.push", { repo: "octo/hello", tag: "v1.2.3", sha, forced: false }, base)
    assert.strictEqual(words(requestSentence(tagPush)), `push tag v1.2.3 at commit ${sha.slice(0, 7)} to octo/hello`)
  })
})
