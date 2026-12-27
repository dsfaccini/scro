import { assert, describe, it } from "@effect/vitest"
import type { ActionName } from "./actions"
import type { ClassifiedAction, Targets } from "./classified-action"
import { defaultPolicy, evaluateAction, type Policy, type Rule } from "./policy"
import { stopAskingDrafts } from "./stop-asking"

const base = defaultPolicy(["acme"])
const sha = "a".repeat(40)
const act = (action: ActionName, targets: Targets): ClassifiedAction => ({ action, targets, unresolved: [] })
const push = (repo: string, branch: string, facts: Targets = { forced: false, sensitive: false }) =>
  act("git.push", { repo, branch, defaultBranch: "main", sha, ...facts })
const merge = (repo: string, pr: number) =>
  act("pr.merge", { repo, pr, base: "main", defaultBranch: "main", headSha: sha, headRepo: repo, sensitive: false })
const credential = { id: "github-acme" }
const drafts = (policy: Policy, action: ClassifiedAction) => stopAskingDrafts(policy, "laptop", action, credential)
const mode = (policy: Policy, action: ClassifiedAction) => evaluateAction(policy, "laptop", action).mode

describe("approval-options §6.4: Stop asking", () => {
  it("a push to a listed owner's default branch: a rule for the repo or the owner, force pushes and sensitive paths still asking", () => {
    const [repo, owner, ...rest] = drafts(base, push("acme/web", "main"))
    assert.deepStrictEqual(rest, [])
    assert.deepStrictEqual(repo?.rule, {
      action: "git.push",
      repo: "acme/web",
      when: { branch: "~DEFAULT_BRANCH", forced: false, sensitive: false },
      mode: "allow",
    })
    assert.deepStrictEqual(repo?.stillAsks, ["forced", "sensitive"])
    assert.strictEqual(owner?.rule?.repo, "acme/*")
    if (repo === undefined || owner === undefined) return
    assert.strictEqual(mode(repo.policy, push("acme/web", "main")), "allow")
    for (const unusual of [{ forced: true, sensitive: false }, { forced: false, sensitive: true }, { sensitive: false }]) {
      assert.strictEqual(mode(repo.policy, push("acme/web", "main", unusual)), "ask", JSON.stringify(unusual))
    }
    assert.strictEqual(mode(repo.policy, push("acme/api", "main")), "ask")
    assert.strictEqual(mode(owner.policy, push("acme/api", "main")), "allow")
    // A release branch names its pattern.
    assert.strictEqual(drafts(base, push("acme/web", "release/1.2"))[0]?.rule?.when?.branch, "release/*")
  })

  it("owner feedback item 29: a push outside the listed owners stops asking for every such repo but its default branch, never forced", () => {
    const fork = push("ada/web", "fix-typo", { forced: false })
    const [draft, ...rest] = drafts(base, fork)
    assert.deepStrictEqual(rest, [])
    assert.strictEqual(draft?.reach, "outsideOwners")
    assert.deepStrictEqual(draft?.rule, { action: "git.push", repo: "*", when: { ownerListed: false, forced: false }, mode: "allow" })
    if (draft === undefined) return
    assert.strictEqual(mode(draft.policy, fork), "allow")
    assert.strictEqual(mode(draft.policy, push("bob/lib", "patch-1", { forced: false })), "allow")
    assert.strictEqual(mode(draft.policy, push("ada/web", "main", { forced: false })), "ask")
    assert.strictEqual(mode(draft.policy, push("ada/web", "release/2", { forced: false })), "ask")
    assert.strictEqual(mode(draft.policy, push("ada/web", "fix-typo", { forced: true })), "ask")
    assert.strictEqual(mode(draft.policy, push("ada/web", "fix-typo", {})), "ask")
    // Pushes within the listed owners are as before.
    assert.strictEqual(mode(draft.policy, push("acme/web", "main")), "ask")
    // A push the gate could not tell is unforced gets no draft: it would still ask.
    assert.deepStrictEqual(drafts(base, push("ada/web", "fix-typo", {})), [])
  })

  it("owner addition 3: the draft edits a rule of the same scope, and takes the narrower conditions of a rule it ties with", () => {
    const labelRule: Rule = { action: "label.manage", repo: "acme/web", when: { label: "bug" }, mode: "ask" }
    const withLabelRule: Policy = { ...base, rules: [...base.rules, labelRule] }
    const manage = act("label.manage", { repo: "acme/web", label: "bug" })
    const [edited] = drafts(withLabelRule, manage)
    assert.strictEqual(edited?.policy.rules.length, withLabelRule.rules.length)
    assert.deepStrictEqual(edited?.policy.rules.at(-1), { ...labelRule, mode: "allow" })
    assert.strictEqual(edited === undefined ? undefined : mode(edited.policy, manage), "allow")

    const laptopMerges: Rule = { action: "pr.merge", repo: "*", when: { agent: "laptop" }, mode: "ask" }
    const withAgentRule: Policy = { ...base, rules: [...base.rules, laptopMerges] }
    // A rule beside it without the agent would tie with it and leave the merge asking.
    const beside: Policy = {
      ...withAgentRule,
      rules: [...withAgentRule.rules, { action: "pr.merge", repo: "acme/web", when: { base: "~DEFAULT_BRANCH", fork: false, sensitive: false }, mode: "allow" }],
    }
    assert.strictEqual(mode(beside, merge("acme/web", 12)), "ask")
    const [narrower] = drafts(withAgentRule, merge("acme/web", 12))
    assert.deepStrictEqual(narrower?.rule?.when, { agent: "laptop", base: "~DEFAULT_BRANCH", fork: false, sensitive: false })
    assert.strictEqual(narrower === undefined ? undefined : mode(narrower.policy, merge("acme/web", 12)), "allow")
  })

  it("Q12: any other ask on an unlisted owner lists the owner, with the request's credential when the map has none for it", () => {
    const edit = act("pr.edit", { repo: "ada/web", pr: 3, base: "main" })
    const mapped: Policy = { ...base, credentials: [{ credential: "github-acme-org", owner: "acme" }] }
    const [draft] = drafts(mapped, edit)
    assert.strictEqual(draft?.reach, "listOwner")
    assert.deepStrictEqual(draft?.policy.owners, ["acme", "ada"])
    assert.deepStrictEqual(draft?.policy.credentials, [
      { credential: "github-acme-org", owner: "acme" },
      { credential: "github-acme", owner: "ada" },
    ])
    assert.strictEqual(draft === undefined ? undefined : mode(draft.policy, edit), "allow")
    assert.deepStrictEqual(drafts(base, edit)[0]?.policy.credentials, undefined)
  })

  it("offers nothing for an action every request of which needs its approval, an ask label, a bot, or a request that does not ask", () => {
    for (const action of [
      act("secret.write", { repo: "acme/web", secret: "TOKEN" }),
      act("release.publish", { repo: "acme/web", tag: "v1" }),
      act("label.add", { repo: "acme/web", pr: 1, label: "lgtm" }),
      act("label.manage", { repo: "acme/web", label: "lgtm" }),
      act("bot.invoke", { repo: "acme/web", pr: 1, bot: "@coderabbitai", command: "review" }),
      push("acme/web", "feature"),
    ]) {
      assert.deepStrictEqual(drafts(base, action), [], action.action)
    }
    // #221: deny-default actions with grantCap: "none" moved to ask by policy still offer no permanent "from now on" rule.
    const askDenyDefaults: Policy = {
      ...base,
      rules: [
        ...base.rules,
        { action: "repo.settings", repo: "acme/web", mode: "ask" },
        { action: "repo.protection", repo: "acme/web", mode: "ask" },
        { action: "repo.admin", repo: "acme/web", mode: "ask" },
      ],
    }
    for (const action of [
      act("repo.settings", { repo: "acme/web" }),
      act("repo.protection", { repo: "acme/web" }),
      act("repo.admin", { repo: "acme/web" }),
    ]) {
      assert.strictEqual(mode(askDenyDefaults, action), "ask", action.action)
      assert.deepStrictEqual(drafts(askDenyDefaults, action), [], action.action)
    }
    // Policy grantCaps override with cap: "none" also blocks permanent stop-asking rules.
    const cappedNone: Policy = { ...base, grantCaps: [...base.grantCaps, { action: "pr.merge", cap: "none" }] }
    assert.isAbove(drafts(base, merge("acme/web", 12)).length, 0)
    assert.deepStrictEqual(drafts(cappedNone, merge("acme/web", 12)), [])
  })

  it("#6: tag.push and tag.delete cover the next non-release tag while keeping moving an existing tag and v* release tags asking", () => {
    const newTag = act("tag.push", { repo: "acme/web", tag: "box-118a9d200f8b", sha, forced: false })
    const [repoDraft, ownerDraft] = drafts(base, newTag)
    assert.deepStrictEqual(repoDraft?.rule, { action: "tag.push", repo: "acme/web", when: { forced: false }, mode: "allow" })
    assert.deepStrictEqual(repoDraft?.stillAsks, ["forced", "releaseTags"])
    assert.strictEqual(ownerDraft?.rule?.repo, "acme/*")
    if (repoDraft === undefined || ownerDraft === undefined) return
    // Next generated tag passes; moving an existing tag and release tags still ask.
    assert.strictEqual(mode(repoDraft.policy, act("tag.push", { repo: "acme/web", tag: "box-999999", sha, forced: false })), "allow")
    assert.strictEqual(mode(repoDraft.policy, act("tag.push", { repo: "acme/web", tag: "box-118a9d200f8b", sha, forced: true })), "ask")
    assert.strictEqual(mode(repoDraft.policy, act("tag.push", { repo: "acme/web", tag: "v1.0.0", sha, forced: false })), "ask")
    assert.strictEqual(mode(ownerDraft.policy, act("tag.push", { repo: "acme/api", tag: "box-42", sha, forced: false })), "allow")
    assert.strictEqual(mode(ownerDraft.policy, act("tag.push", { repo: "acme/api", tag: "v2.0.0", sha, forced: false })), "ask")

    // Moving an existing tag keeps only that exact tag.
    const moveTag = act("tag.push", { repo: "acme/web", tag: "v1", sha, forced: true })
    const [moveDraft] = drafts(base, moveTag)
    assert.deepStrictEqual(moveDraft?.rule, { action: "tag.push", repo: "acme/web", when: { tag: "v1" }, mode: "allow" })
    if (moveDraft === undefined) return
    assert.strictEqual(mode(moveDraft.policy, act("tag.push", { repo: "acme/web", tag: "v2", sha, forced: true })), "ask")

    // Deleting a non-release tag covers the next non-release tag while keeping v* asking.
    const delTag = act("tag.delete", { repo: "acme/web", tag: "box-118a9d200f8b" })
    const [delDraft] = drafts(base, delTag)
    assert.deepStrictEqual(delDraft?.rule, { action: "tag.delete", repo: "acme/web", mode: "allow" })
    assert.deepStrictEqual(delDraft?.stillAsks, ["releaseTags"])
    if (delDraft === undefined) return
    assert.strictEqual(mode(delDraft.policy, act("tag.delete", { repo: "acme/web", tag: "box-999999" })), "allow")
    assert.strictEqual(mode(delDraft.policy, act("tag.delete", { repo: "acme/web", tag: "v1.0.0" })), "ask")
  })

  it("#6: label.manage covers the next non-gate label while keeping gate labels asking", () => {
    const [draft] = drafts(base, act("label.manage", { repo: "acme/web", label: "area/ui" }))
    assert.deepStrictEqual(draft?.rule, { action: "label.manage", repo: "acme/web", mode: "allow" })
    assert.deepStrictEqual(draft?.stillAsks, ["gateLabels"])
    if (draft === undefined) return
    assert.strictEqual(mode(draft.policy, act("label.manage", { repo: "acme/web", label: "area/api" })), "allow")
    assert.strictEqual(mode(draft.policy, act("label.manage", { repo: "acme/web", label: "lgtm" })), "ask")
  })

  it("#6: release/* bases map to release/*, stacked feature merges keep default branch and release/* asking, and bot review dismissals use ~BOT", () => {
    const releaseMerge = act("pr.merge", { repo: "acme/web", pr: 12, base: "release/1.2", defaultBranch: "main", headSha: sha, headRepo: "acme/web", sensitive: false })
    const [relDraft] = drafts(base, releaseMerge)
    assert.strictEqual(relDraft?.rule?.when?.base, "release/*")
    if (relDraft === undefined) return
    assert.strictEqual(mode(relDraft.policy, { ...releaseMerge, targets: { ...releaseMerge.targets, base: "release/1.3" } }), "allow")
    assert.strictEqual(mode(relDraft.policy, merge("acme/web", 12)), "ask")

    const stacked = act("pr.merge", { repo: "acme/web", pr: 12, base: "feat/a", defaultBranch: "main", headSha: sha, headRepo: "acme/web", sensitive: false })
    const [stackDraft] = drafts(base, stacked)
    assert.strictEqual(stackDraft?.rule?.when?.base, undefined)
    assert.deepStrictEqual(stackDraft?.stillAsks, ["fork", "sensitive", "defaultBranch", "releaseBase"])
    if (stackDraft === undefined) return
    assert.strictEqual(mode(stackDraft.policy, { ...stacked, targets: { ...stacked.targets, base: "feat/b" } }), "allow")
    assert.strictEqual(mode(stackDraft.policy, merge("acme/web", 12)), "ask")
    assert.strictEqual(mode(stackDraft.policy, releaseMerge), "ask")

    const botDismiss = act("review.dismiss", { repo: "acme/web", pr: 12, author: "coderabbitai[bot]" })
    const [botDraft] = drafts(base, botDismiss)
    assert.deepStrictEqual(botDraft?.rule, { action: "review.dismiss", repo: "acme/web", when: { author: "~BOT" }, mode: "allow" })
    assert.deepStrictEqual(botDraft?.stillAsks, ["humanReviewer"])
    if (botDraft === undefined) return
    assert.strictEqual(mode(botDraft.policy, act("review.dismiss", { repo: "acme/web", pr: 13, author: "dependabot[bot]" })), "allow")
    assert.strictEqual(mode(botDraft.policy, act("review.dismiss", { repo: "acme/web", pr: 14, author: "alice" })), "ask")
  })

  it("offers no Stop asking rule for repo.create, repo.settings, or repo.protection", () => {
    const askScaffolding: Policy = {
      ...base,
      rules: [
        ...base.rules,
        { action: "repo.settings", repo: "acme/*", mode: "ask" },
        { action: "repo.protection", repo: "acme/*", mode: "ask" },
      ],
    }
    assert.deepStrictEqual(drafts(askScaffolding, act("repo.create", { owner: "acme", repo: "acme/proj" })), [])
    assert.deepStrictEqual(drafts(askScaffolding, act("repo.settings", { repo: "acme/proj" })), [])
    assert.deepStrictEqual(drafts(askScaffolding, act("repo.protection", { repo: "acme/proj", branch: "main" })), [])
  })

  it("offers Stop asking for tag.push, workflow.dispatch, and status.set under grantCaps: [], and withholds it when policy.grantCaps explicitly sets cap: none", () => {
    const cases: ReadonlyArray<ClassifiedAction> = [
      act("tag.push", { repo: "acme/web", tag: "box-123", forced: false }),
      act("workflow.dispatch", { repo: "acme/web", workflow: "deploy.yml", ref: "main", defaultBranch: "main", sha }),
      act("status.set", { repo: "acme/web", context: "ci/lint", state: "success", sha }),
    ]
    for (const action of cases) {
      assert.isAtLeast(drafts(base, action).length, 1, `${action.action} with grantCaps: []`)
      const capped: Policy = { ...base, grantCaps: [{ action: action.action, cap: "none" }] }
      assert.deepStrictEqual(drafts(capped, action), [], `${action.action} with explicit cap: none`)
    }
  })
})
