import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import type { ClassifiedAction } from "./classified-action"
import { classify, requestFactsContext } from "./classify/index"
import type { JsonValue } from "./classify/json"
import { request, resolverData } from "./classify/test-request"
import { grantCovers, grantScopeFor, offeredGrantWidths } from "./grant"
import { gatherIntentFacts } from "./intent-facts"
import {
  botAuthorToken,
  defaultPolicy,
  evaluate,
  type Policy,
  type Rule,
  selfAuthorToken,
} from "./policy"
import { changeCovers, diffCell, diffPolicies } from "./proposal-diff"
import { recheckDifference } from "./recheck"
import { Resolver } from "./resolver"
import { stopAskingDrafts } from "./stop-asking"

const repo = "acme/web"
const otherRepo = "beta/app"

const github = Resolver.layerInMemory({
  ...resolverData,
  viewer: "octocat",
  viewers: [
    { owner: "acme", login: "octocat" },
    { owner: "beta", login: "beta-agent" },
  ],
  comments: [
    { repo, kind: "issue", id: 101, author: "octocat" },
    { repo, kind: "issue", id: 102, author: "alice" },
    { repo, kind: "review", id: 201, author: "coderabbitai[bot]" },
    { repo, kind: "review", id: 202, author: "octocat" },
    { repo, kind: "commit", id: 301, author: "octocat" },
    { repo: otherRepo, kind: "issue", id: 401, author: "octocat" },
    { repo: otherRepo, kind: "issue", id: 402, author: "beta-agent" },
  ],
  nodes: [
    ...(resolverData.nodes ?? []),
    { id: "IC_own", type: "IssueComment", repo, number: 12, author: "octocat" },
    { id: "IC_other", type: "IssueComment", repo, number: 12, author: "alice" },
    { id: "IC_bot", type: "IssueComment", repo, number: 12, author: "dependabot[bot]" },
    { id: "IC_noauthor", type: "IssueComment", repo, number: 12 },
    { id: "PRRC_own", type: "PullRequestReviewComment", repo, number: 12, author: "octocat" },
    { id: "PRRC_other", type: "PullRequestReviewComment", repo, number: 12, author: "bob" },
    { id: "DC_own", type: "DiscussionComment", repo, author: "octocat" },
    { id: "CC_other", type: "CommitComment", repo, author: "carol" },
  ],
})

const { viewer: _omittedViewer, ...resolverDataWithoutViewer } = resolverData
const noViewerGithub = Resolver.layerInMemory({
  ...resolverDataWithoutViewer,
  comments: [{ repo, kind: "issue", id: 101, author: "octocat" }],
  nodes: [
    ...(resolverData.nodes ?? []),
    { id: "IC_own", type: "IssueComment", repo, number: 12, author: "octocat" },
  ],
})

const classified = (method: string, url: string, body?: JsonValue, layer = github) =>
  Effect.gen(function* () {
    return yield* classify(yield* request(method, url, body === undefined ? {} : { body }))
  }).pipe(Effect.provide(layer))

const restDelete = (kind: "issue" | "review" | "commit", id: number, targetRepo = repo, layer = github) => {
  const path =
    kind === "issue"
      ? `issues/comments/${id}`
      : kind === "review"
        ? `pulls/comments/${id}`
        : `comments/${id}`
  return classified("DELETE", `https://api.github.com/repos/${targetRepo}/${path}`, undefined, layer)
}

const gqlDeleteIssue = (id: string, layer = github) =>
  classified(
    "POST",
    "https://api.github.com/graphql",
    { query: `mutation { deleteIssueComment(input: {id: ${JSON.stringify(id)}}) { clientMutationId } }` },
    layer,
  )

const gqlDeleteReview = (id: string, layer = github) =>
  classified(
    "POST",
    "https://api.github.com/graphql",
    { query: `mutation { deletePullRequestReviewComment(input: {id: ${JSON.stringify(id)}}) { clientMutationId } }` },
    layer,
  )

const gqlDeleteDiscussion = (id: string, layer = github) =>
  classified(
    "POST",
    "https://api.github.com/graphql",
    { query: `mutation { deleteDiscussionComment(input: {id: ${JSON.stringify(id)}}) { clientMutationId } }` },
    layer,
  )

const gqlMinimize = (subjectId: string, classifier = "OUTDATED", layer = github) =>
  classified(
    "POST",
    "https://api.github.com/graphql",
    {
      query: `mutation { minimizeComment(input: {subjectId: ${JSON.stringify(subjectId)}, classifier: ${classifier}}) { minimizedComment { isMinimized } } }`,
    },
    layer,
  )

const withRules = (...rules: ReadonlyArray<Rule>): Policy => {
  const base = defaultPolicy(["acme", "beta"])
  return { ...base, rules: [...base.rules, ...rules] }
}

const modeOf = (policy: Policy, actions: ReadonlyArray<ClassifiedAction>) =>
  evaluate(policy, { agentId: "laptop", actions })

describe("C-comment-delete-conditions: comment.delete author and delete-vs-minimize conditions", () => {
  it.effect("classifies REST delete endpoints as kind: delete and resolves comment author and owner-scoped viewer", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* restDelete("issue", 101), [
        { action: "comment.delete", targets: { repo, kind: "delete", author: "octocat", viewer: "octocat" }, unresolved: [] },
      ])
      assert.deepStrictEqual(yield* restDelete("review", 201), [
        { action: "comment.delete", targets: { repo, kind: "delete", author: "coderabbitai[bot]", viewer: "octocat" }, unresolved: [] },
      ])
      assert.deepStrictEqual(yield* restDelete("commit", 301), [
        { action: "comment.delete", targets: { repo, kind: "delete", author: "octocat", viewer: "octocat" }, unresolved: [] },
      ])
      // Failed comment author lookup leaves author absent without marking unresolved.
      assert.deepStrictEqual(yield* restDelete("issue", 999), [
        { action: "comment.delete", targets: { repo, kind: "delete", viewer: "octocat" }, unresolved: [] },
      ])
    }),
  )

  it.effect("classifies GraphQL delete vs minimize with kind, author and viewer", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* gqlDeleteIssue("IC_own"), [
        {
          action: "comment.delete",
          targets: { nodeId: "IC_own", repo, pr: 12, kind: "delete", author: "octocat", viewer: "octocat" },
          unresolved: [],
        },
      ])
      assert.deepStrictEqual(yield* gqlDeleteReview("PRRC_other"), [
        {
          action: "comment.delete",
          targets: { nodeId: "PRRC_other", repo, pr: 12, kind: "delete", author: "bob", viewer: "octocat" },
          unresolved: [],
        },
      ])
      assert.deepStrictEqual(yield* gqlDeleteDiscussion("DC_own"), [
        {
          action: "comment.delete",
          targets: { nodeId: "DC_own", repo, kind: "delete", author: "octocat", viewer: "octocat" },
          unresolved: [],
        },
      ])
      assert.deepStrictEqual(yield* gqlMinimize("IC_other"), [
        {
          action: "comment.delete",
          targets: { nodeId: "IC_other", repo, pr: 12, kind: "minimize", author: "alice", viewer: "octocat" },
          unresolved: [],
        },
      ])
      assert.deepStrictEqual(yield* gqlMinimize("CC_other"), [
        {
          action: "comment.delete",
          targets: { nodeId: "CC_other", repo, kind: "minimize", author: "carol", viewer: "octocat" },
          unresolved: [],
        },
      ])
      assert.deepStrictEqual(yield* gqlMinimize("IC_noauthor"), [
        {
          action: "comment.delete",
          targets: { nodeId: "IC_noauthor", repo, pr: 12, kind: "minimize", viewer: "octocat" },
          unresolved: [],
        },
      ])
    }),
  )

  it.effect("allows minimizing or deleting own comments while keeping permanent deletion of others on ask", () =>
    Effect.gen(function* () {
      const ownMinimizeOnly = withRules({
        action: "comment.delete",
        repo,
        when: { kind: "minimize", author: selfAuthorToken },
        mode: "allow",
      })
      assert.strictEqual(modeOf(ownMinimizeOnly, yield* gqlMinimize("IC_own")).mode, "allow")
      assert.strictEqual(modeOf(ownMinimizeOnly, yield* gqlMinimize("IC_other")).mode, "ask")
      assert.strictEqual(modeOf(ownMinimizeOnly, yield* gqlDeleteIssue("IC_own")).mode, "ask")
      assert.strictEqual(modeOf(ownMinimizeOnly, yield* restDelete("issue", 101)).mode, "ask")

      const allowMinimizeAndOwnDelete = withRules(
        { action: "comment.delete", repo, when: { kind: "minimize" }, mode: "allow" },
        { action: "comment.delete", repo, when: { kind: "delete", author: selfAuthorToken }, mode: "allow" },
      )
      assert.strictEqual(modeOf(allowMinimizeAndOwnDelete, yield* gqlMinimize("IC_other")).mode, "allow")
      assert.strictEqual(modeOf(allowMinimizeAndOwnDelete, yield* gqlMinimize("IC_noauthor")).mode, "allow")
      assert.strictEqual(modeOf(allowMinimizeAndOwnDelete, yield* restDelete("issue", 101)).mode, "allow")
      assert.strictEqual(modeOf(allowMinimizeAndOwnDelete, yield* gqlDeleteIssue("IC_own")).mode, "allow")
      assert.strictEqual(modeOf(allowMinimizeAndOwnDelete, yield* gqlDeleteReview("PRRC_own")).mode, "allow")
      assert.strictEqual(modeOf(allowMinimizeAndOwnDelete, yield* restDelete("issue", 102)).mode, "ask")
      assert.strictEqual(modeOf(allowMinimizeAndOwnDelete, yield* gqlDeleteReview("PRRC_other")).mode, "ask")

      const botsOnly = withRules({
        action: "comment.delete",
        repo,
        when: { author: botAuthorToken },
        mode: "allow",
      })
      assert.strictEqual(modeOf(botsOnly, yield* restDelete("review", 201)).mode, "allow")
      assert.strictEqual(modeOf(botsOnly, yield* gqlMinimize("IC_bot")).mode, "allow")
      assert.strictEqual(modeOf(botsOnly, yield* restDelete("issue", 102)).mode, "ask")
    }),
  )

  it.effect("routes viewer lookup by repository owner so ~SELF matches the repo's vaulted account", () =>
    Effect.gen(function* () {
      const ownAnyRepo = withRules({
        action: "comment.delete",
        repo: "*",
        when: { author: selfAuthorToken },
        mode: "allow",
      })
      // In beta/app the vaulted account is beta-agent, not octocat.
      assert.strictEqual(modeOf(ownAnyRepo, yield* restDelete("issue", 401, otherRepo)).mode, "ask")
      assert.strictEqual(modeOf(ownAnyRepo, yield* restDelete("issue", 402, otherRepo)).mode, "allow")
    }),
  )

  it.effect("fails closed to indeterminate when author or viewer lookup fails under a rule conditioning on author/~SELF", () =>
    Effect.gen(function* () {
      const selfPolicy = withRules({
        action: "comment.delete",
        repo,
        when: { author: selfAuthorToken },
        mode: "allow",
      })
      // Missing comment author under author rule -> Indeterminate (deny).
      const missingAuthor = modeOf(selfPolicy, yield* restDelete("issue", 999))
      assert.strictEqual(missingAuthor.mode, "deny")
      assert.deepStrictEqual(missingAuthor.actions[0]?.because, {
        _tag: "Indeterminate",
        rule: selfPolicy.rules.length - 1,
        key: "author",
      })
      const missingGraphqlAuthor = modeOf(selfPolicy, yield* gqlMinimize("IC_noauthor"))
      assert.strictEqual(missingGraphqlAuthor.mode, "deny")
      assert.strictEqual(missingGraphqlAuthor.actions[0]?.because._tag, "Indeterminate")

      // Missing viewer under ~SELF rule -> Indeterminate (deny).
      const missingViewer = modeOf(selfPolicy, yield* restDelete("issue", 101, repo, noViewerGithub))
      assert.strictEqual(missingViewer.mode, "deny")
      assert.deepStrictEqual(missingViewer.actions[0]?.because, {
        _tag: "Indeterminate",
        rule: selfPolicy.rules.length - 1,
        key: "viewer",
      })

      // Without any author rule, failed author or viewer lookup stays on ask.
      const base = defaultPolicy(["acme"])
      assert.strictEqual(modeOf(base, yield* restDelete("issue", 999)).mode, "ask")
      assert.strictEqual(modeOf(base, yield* restDelete("issue", 101, repo, noViewerGithub)).mode, "ask")
    }),
  )

  it("computes accurate proposal diffs for kind and ~SELF that agree with evaluate", () => {
    const base = defaultPolicy(["acme", "beta"])
    const next = withRules({
      action: "comment.delete",
      repo,
      when: { kind: "minimize", author: selfAuthorToken },
      mode: "allow",
    })
    const diff = diffPolicies(base, next)
    assert.isDefined(diff)
    if (diff === undefined) return
    const loosens = diff.filter((c) => c.loosens)
    assert.deepStrictEqual(loosens, [
      {
        action: "comment.delete",
        repo,
        when: { author: "*", viewer: "yes", kind: "minimize" },
        before: "ask",
        after: "allow",
        loosens: true,
      },
    ])
    // A kind-only rule produces no synthetic `(none)` tightening row since every classified comment.delete sets kind.
    const minimizeOnlyDiff = diffPolicies(
      base,
      withRules({ action: "comment.delete", repo, when: { kind: "minimize" }, mode: "allow" }),
    )
    assert.deepStrictEqual(minimizeOnlyDiff, [
      {
        action: "comment.delete",
        repo,
        when: { kind: "minimize" },
        before: "ask",
        after: "allow",
        loosens: true,
      },
    ])
    const samples: ReadonlyArray<ClassifiedAction> = [
      { action: "comment.delete", targets: { repo, kind: "minimize", author: "octocat", viewer: "octocat" }, unresolved: [] },
      { action: "comment.delete", targets: { repo, kind: "minimize", author: "alice", viewer: "octocat" }, unresolved: [] },
      { action: "comment.delete", targets: { repo, kind: "delete", author: "octocat", viewer: "octocat" }, unresolved: [] },
      { action: "comment.delete", targets: { repo, kind: "minimize", author: "octocat" }, unresolved: [] },
      { action: "comment.delete", targets: { repo, kind: "minimize", viewer: "octocat" }, unresolved: [] },
    ]
    for (const sample of samples) {
      const before = evaluate(base, { agentId: "laptop", actions: [sample] }).mode
      const after = evaluate(next, { agentId: "laptop", actions: [sample] }).mode
      const cell = diffCell(base, next, "laptop", sample)
      const matched = diff.filter((c) => changeCovers(c, cell))
      if (before === after) {
        assert.deepStrictEqual(matched, [])
      } else {
        assert.lengthOf(matched, 1)
        assert.strictEqual(matched[0]?.before, before)
        assert.strictEqual(matched[0]?.after, after)
      }
    }
  })

  it("re-checks kind and author while treating viewer as context", () => {
    const signed: ClassifiedAction = {
      action: "comment.delete",
      targets: { repo, pr: 12, kind: "minimize", author: "octocat", viewer: "octocat" },
      unresolved: [],
    }
    // Viewer change alone is context, ignored by recheck.
    assert.isUndefined(
      recheckDifference([signed], [{ ...signed, targets: { ...signed.targets, viewer: "other" } }]),
    )
    // Author change fails recheck.
    assert.include(
      recheckDifference([signed], [{ ...signed, targets: { ...signed.targets, author: "alice" } }]) ?? "",
      "its author was octocat and is now alice",
    )
    // Kind change fails recheck.
    assert.include(
      recheckDifference([signed], [{ ...signed, targets: { ...signed.targets, kind: "delete" } }]) ?? "",
      "its comment action was minimize and is now delete",
    )
  })

  it("scopes exact and anyPr grants to kind and author so a minimize grant never covers permanent delete", () => {
    const base = defaultPolicy(["acme"])
    const ownMin: ClassifiedAction = {
      action: "comment.delete",
      targets: { repo, pr: 12, kind: "minimize", author: "octocat", viewer: "octocat" },
      unresolved: [],
    }
    assert.deepStrictEqual(offeredGrantWidths(base, ownMin), ["exact", "anyPr", "wholeRepo"])
    const scope = Result.getOrThrow(
      grantScopeFor(base, {
        agentId: "laptop",
        action: ownMin,
        limit: { minutes: 60, uses: 10 },
        width: "anyPr",
      }),
    )
    assert.deepStrictEqual(scope.targets, { kind: "minimize", author: "octocat" })
    const grant = { id: "g1", scope, createdAt: 0, used: 0 }
    assert.isTrue(
      grantCovers(base, grant, {
        agentId: "laptop",
        action: { action: "comment.delete", targets: { repo, pr: 99, kind: "minimize", author: "octocat" }, unresolved: [] },
        now: 1,
      }),
    )
    assert.isFalse(
      grantCovers(base, grant, {
        agentId: "laptop",
        action: { action: "comment.delete", targets: { repo, pr: 12, kind: "delete", author: "octocat" }, unresolved: [] },
        now: 1,
      }),
    )
    assert.isFalse(
      grantCovers(base, grant, {
        agentId: "laptop",
        action: { action: "comment.delete", targets: { repo, pr: 12, kind: "minimize", author: "alice" }, unresolved: [] },
        now: 1,
      }),
    )
  })

  it("builds Stop Asking drafts using ~SELF and kind while keeping permanent deletions and other authors on ask", () => {
    const base = defaultPolicy(["acme"])
    const ownMin: ClassifiedAction = {
      action: "comment.delete",
      targets: { repo, pr: 12, kind: "minimize", author: "octocat", viewer: "octocat" },
      unresolved: [],
    }
    const [repoDraft] = stopAskingDrafts(base, "laptop", ownMin, undefined)
    assert.isDefined(repoDraft)
    assert.deepStrictEqual(repoDraft?.rule, {
      action: "comment.delete",
      repo,
      when: { kind: "minimize", author: selfAuthorToken },
      mode: "allow",
    })
    assert.deepStrictEqual(repoDraft?.stillAsks, ["permanentDelete", "otherAuthors"])
  })

  it.effect("gathers intent facts for comment action, own vs third-party author, failed author lookup, id and minimize reason", () =>
    Effect.gen(function* () {
      const base = defaultPolicy(["acme"])
      const restReq = yield* request("DELETE", `https://api.github.com/repos/${repo}/issues/comments/101`)
      const restActions = yield* classify(restReq)
      const restDecision = evaluate(base, { agentId: "laptop", actions: restActions })
      const restFacts = yield* gatherIntentFacts(restDecision.actions, base, undefined, yield* requestFactsContext(restReq))
      assert.deepStrictEqual(restFacts.facts, [
        { key: "comment-delete:kind", label: "Comment action", value: "delete permanently", code: false },
        { key: "comment-delete:author", label: "Comment author", value: "octocat (vaulted account)", code: false },
        { key: "comment-delete:id", label: "Comment id", value: "101", code: true },
      ])

      const minBody = {
        query: 'mutation { minimizeComment(input: {subjectId: "IC_other", classifier: OFF_TOPIC}) { minimizedComment { isMinimized } } }',
      }
      const minReq = yield* request("POST", "https://api.github.com/graphql", { body: minBody })
      const minActions = yield* classify(minReq)
      const minDecision = evaluate(base, { agentId: "laptop", actions: minActions })
      const minFacts = yield* gatherIntentFacts(minDecision.actions, base, minBody, yield* requestFactsContext(minReq))
      assert.deepStrictEqual(minFacts.facts, [
        { key: "comment-delete:kind", label: "Comment action", value: "minimize (reversible)", code: false },
        { key: "comment-delete:author", label: "Comment author", value: "alice", code: true },
        { key: "comment-delete:classifier", label: "Minimize reason", value: "off_topic", code: true },
      ])

      const missingReq = yield* request("DELETE", `https://api.github.com/repos/${repo}/issues/comments/999`)
      const missingActions = yield* classify(missingReq)
      const missingDecision = evaluate(base, { agentId: "laptop", actions: missingActions })
      const missingFacts = yield* gatherIntentFacts(missingDecision.actions, base, undefined, yield* requestFactsContext(missingReq))
      assert.deepStrictEqual(missingFacts.facts, [
        { key: "comment-delete:kind", label: "Comment action", value: "delete permanently", code: false },
        { key: "comment-delete:author", label: "Comment author", value: "could not be looked up", code: false },
        { key: "comment-delete:id", label: "Comment id", value: "999", code: true },
      ])

      // Multi-mutation GraphQL request: preserve every comment.delete action's kind, author, and classifier without overwriting.
      const multiBody = {
        query:
          'mutation { first: deleteIssueComment(input: {id: "IC_other"}) { clientMutationId } second: minimizeComment(input: {subjectId: "IC_own", classifier: OUTDATED}) { minimizedComment { isMinimized } } }',
      }
      const multiReq = yield* request("POST", "https://api.github.com/graphql", { body: multiBody })
      const multiActions = yield* classify(multiReq)
      const multiDecision = evaluate(base, { agentId: "laptop", actions: multiActions })
      const multiFacts = yield* gatherIntentFacts(multiDecision.actions, base, multiBody, yield* requestFactsContext(multiReq))
      assert.deepStrictEqual(multiFacts.facts, [
        { key: "comment-delete:1:kind", label: "Comment 1: Comment action", value: "delete permanently", code: false },
        { key: "comment-delete:1:author", label: "Comment 1: Comment author", value: "alice", code: true },
        { key: "comment-delete:2:kind", label: "Comment 2: Comment action", value: "minimize (reversible)", code: false },
        { key: "comment-delete:2:author", label: "Comment 2: Comment author", value: "octocat (vaulted account)", code: false },
        { key: "comment-delete:2:classifier", label: "Comment 2: Minimize reason", value: "outdated", code: true },
      ])

      // Deduplicated earlier duplicate deletes + later minimizeComment must match classifier by nodeId, never positionally.
      const dedupedBody = {
        query:
          'mutation { a: deleteIssueComment(input: {id: "IC_other"}) { clientMutationId } b: deleteIssueComment(input: {id: "IC_other"}) { clientMutationId } c: minimizeComment(input: {subjectId: "IC_own", classifier: ABUSE}) { minimizedComment { isMinimized } } }',
      }
      const dedupedReq = yield* request("POST", "https://api.github.com/graphql", { body: dedupedBody })
      const dedupedActions = yield* classify(dedupedReq)
      const dedupedDecision = evaluate(base, { agentId: "laptop", actions: dedupedActions })
      const dedupedFacts = yield* gatherIntentFacts(dedupedDecision.actions, base, dedupedBody, yield* requestFactsContext(dedupedReq))
      assert.deepStrictEqual(dedupedFacts.facts, [
        { key: "comment-delete:1:kind", label: "Comment 1: Comment action", value: "delete permanently", code: false },
        { key: "comment-delete:1:author", label: "Comment 1: Comment author", value: "alice", code: true },
        { key: "comment-delete:2:kind", label: "Comment 2: Comment action", value: "minimize (reversible)", code: false },
        { key: "comment-delete:2:author", label: "Comment 2: Comment author", value: "octocat (vaulted account)", code: false },
        { key: "comment-delete:2:classifier", label: "Comment 2: Minimize reason", value: "abuse", code: true },
      ])

      // Conflicting classifiers on two aliased minimizeComment calls targeting the same subjectId must surface in request:unshown, never silently hide ABUSE.
      const conflictBody = {
        query:
          'mutation { a: minimizeComment(input: {subjectId: "IC_own", classifier: OUTDATED}) { minimizedComment { isMinimized } } b: minimizeComment(input: {subjectId: "IC_own", classifier: ABUSE}) { minimizedComment { isMinimized } } }',
      }
      const conflictReq = yield* request("POST", "https://api.github.com/graphql", { body: conflictBody })
      const conflictActions = yield* classify(conflictReq)
      const conflictDecision = evaluate(base, { agentId: "laptop", actions: conflictActions })
      const conflictFacts = yield* gatherIntentFacts(conflictDecision.actions, base, conflictBody, yield* requestFactsContext(conflictReq))
      assert.deepStrictEqual(conflictFacts.facts, [
        { key: "comment-delete:kind", label: "Comment action", value: "minimize (reversible)", code: false },
        { key: "comment-delete:author", label: "Comment author", value: "octocat (vaulted account)", code: false },
        { key: "request:unshown", label: "Not shown here", value: "1. minimizeComment.classifier, 2. minimizeComment.classifier", code: true },
      ])

      // Delete + minimize on the same subjectId stay separate actions; each matches only its own kind in unshownRequest.
      const mixedSameBody = {
        query:
          'mutation { a: deleteIssueComment(input: {id: "IC_own"}) { clientMutationId } b: minimizeComment(input: {subjectId: "IC_own", classifier: SPAM}) { minimizedComment { isMinimized } } }',
      }
      const mixedSameReq = yield* request("POST", "https://api.github.com/graphql", { body: mixedSameBody })
      const mixedSameActions = yield* classify(mixedSameReq)
      const mixedSameDecision = evaluate(base, { agentId: "laptop", actions: mixedSameActions })
      const mixedSameFacts = yield* gatherIntentFacts(mixedSameDecision.actions, base, mixedSameBody, yield* requestFactsContext(mixedSameReq))
      assert.deepStrictEqual(mixedSameFacts.facts, [
        { key: "comment-delete:1:kind", label: "Comment 1: Comment action", value: "delete permanently", code: false },
        { key: "comment-delete:1:author", label: "Comment 1: Comment author", value: "octocat (vaulted account)", code: false },
        { key: "comment-delete:2:kind", label: "Comment 2: Comment action", value: "minimize (reversible)", code: false },
        { key: "comment-delete:2:author", label: "Comment 2: Comment author", value: "octocat (vaulted account)", code: false },
        { key: "comment-delete:2:classifier", label: "Comment 2: Minimize reason", value: "spam", code: true },
      ])

      // Non-string classifier is not emitted and must surface in request:unshown.
      const nonStringBody = {
        query: 'mutation { minimizeComment(input: {subjectId: "IC_own", classifier: 123}) { minimizedComment { isMinimized } } }',
      }
      const nonStringReq = yield* request("POST", "https://api.github.com/graphql", { body: nonStringBody })
      const nonStringActions = yield* classify(nonStringReq)
      const nonStringDecision = evaluate(base, { agentId: "laptop", actions: nonStringActions })
      const nonStringFacts = yield* gatherIntentFacts(nonStringDecision.actions, base, nonStringBody, yield* requestFactsContext(nonStringReq))
      assert.deepStrictEqual(nonStringFacts.facts, [
        { key: "comment-delete:kind", label: "Comment action", value: "minimize (reversible)", code: false },
        { key: "comment-delete:author", label: "Comment author", value: "octocat (vaulted account)", code: false },
        { key: "request:unshown", label: "Not shown here", value: "classifier", code: true },
      ])
    }).pipe(Effect.provide(github)),
  )
})
