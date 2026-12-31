import { assert, describe, it } from "@effect/vitest"
import { Effect, type Schema } from "effect"
import { defaultPolicy, evaluate } from "../policy"
import { ChatopsCommands } from "./chatops"
import { schemaErrors } from "./github-schema.fixture"
import { type GraphqlPayload, maxMutationFields } from "./graphql"
import { classify, head, ids, names } from "./graphql-resolver.fixture"

const reason = (payload: GraphqlPayload) =>
  Effect.flip(classify(payload)).pipe(Effect.map((e) => e.reason))

/** A document GitHub would accept: hostile shapes below are valid GraphQL, not parser errors. */
const valid = (query: string) => {
  assert.deepStrictEqual(schemaErrors(query), [], query)
  return query
}

const merge = (directives = "") =>
  `mergePullRequest(input: {pullRequestId: "${ids.pr}", expectedHeadOid: "${head}"}) ${directives} { clientMutationId }`

describe("classifyGraphql", () => {
  describe("operations", () => {
    it.effect("a query is read", () =>
      Effect.gen(function* () {
        const actions = yield* classify({ query: valid("query { viewer { login } }") })
        assert.deepStrictEqual(actions, [{ action: "read", targets: {}, unresolved: [] }])
      }),
    )

    it.effect("a subscription is denied", () =>
      Effect.gen(function* () {
        assert.strictEqual(yield* reason({ query: "subscription { x }" }), "subscription")
      }),
    )

    it.effect("an unknown mutation field is write.other:{fieldName}", () =>
      Effect.gen(function* () {
        const actions = yield* classify({
          query: "mutation { createGitHubThing(input: {}) { clientMutationId } }",
        })
        assert.deepStrictEqual(names(actions), ["write.other:createGitHubThing"])
      }),
    )

    it.effect("a document that does not parse is denied", () =>
      Effect.gen(function* () {
        assert.strictEqual(yield* reason({ query: "mutation { mergePullRequest(" }), "unparseable")
        assert.strictEqual(yield* reason({ query: "" }), "unparseable")
      }),
    )

    it.effect("a document with no operation is denied", () =>
      Effect.gen(function* () {
        assert.strictEqual(yield* reason({ query: "fragment F on Mutation { x }" }), "invalid")
      }),
    )

    it.effect("type definitions in the document are denied", () =>
      Effect.gen(function* () {
        assert.strictEqual(yield* reason({ query: "query { a } type T { a: Int }" }), "invalid")
      }),
    )

    it.effect("a mutation selecting only __typename has no actions, which the evaluator denies", () =>
      Effect.gen(function* () {
        assert.deepStrictEqual(yield* classify({ query: valid("mutation { __typename }") }), [])
      }),
    )
  })

  describe("hostile documents", () => {
    it.effect("an alias does not hide the field name", () =>
      Effect.gen(function* () {
        const query = valid(`mutation { addStar: ${merge()} }`)
        assert.deepStrictEqual(names(yield* classify({ query })), ["pr.merge"])
      }),
    )

    it.effect("a field reached through a fragment spread counts", () =>
      Effect.gen(function* () {
        const query = valid(`mutation M { ...Merge } fragment Merge on Mutation { ${merge()} }`)
        assert.deepStrictEqual(names(yield* classify({ query })), ["pr.merge"])
      }),
    )

    it.effect("fragments nested through inline fragments and spreads count", () =>
      Effect.gen(function* () {
        const query = valid(
          `mutation M { ... { ...A } }
           fragment A on Mutation { ... on Mutation { ...B } }
           fragment B on Mutation { ${merge()} }`,
        )
        assert.deepStrictEqual(names(yield* classify({ query })), ["pr.merge"])
      }),
    )

    it.effect("@skip and @include do not hide a field", () =>
      Effect.gen(function* () {
        const query = valid(
          `mutation M($no: Boolean = false) {
             a: ${merge("@skip(if: true)")}
             ... @include(if: $no) { b: ${merge()} }
             ...F @include(if: false)
           }
           fragment F on Mutation { c: ${merge()} }`,
        )
        assert.deepStrictEqual(names(yield* classify({ query })), ["pr.merge", "pr.merge", "pr.merge"])
      }),
    )

    it.effect("every operation is classified, whatever operationName says", () =>
      Effect.gen(function* () {
        const query = valid(`query Harmless { viewer { login } } mutation Real { ${merge()} }`)
        assert.deepStrictEqual(names(yield* classify({ query, operationName: "Harmless" })), [
          "read",
          "pr.merge",
        ])
        assert.deepStrictEqual(names(yield* classify({ query, operationName: "Nope" })), [
          "read",
          "pr.merge",
        ])
      }),
    )

    it.effect("several operations without operationName are denied", () =>
      Effect.gen(function* () {
        const query = `query A { viewer { login } } mutation B { ${merge()} }`
        assert.strictEqual(yield* reason({ query }), "ambiguous-operation")
        assert.strictEqual(yield* reason({ query, operationName: null }), "ambiguous-operation")
      }),
    )

    it.effect("several anonymous operations are denied", () =>
      Effect.gen(function* () {
        const query = `{ viewer { login } } mutation { ${merge()} }`
        assert.strictEqual(yield* reason({ query, operationName: "x" }), "invalid")
      }),
    )

    it.effect("duplicate input fields, arguments and operation names are denied", () =>
      Effect.gen(function* () {
        for (const query of [
          `mutation { addPullRequestReview(input: {pullRequestId: "${ids.pr}", event: COMMENT, event: APPROVE}) { clientMutationId } }`,
          `mutation { addPullRequestReview(input: {pullRequestId: "${ids.pr}", event: COMMENT}, input: {pullRequestId: "${ids.pr}", event: APPROVE}) { clientMutationId } }`,
          `mutation A { ${merge()} } mutation A { ${merge()} }`,
        ]) {
          assert.strictEqual(yield* reason({ query, operationName: "A" }), "invalid", query)
        }
      }),
    )

    it.effect("unknown, unused and cyclic fragments and undefined variables are denied", () =>
      Effect.gen(function* () {
        for (const query of [
          "mutation { ...Missing }",
          `mutation { ${merge()} } fragment Unused on Mutation { __typename }`,
          "mutation { ...A } fragment A on Mutation { ...B } fragment B on Mutation { ...A }",
          `mutation { mergePullRequest(input: {pullRequestId: $id, expectedHeadOid: "${head}"}) { clientMutationId } }`,
        ]) {
          assert.strictEqual(yield* reason({ query }), "invalid", query)
        }
      }),
    )

    it.effect("a variable carries the dangerous value", () =>
      Effect.gen(function* () {
        const query = valid(
          "mutation R($input: AddPullRequestReviewInput!) { addPullRequestReview(input: $input) { clientMutationId } }",
        )
        const actions = yield* classify({
          query,
          variables: { input: { pullRequestId: ids.pr, event: "APPROVE" } },
        })
        assert.deepStrictEqual(names(actions), ["review.approve"])
      }),
    )

    it.effect("a variable nested in an inline input carries the dangerous value", () =>
      Effect.gen(function* () {
        const query = valid(
          `mutation R($e: PullRequestReviewEvent) { addPullRequestReview(input: {pullRequestId: "${ids.pr}", event: $e}) { clientMutationId } }`,
        )
        assert.deepStrictEqual(names(yield* classify({ query, variables: { e: "APPROVE" } })), [
          "review.approve",
        ])
      }),
    )

    it.effect("a variable's declared default applies when the request omits it", () =>
      Effect.gen(function* () {
        const query = valid(
          `mutation R($e: PullRequestReviewEvent = APPROVE) { addPullRequestReview(input: {pullRequestId: "${ids.pr}", event: $e}) { clientMutationId } }`,
        )
        assert.deepStrictEqual(names(yield* classify({ query })), ["review.approve"])
        assert.deepStrictEqual(names(yield* classify({ query, variables: { e: "COMMENT" } })), [
          "review.comment",
        ])
      }),
    )

    it.effect("variables the document does not declare are ignored", () =>
      Effect.gen(function* () {
        const query = valid(
          `mutation R { addPullRequestReview(input: {pullRequestId: "${ids.pr}", event: COMMENT}) { clientMutationId } }`,
        )
        const actions = yield* classify({ query, variables: { e: "APPROVE", input: { event: "APPROVE" } } })
        assert.deepStrictEqual(names(actions), ["review.comment"])
      }),
    )

    it.effect("an unknown review event gets the strictest reading", () =>
      Effect.gen(function* () {
        const query =
          "mutation R($input: AddPullRequestReviewInput!) { addPullRequestReview(input: $input) { clientMutationId } }"
        for (const event of ["approve", "", 1, null, ["COMMENT"]]) {
          const actions = yield* classify({ query, variables: { input: { pullRequestId: ids.pr, event } } })
          assert.deepStrictEqual(names(actions), ["review.approve"], JSON.stringify(event))
        }
      }),
    )

    it.effect("a single label id where a list is expected still counts", () =>
      Effect.gen(function* () {
        const query = valid(
          `mutation { addLabelsToLabelable(input: {labelableId: "${ids.pr}", labelIds: "${ids.lgtm}"}) { clientMutationId } }`,
        )
        const actions = yield* classify({ query })
        assert.deepStrictEqual(
          actions.map((a) => a.targets.label),
          ["lgtm"],
        )
      }),
    )

    it.effect("an id that does not resolve, or resolves to the wrong type, is unresolved", () =>
      Effect.gen(function* () {
        for (const id of [ids.missing, ids.issue, "12"]) {
          const query = `mutation { closePullRequest(input: {pullRequestId: "${id}"}) { clientMutationId } }`
          const [action] = yield* classify({ query })
          assert.deepStrictEqual(action?.unresolved, ["repo"], id)
        }
        const [action] = yield* classify({
          query: "mutation { closePullRequest(input: {pullRequestId: 12}) { clientMutationId } }",
        })
        assert.deepStrictEqual(action?.unresolved, ["repo"])
      }),
    )

    it.effect("a missing or malformed input is unresolved, not skipped", () =>
      Effect.gen(function* () {
        for (const query of [
          "mutation { closePullRequest { clientMutationId } }",
          "mutation { closePullRequest(input: null) { clientMutationId } }",
          'mutation { closePullRequest(input: "x") { clientMutationId } }',
        ]) {
          const actions = yield* classify({ query })
          assert.deepStrictEqual(names(actions), ["pr.close"], query)
          assert.deepStrictEqual(actions[0]?.unresolved, ["repo"], query)
        }
      }),
    )

    it.effect("nested fragment spreads do not blow up", () =>
      Effect.gen(function* () {
        const depth = 40
        const fragments = Array.from(
          { length: depth },
          (_, i) => `fragment F${i} on Mutation { ...F${i + 1} ...F${i + 1} }`,
        ).join("\n")
        const query = `mutation { ...F0 } ${fragments} fragment F${depth} on Mutation { ${merge()} }`
        assert.deepStrictEqual(names(yield* classify({ query })), ["pr.merge"])
      }),
    )

    it.effect(`more than ${maxMutationFields} mutation fields are denied`, () =>
      Effect.gen(function* () {
        const fields = Array.from({ length: maxMutationFields + 1 }, (_, i) => `f${i}: addStar(input: {starrableId: "x"}) { clientMutationId }`)
        assert.strictEqual(yield* reason({ query: `mutation { ${fields.join(" ")} }` }), "too-many-fields")
      }),
    )
  })

  describe("mapped mutations", () => {
    const one = (query: string, variables?: Schema.JsonObject) =>
      classify({ query: valid(query), ...(variables === undefined ? {} : { variables }) })

    it.effect("submitting a review by review id reads the event and the PR base", () =>
      Effect.gen(function* () {
        const [action] = yield* one(
          `mutation { submitPullRequestReview(input: {pullRequestReviewId: "${ids.review}", event: APPROVE}) { clientMutationId } }`,
        )
        assert.strictEqual(action?.action, "review.approve")
        assert.deepStrictEqual(action?.targets, {
          nodeId: ids.review,
          repo: "acme/web",
          pr: 12,
          base: "dev",
          defaultBranch: "main",
        })
      }),
    )

    it.effect("a review without event is pending; DISMISS is a dismissal", () =>
      Effect.gen(function* () {
        const review = (event: string) =>
          `mutation { addPullRequestReview(input: {pullRequestId: "${ids.pr}"${event}}) { clientMutationId } }`
        assert.deepStrictEqual(names(yield* one(review(""))), ["review.comment"])
        assert.deepStrictEqual(names(yield* one(review(", event: DISMISS"))), ["review.dismiss"])
      }),
    )

    it.effect("labelIds on updatePullRequest replace the set: added and dropped labels by name", () =>
      Effect.gen(function* () {
        const update = (labelIds: string, extra = "") =>
          `mutation { updatePullRequest(input: {pullRequestId: "${ids.pr}", labelIds: ${labelIds}${extra}}) { clientMutationId } }`
        const swapped = yield* one(update(`["${ids.lgtm}"]`))
        assert.deepStrictEqual(
          swapped.map((a) => [a.action, a.targets.label]),
          [
            ["label.add", "lgtm"],
            ["label.remove", "bug"],
          ],
        )
        const cleared = yield* one(update("null", ", state: CLOSED"))
        assert.deepStrictEqual(
          cleared.map((a) => [a.action, a.targets.label]),
          [
            ["label.remove", "bug"],
            ["pr.close", undefined],
          ],
        )
        assert.deepStrictEqual(names(yield* one(update(`["${ids.bug}"]`))), ["pr.edit"])
      }),
    )

    it.effect("labels on updateIssue replace the set; a state change closes or reopens", () =>
      Effect.gen(function* () {
        const actions = yield* one(
          `mutation { updateIssue(input: {id: "${ids.issue}", labelIds: [], stateInput: {value: CLOSED}, title: "t"}) { clientMutationId } }`,
        )
        assert.deepStrictEqual(
          actions.map((a) => [a.action, a.targets.label]),
          [
            ["label.remove", "bug"],
            ["label.remove", "lgtm"],
            ["issue.close", undefined],
            ["issue.edit", undefined],
          ],
        )
      }),
    )

    it.effect("clearing labels removes each current label", () =>
      Effect.gen(function* () {
        const actions = yield* one(
          `mutation { clearLabelsFromLabelable(input: {labelableId: "${ids.issue}"}) { clientMutationId } }`,
        )
        assert.deepStrictEqual(
          actions.map((a) => a.targets.label),
          ["bug", "lgtm"],
        )
      }),
    )

    it.effect("labels given as LabelUpdateInput count, and an unknown label id is unresolved", () =>
      Effect.gen(function* () {
        const added = yield* one(
          `mutation { addLabelsToLabelable(input: {labelableId: "${ids.pr}", labels: [{labelId: "${ids.lgtm}", suggest: true}]}) { clientMutationId } }`,
        )
        assert.deepStrictEqual(
          added.map((a) => a.targets.label),
          ["lgtm"],
        )
        const [unknown] = yield* one(
          `mutation { removeLabelsFromLabelable(input: {labelableId: "${ids.pr}", labelIds: ["LA_nope"]}) { clientMutationId } }`,
        )
        assert.deepStrictEqual(unknown?.unresolved, ["label"])
      }),
    )

    it.effect("applying a pending label suggestion adds that label", () =>
      Effect.gen(function* () {
        const actions = yield* one(
          `mutation { applyPendingIssueSuggestions(input: {issueId: "${ids.issue}", actorId: "${ids.user}", suggestions: [{kind: LABEL, labelId: "${ids.lgtm}"}]}) { clientMutationId } }`,
        )
        assert.deepStrictEqual(
          actions.map((a) => [a.action, a.targets.label]),
          [
            ["issue.edit", undefined],
            ["label.add", "lgtm"],
          ],
        )
      }),
    )

    it.effect("createRef emits git.push or tag.push with the real ref (D20)", () =>
      Effect.gen(function* () {
        const create = (name: string) =>
          `mutation { createRef(input: {repositoryId: "${ids.repo}", name: "${name}", oid: "${head}"}) { clientMutationId } }`
        const [branch] = yield* one(create("refs/heads/main"))
        assert.deepStrictEqual(branch, {
          action: "git.push",
          targets: { nodeId: ids.repo, repo: "acme/web", branch: "main", sha: head, defaultBranch: "main" },
          unresolved: [],
        })
        const [tag] = yield* one(create("refs/tags/v2.0.0"))
        assert.deepStrictEqual([tag?.action, tag?.targets.tag], ["tag.push", "v2.0.0"])
        for (const name of ["main", "refs/pull/1/head", "refs/heads/"]) {
          assert.strictEqual(yield* reason({ query: create(name) }), "invalid-ref", name)
        }
      }),
    )

    it.effect("updateRef and deleteRef read the ref from its node", () =>
      Effect.gen(function* () {
        const [push] = yield* one(
          `mutation { updateRef(input: {refId: "${ids.main}", oid: "${head}", force: true}) { clientMutationId } }`,
        )
        assert.deepStrictEqual([push?.action, push?.targets.branch, push?.targets.defaultBranch, push?.targets.forced], [
          "git.push",
          "main",
          "main",
          true,
        ])
        const [moveTag] = yield* one(
          `mutation { updateRef(input: {refId: "${ids.tag}", oid: "${head}"}) { clientMutationId } }`,
        )
        assert.deepStrictEqual([moveTag?.action, moveTag?.targets.tag], ["tag.push", "v1.0.0"])
        const [del] = yield* one(`mutation { deleteRef(input: {refId: "${ids.feature}"}) { clientMutationId } }`)
        assert.deepStrictEqual([del?.action, del?.targets.branch], ["branch.delete", "feature"])
        const [delTag] = yield* one(`mutation { deleteRef(input: {refId: "${ids.tag}"}) { clientMutationId } }`)
        assert.deepStrictEqual([delTag?.action, delTag?.targets.tag], ["tag.delete", "v1.0.0"])
        const [unknown] = yield* one(`mutation { deleteRef(input: {refId: "${ids.missing}"}) { clientMutationId } }`)
        assert.deepStrictEqual(unknown?.unresolved, ["repo", "branch"])
      }),
    )

    it.effect("updateRefs emits one action per ref; an all-zero afterOid deletes", () =>
      Effect.gen(function* () {
        const actions = yield* one(
          "mutation U($input: UpdateRefsInput!) { updateRefs(input: $input) { clientMutationId } }",
          {
            input: {
              repositoryId: ids.repo,
              refUpdates: [
                { name: "refs/heads/main", afterOid: head, force: true },
                { name: "refs/heads/old", afterOid: "0".repeat(40) },
                { name: "refs/tags/v1", afterOid: head },
              ],
            },
          },
        )
        assert.deepStrictEqual(
          actions.map((a) => [a.action, a.targets.branch ?? a.targets.tag, a.targets.forced]),
          [
            ["git.push", "main", true],
            ["branch.delete", "old", undefined],
            ["tag.push", "v1", undefined],
          ],
        )
      }),
    )

    it.effect("createCommitOnBranch names its branch by repo and name, or by ref id, or both", () =>
      Effect.gen(function* () {
        const commit = (branch: string) =>
          `mutation { createCommitOnBranch(input: {branch: ${branch}, expectedHeadOid: "${head}", message: {headline: "x"}}) { clientMutationId } }`
        const [byName] = yield* one(commit('{repositoryNameWithOwner: "ACME/Web", branchName: "refs/heads/main"}'))
        assert.deepStrictEqual(byName?.targets, { repo: "acme/web", branch: "main", defaultBranch: "main" })
        const [byId] = yield* one(commit(`{id: "${ids.main}"}`))
        assert.deepStrictEqual([byId?.targets.repo, byId?.targets.branch], ["acme/web", "main"])
        const both = yield* one(commit(`{id: "${ids.feature}", repositoryNameWithOwner: "acme/web", branchName: "main"}`))
        assert.deepStrictEqual(
          both.map((a) => a.targets.branch),
          ["feature", "main"],
        )
        for (const branch of [
          '{repositoryNameWithOwner: "acme/web", branchName: "heads/main"}',
          '{repositoryNameWithOwner: "acme/web", branchName: "refs/tags/v1"}',
          `{id: "${ids.tag}"}`,
        ]) {
          assert.strictEqual(yield* reason({ query: commit(branch) }), "invalid-ref", branch)
        }
        const [noRepo] = yield* one(commit('{repositoryNameWithOwner: "not a repo", branchName: "main"}'))
        assert.deepStrictEqual(noRepo?.unresolved, ["repo"])
      }),
    )

    it.effect("spar-03 §3: every ref name field denies names git or GitHub may read as another ref", () =>
      Effect.gen(function* () {
        const reserved = ["HEAD", "@", "-x", "refs/tags/v1", "refs/heads/HEAD", "a..b", "a@{1}", "x.lock", "a b", ""]
        const fields = {
          "createCommitOnBranch.branchName": (n: string) =>
            `mutation { createCommitOnBranch(input: {branch: {repositoryNameWithOwner: "acme/web", branchName: "${n}"}, expectedHeadOid: "${head}", message: {headline: "x"}}) { clientMutationId } }`,
          "mergeBranch.base": (n: string) =>
            `mutation { mergeBranch(input: {repositoryId: "${ids.repo}", base: "${n}", head: "feature"}) { clientMutationId } }`,
          "createPullRequest.baseRefName": (n: string) =>
            `mutation { createPullRequest(input: {repositoryId: "${ids.repo}", baseRefName: "${n}", headRefName: "feature", title: "x"}) { clientMutationId } }`,
          "updatePullRequest.baseRefName": (n: string) =>
            `mutation { updatePullRequest(input: {pullRequestId: "${ids.pr}", baseRefName: "${n}"}) { clientMutationId } }`,
          "createLinkedBranch.name": (n: string) =>
            `mutation { createLinkedBranch(input: {issueId: "${ids.issue}", oid: "${head}", name: "${n}"}) { clientMutationId } }`,
          "createRef.name (branch)": (n: string) =>
            `mutation { createRef(input: {repositoryId: "${ids.repo}", name: "refs/heads/${n}", oid: "${head}"}) { clientMutationId } }`,
          "createRef.name (tag)": (n: string) =>
            `mutation { createRef(input: {repositoryId: "${ids.repo}", name: "refs/tags/${n}", oid: "${head}"}) { clientMutationId } }`,
          "updateRefs.refUpdates.name": (n: string) =>
            `mutation { updateRefs(input: {repositoryId: "${ids.repo}", refUpdates: [{name: "refs/heads/${n}", afterOid: "${head}"}]}) { clientMutationId } }`,
        }
        for (const [field, query] of Object.entries(fields)) {
          for (const name of reserved) {
            assert.strictEqual(yield* reason({ query: query(name) }), "invalid-ref", `${field} ${JSON.stringify(name)}`)
          }
          assert.isAbove((yield* one(query("feature/x"))).length, 0, field)
        }
      }),
    )

    it.effect("spar-05 §6: updateLabel with a new name adds it wherever the old label is", () =>
      Effect.gen(function* () {
        const rename = yield* one(`mutation { updateLabel(input: {id: "${ids.bug}", name: "LGTM"}) { clientMutationId } }`)
        assert.deepStrictEqual(
          rename.map((a) => [a.action, a.targets.label, a.targets.renamedFrom, a.unresolved]),
          [
            ["label.manage", "bug", undefined, []],
            ["label.manage", "LGTM", undefined, []],
            ["label.add", "LGTM", "bug", []],
          ],
        )
        assert.strictEqual(evaluate(defaultPolicy(["acme"]), { agentId: "a", actions: rename }).mode, "ask")
        const recolor = yield* one(`mutation { updateLabel(input: {id: "${ids.bug}", color: "ff0000"}) { clientMutationId } }`)
        assert.deepStrictEqual(names(recolor), ["label.manage"])
        const unknown = yield* one(`mutation { updateLabel(input: {id: "${ids.missing}", name: "lgtm"}) { clientMutationId } }`)
        assert.deepStrictEqual(unknown.at(-1)?.unresolved, ["repo", "renamedFrom"])
      }),
    )

    it.effect("mergeBranch pushes to its base; a retarget reads the qualified base as the branch", () =>
      Effect.gen(function* () {
        const [merged] = yield* one(
          `mutation { mergeBranch(input: {repositoryId: "${ids.repo}", base: "main", head: "feature"}) { clientMutationId } }`,
        )
        assert.deepStrictEqual([merged?.action, merged?.targets.branch], ["git.push", "main"])
        const [retarget] = yield* one(
          `mutation { updatePullRequest(input: {pullRequestId: "${ids.pr}", baseRefName: "refs/heads/main"}) { clientMutationId } }`,
        )
        assert.deepStrictEqual([retarget?.action, retarget?.targets.base], ["pr.retarget", "main"])
      }),
    )

    it.effect("checks, deployments and environment approvals carry their targets", () =>
      Effect.gen(function* () {
        const [check] = yield* one(
          `mutation { createCheckRun(input: {repositoryId: "${ids.repo}", name: "ci/test", headSha: "${head}", conclusion: SUCCESS}) { clientMutationId } }`,
        )
        assert.deepStrictEqual([check?.action, check?.targets.context, check?.targets.sha], [
          "status.set",
          "ci/test",
          head,
        ])
        const [deploy] = yield* one(
          `mutation { createDeployment(input: {repositoryId: "${ids.repo}", refId: "${ids.main}", environment: "production"}) { clientMutationId } }`,
        )
        assert.deepStrictEqual([deploy?.action, deploy?.targets.environment], ["deployment.create", "production"])
        const [approve] = yield* one(
          `mutation { approveDeployments(input: {workflowRunId: "${ids.run}", environmentIds: ["${ids.production}"]}) { clientMutationId } }`,
        )
        assert.deepStrictEqual(approve, {
          action: "environment.approve",
          targets: { nodeId: ids.run, repo: "acme/web", environment: "production" },
          unresolved: [],
        })
      }),
    )

    it.effect("a ruleset on a repo is repo.protection; on an organization, org.admin", () =>
      Effect.gen(function* () {
        const ruleset = (source: string) =>
          `mutation { createRepositoryRuleset(input: {sourceId: "${source}", name: "r", enforcement: ACTIVE, conditions: {}}) { clientMutationId } }`
        assert.deepStrictEqual(names(yield* one(ruleset(ids.repo))), ["repo.protection"])
        assert.deepStrictEqual(names(yield* one(ruleset(ids.org))), ["org.admin"])
      }),
    )

    it.effect("repo creation acts under the owner and repo slug it names", () =>
      Effect.gen(function* () {
        const [action] = yield* one(
          `mutation { createRepository(input: {name: "x", visibility: PUBLIC, ownerId: "${ids.org}"}) { clientMutationId } }`,
        )
        assert.deepStrictEqual(action?.targets, { nodeId: ids.org, owner: "acme", repo: "acme/x" })
        for (const badName of [" proj", "\\u00a0proj", ".", "..", "\\u212Ait-evil"]) {
          const [omitted] = yield* one(
            `mutation { createRepository(input: {name: "${badName}", visibility: PRIVATE, ownerId: "${ids.org}"}) { clientMutationId } }`,
          )
          assert.deepStrictEqual(omitted?.targets, { nodeId: ids.org, owner: "acme" }, badName)
        }
      }),
    )

    it.effect("access grants are locked actions", () =>
      Effect.gen(function* () {
        const actions = yield* one(
          `mutation { updateTeamsRepository(input: {repositoryId: "${ids.repo}", teamIds: ["T_1"], permission: ADMIN}) { clientMutationId } }`,
        )
        assert.deepStrictEqual(names(actions), ["access.invite"])
        assert.strictEqual(evaluate(defaultPolicy(["acme"]), { agentId: "a", actions }).mode, "deny")
      }),
    )
  })

  describe("chatops (D25, D68)", () => {
    const comment = () =>
      valid(`mutation C($body: String!) { addComment(input: {subjectId: "${ids.pr}", body: $body}) { clientMutationId } }`)

    it.effect("a bot command in a comment adds the action it triggers", () =>
      Effect.gen(function* () {
        const actions = yield* classify({ query: comment(), variables: { body: "Thanks!\n  BORS r+" } })
        assert.deepStrictEqual(names(actions), ["comment.create", "pr.merge"])
        assert.deepStrictEqual(actions[1]?.targets, {
          nodeId: ids.pr,
          repo: "acme/web",
          pr: 12,
          command: "bors r+",
          base: "dev",
          headSha: head,
          defaultBranch: "main",
        })
      }),
    )

    it.effect("spar-03 §2: a command mid-line or in a quoted line triggers", () =>
      Effect.gen(function* () {
        for (const body of ["ok, /deploy now", "> /deploy production"]) {
          const actions = yield* classify({ query: comment(), variables: { body } })
          assert.deepStrictEqual(names(actions), ["comment.create", "deployment.create"], body)
        }
      }),
    )

    it.effect("a format character in front of the command does not hide it", () =>
      Effect.gen(function* () {
        const actions = yield* classify({ query: comment(), variables: { body: "\u200b/deploy production" } })
        assert.deepStrictEqual(names(actions), ["comment.create", "deployment.create"])
      }),
    )

    it.effect("review bodies and inline review comments count", () =>
      Effect.gen(function* () {
        const actions = yield* classify({
          query: valid(
            "mutation R($input: AddPullRequestReviewInput!) { addPullRequestReview(input: $input) { clientMutationId } }",
          ),
          variables: {
            input: {
              pullRequestId: ids.pr,
              event: "COMMENT",
              body: "ok",
              threads: [{ path: "a.ts", line: 1, body: "@dependabot merge" }],
            },
          },
        })
        assert.deepStrictEqual(names(actions), ["review.comment", "pr.merge", "bot.invoke"])
      }),
    )

    it.effect("persona-02 §1: each action a bot performs carries every posted text that holds its command", () =>
      Effect.gen(function* () {
        const actions = yield* classify({
          query: valid(
            "mutation R($input: AddPullRequestReviewInput!) { addPullRequestReview(input: $input) { clientMutationId } }",
          ),
          variables: {
            input: {
              pullRequestId: ids.pr,
              event: "COMMENT",
              body: "@claude look at the threads",
              threads: [
                { path: "a.ts", line: 1, body: "@claude fix this" },
                { path: "b.ts", line: 2, body: "@dependabot merge" },
              ],
            },
          },
        })
        assert.deepStrictEqual(
          actions.map((a) => [a.action, a.targets.bot ?? a.targets.command, a.botTexts]),
          [
            ["review.comment", undefined, undefined],
            [
              "bot.invoke",
              "@claude",
              [
                { where: "review body", text: "@claude look at the threads" },
                { where: "review comment 1", text: "@claude fix this" },
              ],
            ],
            ["pr.merge", "@dependabot merge", [{ where: "review comment 2", text: "@dependabot merge" }]],
            ["bot.invoke", "@dependabot", [{ where: "review comment 2", text: "@dependabot merge" }]],
          ],
        )
      }),
    )

    it.effect("the policy's commands replace the defaults", () =>
      Effect.gen(function* () {
        const actions = yield* classify({ query: comment(), variables: { body: "/ship it" } }).pipe(
          Effect.provideService(ChatopsCommands, [{ command: "/ship", action: "release.publish" }]),
        )
        assert.deepStrictEqual(names(actions), ["comment.create", "release.publish"])
      }),
    )

    it.effect("C187: /gemini matches as a whole word, and a policy's word command does too", () =>
      Effect.gen(function* () {
        const link = yield* classify({ query: comment(), variables: { body: "See https://ai.google.dev/gemini-api/docs/models" } })
        assert.deepStrictEqual(names(link), ["comment.create"])
        const review = yield* classify({ query: comment(), variables: { body: "Run `/gemini review` on the PR" } })
        assert.deepStrictEqual(names(review), ["comment.create", "bot.invoke"])
        const ship = [{ command: "/ship", action: "release.publish", match: "word" }] as const
        const glued = yield* classify({ query: comment(), variables: { body: "see /shipping" } }).pipe(
          Effect.provideService(ChatopsCommands, ship),
        )
        assert.deepStrictEqual(names(glued), ["comment.create"])
      }),
    )

    it.effect("C-chatops-word-repos: /deploy wordRepos applies only to listed repos in GraphQL comments", () =>
      Effect.gen(function* () {
        const scoped = [{ command: "/deploy", action: "deployment.create", wordRepos: ["acme/web"] }] as const
        const otherScoped = [{ command: "/deploy", action: "deployment.create", wordRepos: ["acme/other"] }] as const
        for (const body of [
          "See gate/docs/deploy/vm.md",
          "See https://vercel.com/docs/deployments",
          "Run `/deploy` to ship",
        ]) {
          const allowed = yield* classify({ query: comment(), variables: { body } }).pipe(
            Effect.provideService(ChatopsCommands, scoped),
          )
          assert.deepStrictEqual(names(allowed), ["comment.create"], body)
          const asked = yield* classify({ query: comment(), variables: { body } }).pipe(
            Effect.provideService(ChatopsCommands, otherScoped),
          )
          assert.deepStrictEqual(names(asked), ["comment.create", "deployment.create"], body)
        }
        const standalone = yield* classify({ query: comment(), variables: { body: "/deploy" } }).pipe(
          Effect.provideService(ChatopsCommands, scoped),
        )
        assert.deepStrictEqual(names(standalone), ["comment.create", "deployment.create"])
      }),
    )

    it.effect("C445: an anywhere command only inside a longer word still asks, and names that word", () =>
      Effect.gen(function* () {
        const path = yield* classify({ query: comment(), variables: { body: "See gate/docs/deploy/vm.md" } })
        assert.deepStrictEqual(
          path.map((a) => [a.action, a.longerWord]),
          [
            ["comment.create", undefined],
            ["deployment.create", "gate/docs/deploy/vm"],
          ],
        )
        const both = yield* classify({ query: comment(), variables: { body: "See gate/docs/deploy/vm.md, then /deploy" } })
        assert.deepStrictEqual(
          both.map((a) => [a.action, a.longerWord]),
          [
            ["comment.create", undefined],
            ["deployment.create", undefined],
          ],
        )
      }),
    )

    it.effect("C445: a command on its own in any posted text names no longer word", () =>
      Effect.gen(function* () {
        const review = (threadBody: string) =>
          classify({
            query: valid(
              "mutation R($input: AddPullRequestReviewInput!) { addPullRequestReview(input: $input) { clientMutationId } }",
            ),
            variables: {
              input: { pullRequestId: ids.pr, event: "COMMENT", body: "per docs/deploy/vm.md", threads: [{ path: "a.ts", line: 1, body: threadBody }] },
            },
          })
        const alone = yield* review("/deploy")
        assert.deepStrictEqual(alone.map((a) => [a.action, a.longerWord]), [["review.comment", undefined], ["deployment.create", undefined]])
        const glued = yield* review("see x/deploy")
        assert.deepStrictEqual(glued.map((a) => [a.action, a.longerWord]), [["review.comment", undefined], ["deployment.create", "docs/deploy/vm"]])
      }),
    )
  })

  describe("spar-07 H5: bots and AI agents", () => {
    const copilotBot = "BOT_kgDOC9w8XQ"
    /** Each bot.invoke's bot and what the request tells it (persona-03 §4). */
    const commandsOf = (
      actions: ReadonlyArray<{ readonly action: string; readonly targets: { readonly bot?: string; readonly command?: string } }>,
    ) => actions.flatMap((a) => (a.action === "bot.invoke" ? [[a.targets.bot, a.targets.command]] : []))

    it.effect("a comment that mentions an AI agent makes it act on the PR", () =>
      Effect.gen(function* () {
        const actions = yield* classify({
          query: valid("mutation($body: String!) { addComment(input: {subjectId: \"" + ids.pr + "\", body: $body}) { clientMutationId } }"),
          variables: { body: "@Copilot please fix the failing test" },
        })
        assert.deepStrictEqual(names(actions), ["comment.create", "bot.invoke"])
        assert.deepStrictEqual(actions[1]?.targets, { nodeId: ids.pr, repo: "acme/web", pr: 12, bot: "@copilot" })
      }),
    )

    it.effect("assigning a bot by id, new or legacy, makes it act; a user by id does not", () =>
      Effect.gen(function* () {
        const legacyBot = "MDM6Qm90MQ==" // "03:Bot1"
        const legacyUser = "MDQ6VXNlcjE=" // "04:User1"
        const actions = yield* classify({
          query: valid(
            "mutation($input: AddAssigneesToAssignableInput!) { addAssigneesToAssignable(input: $input) { clientMutationId } }",
          ),
          variables: { input: { assignableId: ids.issue, assigneeIds: [ids.user, copilotBot, legacyUser, legacyBot] } },
        })
        assert.deepStrictEqual(names(actions), ["issue.edit", "bot.invoke", "bot.invoke"])
        assert.deepStrictEqual(commandsOf(actions), [
          [copilotBot, "assign"],
          [legacyBot, "assign"],
        ])
        assert.deepStrictEqual(actions[1]?.targets.repo, "acme/web")
      }),
    )

    it.effect("assigning Copilot by login or to the coding agent makes it act", () =>
      Effect.gen(function* () {
        const byLogin = yield* classify({
          query: valid(
            "mutation($input: ReplaceActorsForAssignableInput!) { replaceActorsForAssignable(input: $input) { clientMutationId } }",
          ),
          variables: { input: { assignableId: ids.issue, actorLogins: ["octocat", "Copilot"] } },
        })
        assert.deepStrictEqual(commandsOf(byLogin), [["@copilot", "assign"]])
        const agent = yield* classify({
          query: valid("mutation($input: UpdateIssueInput!) { updateIssue(input: $input) { clientMutationId } }"),
          variables: { input: { id: ids.issue, agentAssignment: { customInstructions: "be quick" } } },
        })
        // Custom instructions are free text, which a rule for the command "assign" must not cover.
        assert.deepStrictEqual(commandsOf(agent), [["@copilot", undefined]])
        const created = yield* classify({
          query: valid("mutation($input: CreateIssueInput!) { createIssue(input: $input) { clientMutationId } }"),
          variables: { input: { repositoryId: ids.repo, title: "Fix CI", body: "@claude take this", assigneeIds: [copilotBot] } },
        })
        assert.deepStrictEqual(names(created), ["issue.create", "bot.invoke", "bot.invoke"])
        assert.deepStrictEqual(commandsOf(created), [
          [copilotBot, "assign"],
          ["@claude", "take this"],
        ])
        // persona-02 §1: the assigned bot reads the new issue's title and body; the mention, the body.
        assert.deepStrictEqual(created.slice(1).map((a) => a.botTexts), [
          [{ where: "issue title and body", text: "Fix CI\n\n@claude take this" }],
          [{ where: "issue body", text: "@claude take this" }],
        ])
        // An assignment that sets no text leaves the approval page to look the issue up.
        assert.deepStrictEqual(byLogin.slice(1).map((a) => a.botTexts), [undefined])
      }),
    )

    it.effect("asking a bot for a review makes it act; asking a person does not", () =>
      Effect.gen(function* () {
        const byLogin = yield* classify({
          query: valid(
            "mutation($input: RequestReviewsByLoginInput!) { requestReviewsByLogin(input: $input) { clientMutationId } }",
          ),
          variables: { input: { pullRequestId: ids.pr, userLogins: ["octocat"], botLogins: ["copilot-pull-request-reviewer"] } },
        })
        assert.deepStrictEqual(names(byLogin), ["pr.edit", "bot.invoke"])
        assert.deepStrictEqual(commandsOf(byLogin), [["@copilot", "review request"]])
        const byId = yield* classify({
          query: valid("mutation($input: RequestReviewsInput!) { requestReviews(input: $input) { clientMutationId } }"),
          variables: { input: { pullRequestId: ids.pr, userIds: [ids.user], botIds: [copilotBot] } },
        })
        assert.deepStrictEqual(commandsOf(byId), [[copilotBot, "review request"]])
        const person = yield* classify({
          query: valid("mutation($input: RequestReviewsInput!) { requestReviews(input: $input) { clientMutationId } }"),
          variables: { input: { pullRequestId: ids.pr, userIds: [ids.user] } },
        })
        assert.deepStrictEqual(names(person), ["pr.edit"])
      }),
    )

    it.effect("an account the policy's chatops list names counts, however the person spells it", () =>
      Effect.gen(function* () {
        const actions = yield* classify({
          query: valid(
            "mutation($input: ReplaceActorsForAssignableInput!) { replaceActorsForAssignable(input: $input) { clientMutationId } }",
          ),
          variables: { input: { assignableId: ids.pr, actorLogins: ["Kodiak-Bot"] } },
        }).pipe(Effect.provideService(ChatopsCommands, [{ command: "@kodiak", action: "pr.merge" }]))
        assert.deepStrictEqual(names(actions), ["pr.edit", "pr.merge"])
        assert.deepStrictEqual(actions[1]?.targets.command, "assign Kodiak-Bot")
        assert.deepStrictEqual(actions[1]?.targets.headSha, head)
      }),
    )
  })

  describe("with the default policy", () => {
    const decide = (query: string, variables?: Record<string, string>) =>
      classify({ query, ...(variables === undefined ? {} : { variables }) }).pipe(
        Effect.map((actions) => evaluate(defaultPolicy(["acme"]), { agentId: "a", actions }).mode),
      )

    it.effect("adding a gate label asks; adding another label is allowed", () =>
      Effect.gen(function* () {
        const add = (label: string) =>
          `mutation { addLabelsToLabelable(input: {labelableId: "${ids.pr}", labelIds: ["${label}"]}) { clientMutationId } }`
        assert.strictEqual(yield* decide(add(ids.lgtm)), "ask")
        assert.strictEqual(yield* decide(add(ids.bug)), "allow")
      }),
    )

    it.effect("a commit to the default branch asks; to a feature branch it is allowed", () =>
      Effect.gen(function* () {
        const commit = (branch: string) =>
          `mutation { createCommitOnBranch(input: {branch: {repositoryNameWithOwner: "acme/web", branchName: "${branch}"}, expectedHeadOid: "${head}", message: {headline: "x"}}) { clientMutationId } }`
        assert.strictEqual(yield* decide(commit("main")), "ask")
        assert.strictEqual(yield* decide(commit("feature")), "allow")
      }),
    )

    it.effect("a document hiding a merge behind a harmless query and an alias asks", () =>
      Effect.gen(function* () {
        const query = `query Q { viewer { login } } mutation M { star: ${merge()} }`
        assert.strictEqual(
          yield* classify({ query, operationName: "Q" }).pipe(
            Effect.map((actions) => evaluate(defaultPolicy(["acme"]), { agentId: "a", actions }).mode),
          ),
          "ask",
        )
      }),
    )

    it.effect("an unresolved id denies", () =>
      Effect.gen(function* () {
        assert.strictEqual(
          yield* decide(`mutation { closePullRequest(input: {pullRequestId: "${ids.missing}"}) { clientMutationId } }`),
          "deny",
        )
      }),
    )

    it.effect("a linked branch with no name has no branch, so branch rules deny it", () =>
      Effect.gen(function* () {
        assert.strictEqual(
          yield* decide(
            `mutation { createLinkedBranch(input: {issueId: "${ids.issue}", oid: "${head}"}) { clientMutationId } }`,
          ),
          "deny",
        )
      }),
    )
  })
})
