import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import type { ClassifiedAction } from "./classified-action"
import { classify } from "./classify/index"
import type { JsonValue } from "./classify/json"
import { request, resolverData } from "./classify/test-request"
import { defaultPolicy, evaluate, type Policy, type Rule } from "./policy"
import { Resolver } from "./resolver"

const repo = "acme/web"
const github = Resolver.layerInMemory({
  ...resolverData,
  reviews: [
    { repo, number: 12, id: 501, author: "coderabbitai[bot]" },
    { repo, number: 12, id: 502, author: "ada" },
    { repo, number: 12, id: 503, author: "octocat" },
  ],
  nodes: [
    ...(resolverData.nodes ?? []),
    { id: "PRR_bot", type: "PullRequestReview", repo, number: 12, author: "coderabbitai[bot]" },
  ],
})

const classified = (method: string, url: string, body?: JsonValue) =>
  Effect.gen(function* () {
    return yield* classify(yield* request(method, url, body === undefined ? {} : { body }))
  }).pipe(Effect.provide(github))

const dismissal = (id: number) =>
  classified("PUT", `https://api.github.com/repos/${repo}/pulls/12/reviews/${id}/dismissals`, { message: "stale", event: "DISMISS" })

const withRules = (...rules: ReadonlyArray<Rule>): Policy => {
  const base = defaultPolicy(["acme"])
  return { ...base, rules: [...base.rules, ...rules] }
}
const modeOf = (policy: Policy, actions: ReadonlyArray<ClassifiedAction>) => evaluate(policy, { agentId: "laptop", actions }).mode

describe("C231: a review dismissal names its review's author", () => {
  it.effect("REST reads the author by the review's id, GraphQL from the review's node", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* dismissal(501), [
        { action: "review.dismiss", targets: { repo, pr: 12, author: "coderabbitai[bot]", viewer: "octocat" }, unresolved: [] },
      ])
      const graphql = yield* classified("POST", "https://api.github.com/graphql", {
        query: 'mutation { dismissPullRequestReview(input: {pullRequestReviewId: "PRR_bot", message: "stale"}) { clientMutationId } }',
      })
      assert.strictEqual(graphql[0]?.targets.author, "coderabbitai[bot]")
      assert.isUndefined((yield* dismissal(599))[0]?.targets.author)
    }),
  )

  it.effect("~BOT allows dismissing a bot's review while a person's still asks; a login pattern matches ignoring case", () =>
    Effect.gen(function* () {
      const bots = withRules({ action: "review.dismiss", repo: "*", when: { author: "~BOT" }, mode: "allow" })
      assert.strictEqual(modeOf(bots, yield* dismissal(501)), "allow")
      assert.strictEqual(modeOf(bots, yield* dismissal(502)), "ask")
      const ada = withRules({ action: "review.dismiss", repo, when: { author: "ADA*" }, mode: "deny" })
      assert.strictEqual(modeOf(ada, yield* dismissal(502)), "deny")
      assert.strictEqual(modeOf(ada, yield* dismissal(501)), "ask")
    }),
  )

  it.effect("an author scro could not read denies under a rule that names one, and changes nothing elsewhere", () =>
    Effect.gen(function* () {
      const unknown = yield* dismissal(599)
      assert.strictEqual(modeOf(withRules({ action: "review.dismiss", repo: "*", when: { author: "~BOT" }, mode: "allow" }), unknown), "deny")
      assert.strictEqual(modeOf(defaultPolicy(["acme"]), unknown), "ask")
    }),
  )

  it.effect("~SELF matches the vaulted account on review.dismiss and fails closed when viewer lookup fails", () =>
    Effect.gen(function* () {
      const selfRule = withRules({ action: "review.dismiss", repo, when: { author: "~SELF" }, mode: "allow" })
      assert.strictEqual(modeOf(selfRule, yield* dismissal(503)), "allow")
      assert.strictEqual(modeOf(selfRule, yield* dismissal(502)), "ask")
      const { viewer: _omitted, ...noViewerData } = resolverData
      const noViewer = Resolver.layerInMemory({
        ...noViewerData,
        reviews: [{ repo, number: 12, id: 503, author: "octocat" }],
      })
      const withoutViewer = yield* Effect.gen(function* () {
        return yield* classify(
          yield* request("PUT", `https://api.github.com/repos/${repo}/pulls/12/reviews/503/dismissals`, {
            body: { message: "stale", event: "DISMISS" },
          }),
        )
      }).pipe(Effect.provide(noViewer))
      const decision = evaluate(selfRule, { agentId: "laptop", actions: withoutViewer })
      assert.strictEqual(decision.mode, "deny")
      assert.deepStrictEqual(decision.actions[0]?.because, {
        _tag: "Indeterminate",
        rule: selfRule.rules.length - 1,
        key: "viewer",
      })
    }),
  )
})
