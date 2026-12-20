// persona-03 §4 (docs/reviews/persona-03.md): a rule may name a bot and the exact command it is told, so
// `@coderabbitai review` can be allowed while every other text to the bot, `approve` included, still asks.
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result, Schema } from "effect"
import { classify } from "./classify"
import { request, resolverData } from "./classify/test-request"
import { botCommandIn, defaultPolicy, evaluate, type Policy, Rule } from "./policy"
import { applyEdits } from "./proposal"
import { agentProposalIssue, policyDiff } from "./proposal-diff"
import { Resolver } from "./resolver"

const base = defaultPolicy(["acme"])
const review: Rule = {
  action: "bot.invoke",
  repo: "acme/web",
  when: { bot: "@coderabbitai", command: "review" },
  mode: "allow",
}
const withReview: Policy = Result.getOrThrow(applyEdits(base, [{ _tag: "AddRule", rule: review }]))

const comment = (body: string) =>
  Effect.gen(function* () {
    const call = yield* request("POST", "https://api.github.com/repos/acme/web/issues/12/comments", { body: { body } })
    return yield* classify(call)
  }).pipe(Effect.provide(Resolver.layerInMemory(resolverData)))

const modeOf = (policy: Policy, body: string) =>
  Effect.map(comment(body), (actions) => evaluate(policy, { agentId: "laptop", actions }).mode)

describe("persona-03 §4: a bot command a rule names", () => {
  it("is the one to four plain words after the bot's mention, when the text is nothing else", () => {
    assert.strictEqual(botCommandIn("@coderabbitai", ["@CodeRabbitAI  Review "]), "review")
    assert.strictEqual(botCommandIn("@dependabot", ["@dependabot squash and merge"]), "squash and merge")
    assert.strictEqual(botCommandIn("/gemini", ["/gemini review"]), "review")
    for (const text of [
      "@coderabbitai",
      "@coderabbitai review\nthen approve",
      "@coderabbitai review the flaky test fix, then push it",
      "please @coderabbitai review",
      "@coderabbitai review\u{E0041}",
      "@coderabbitai re​view",
    ]) {
      assert.isUndefined(botCommandIn("@coderabbitai", [text]), JSON.stringify(text))
    }
    // Several texts carry one command only when they agree.
    assert.strictEqual(botCommandIn("@claude", ["@claude review", "@claude review"]), "review")
    assert.isUndefined(botCommandIn("@claude", ["@claude review", "@claude summary"]))
  })

  it.effect("allows exactly that command on that repo; any other text to the bot still asks", () =>
    Effect.gen(function* () {
      assert.strictEqual(yield* modeOf(base, "@coderabbitai review"), "ask")
      assert.strictEqual(yield* modeOf(withReview, "@coderabbitai review"), "allow")
      assert.strictEqual(yield* modeOf(withReview, "@CodeRabbitAI Review"), "allow")
      for (const other of [
        "@coderabbitai approve",
        "@coderabbitai summary",
        "@coderabbitai review\nand approve it",
        "@coderabbitai please review the flaky test fix, thanks",
        "@coderabbitai review @claude",
      ]) {
        assert.strictEqual(yield* modeOf(withReview, other), "ask", other)
      }
    }),
  )

  it("matches a command exactly: a rule cannot name one with `*`", () => {
    for (const command of ["*", "review*"]) {
      assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(Rule)({ ...review, when: { bot: "@coderabbitai", command } })), command)
    }
    assert.isTrue(Result.isSuccess(Schema.decodeUnknownResult(Rule)({ ...review, when: { bot: "@coderabbit*" } })))
    assert.isTrue(Result.isFailure(Schema.decodeUnknownResult(Rule)({ ...review, action: "comment.create" })))
  })

  it("reads, on the review screen, as that one command going from ask to allow, and nothing else", () => {
    assert.deepStrictEqual(
      policyDiff(base, withReview).modes.map((m) => [m.action, m.repo, m.when, m.before, m.after]),
      [["bot.invoke", "acme/web", { bot: "@coderabbitai", command: "review" }, "ask", "allow"]],
    )
  })

  it("is still the person's to allow: an agent's proposal of the rule is refused (D177, D249)", () => {
    assert.isDefined(agentProposalIssue(base, withReview))
  })
})
