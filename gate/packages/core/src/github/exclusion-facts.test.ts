import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import type { ClassifiedAction, Targets } from "./classified-action"
import { askFacts } from "./exclusion-facts"
import { defaultPolicy, evaluate } from "./policy"
import { type InMemoryResolverData, inMemoryResolver, Resolver } from "./resolver"

const shaA = "a".repeat(40)
const shaB = "b".repeat(40)
const policy = defaultPolicy(["octo"])

const push = (targets: Targets = {}): ClassifiedAction => ({
  action: "git.push",
  targets: { repo: "octo/hello", branch: "main", defaultBranch: "main", sha: shaB, ...targets },
  unresolved: [],
})
const merge: ClassifiedAction = {
  action: "pr.merge",
  targets: { repo: "octo/hello", pr: 12, base: "main", defaultBranch: "main", headSha: shaA },
  unresolved: [],
}
const comparison = (behindBy: number, paths: ReadonlyArray<string>) => ({
  repo: "octo/hello",
  branch: "main",
  sha: shaB,
  baseSha: shaA,
  status: behindBy > 0 ? ("diverged" as const) : ("ahead" as const),
  aheadBy: 1,
  behindBy,
  commits: [],
  paths,
  complete: true,
})
const files = (paths: ReadonlyArray<string>, headSha = shaA) => ({
  repo: "octo/hello",
  number: 12,
  headSha,
  changedFiles: paths.length,
  additions: 1,
  deletions: 0,
  paths,
  renamed: 0,
  complete: true,
})

const factsOf = (action: ClassifiedAction, github: InMemoryResolverData) =>
  askFacts(evaluate(policy, { agentId: "laptop", actions: [action] })).pipe(
    Effect.map(([first]) => first?.targets),
    Effect.provide(Layer.succeed(Resolver, inMemoryResolver(github))),
  )

describe("approval-options §6.5: the facts an ask's exclusions name", () => {
  it.effect("a push: forced when moving the branch drops commits, sensitive when it changes a sensitive path", () =>
    Effect.gen(function* () {
      const plain = yield* factsOf(push(), { comparisons: [comparison(0, ["src/a.ts"])] })
      assert.strictEqual(plain?.forced, false)
      assert.strictEqual(plain?.sensitive, false)
      const forced = yield* factsOf(push(), { comparisons: [comparison(2, [".github/workflows/ci.yml"])] })
      assert.strictEqual(forced?.forced, true)
      assert.strictEqual(forced?.sensitive, true)
    }),
  )

  it.effect("a fact the request told stays; a lookup that fails leaves the fact unknown", () =>
    Effect.gen(function* () {
      const told = yield* factsOf(push({ forced: false }), { comparisons: [comparison(2, [])] })
      assert.strictEqual(told?.forced, false)
      const unknown = yield* factsOf(push(), {})
      assert.isUndefined(unknown?.forced)
      assert.isUndefined(unknown?.sensitive)
    }),
  )

  it.effect("a merge: the head's repo, and sensitive only from the files at the pinned head", () =>
    Effect.gen(function* () {
      const autoMerges = [{ repo: "octo/hello", number: 12, state: "open" as const, autoMerge: false, headRepo: "ada/hello", headBranch: "fix" }]
      const fromFork = yield* factsOf(merge, { autoMerges, pullRequestFiles: [files(["src/a.ts"])] })
      assert.strictEqual(fromFork?.headRepo, "ada/hello")
      assert.strictEqual(fromFork?.sensitive, false)
      const moved = yield* factsOf(merge, { autoMerges, pullRequestFiles: [files(["src/a.ts"], shaB)] })
      assert.isUndefined(moved?.sensitive)
    }),
  )

  it.effect("an action the policy allows needs no lookup", () =>
    Effect.gen(function* () {
      const feature = yield* factsOf(push({ branch: "feature" }), { comparisons: [{ ...comparison(2, []), branch: "feature" }] })
      assert.isUndefined(feature?.forced)
    }),
  )
})
