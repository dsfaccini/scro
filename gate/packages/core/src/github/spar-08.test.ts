// spar-08 §6 (docs/reviews/spar-08.md): a dispatch ref that is a branch and a tag, and submodule bumps.
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import type { ClassifiedAction } from "./classified-action"
import { classify } from "./classify/index"
import { mainSha, releasedSha, request, resolverData } from "./classify/test-request"
import { factNeedsAttention, gatherIntentFacts } from "./intent-facts"
import type { IntentFact } from "./intent-schema"
import { defaultPolicy } from "./policy"
import { type InMemoryResolverData, Resolver } from "./resolver"
import { gitmodulesPaths } from "./sensitive-paths"

describe("spar-08 §6: a bare dispatch ref that names a branch and a tag", () => {
  const url = "https://api.github.com/repos/acme/web/actions/workflows/deploy.yml/dispatches"
  const withTagMain = Resolver.layerInMemory({
    ...resolverData,
    refs: [...(resolverData.refs ?? []), { repo: "acme/web", ref: "refs/tags/main", sha: releasedSha }],
  })
  const dispatch = (ref: string) =>
    Effect.gen(function* () {
      return yield* classify(yield* request("POST", url, { body: { ref } }))
    }).pipe(Effect.provide(withTagMain))

  it.effect("is denied: GitHub may run the tag's commit, not the branch's the page shows", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(dispatch("main"))
      assert.strictEqual(error.code, "ambiguous-ref")
      assert.include(error.message, "refs/heads/main or refs/tags/main")
    }),
  )

  it.effect("passes when the request names the branch or the tag in full", () =>
    Effect.gen(function* () {
      const [branch] = yield* dispatch("refs/heads/main")
      assert.deepStrictEqual(branch?.targets, { repo: "acme/web", workflow: "deploy.yml", ref: "main", sha: mainSha, defaultBranch: "main" })
      const [tag] = yield* dispatch("refs/tags/main")
      assert.strictEqual(tag?.targets.sha, releasedSha)
      assert.strictEqual(tag?.targets.ref, "refs/tags/main")
    }),
  )
})

describe("spar-08 §6: .gitmodules paths", () => {
  it("reads each submodule's path as git reads its config", () => {
    const text = [
      '[submodule "a"]',
      "\tpath = vendor/a",
      "\turl = https://github.com/octo/a",
      '[submodule "b"]',
      '  PATH = "vendor/b c" ; a comment',
      "path=vendor/d # another",
      'path = "x\\"y"',
      "# path = commented/out",
      "\tpath =",
    ].join("\n")
    assert.deepStrictEqual(gitmodulesPaths(text), ["vendor/a", "vendor/b c", "vendor/d", 'x"y'])
  })
})

describe("spar-08 §6: a submodule bump is a sensitive path", () => {
  const shaA = "a".repeat(40)
  const shaB = "b".repeat(40)
  const policy = defaultPolicy(["octo"])
  const gather = (action: ClassifiedAction, data: InMemoryResolverData) =>
    gatherIntentFacts([{ action, mode: "ask" }], policy).pipe(Effect.provide(Resolver.layerInMemory(data)))
  const sensitive = (facts: ReadonlyArray<IntentFact>) =>
    facts.filter((fact) => fact.key.endsWith(":sensitive-paths"))

  it.effect("on a PR's page, by the head's .gitmodules", () =>
    Effect.gen(function* () {
      const gathered = yield* gather(
        { action: "pr.merge", targets: { repo: "octo/hello", pr: 12, base: "main", headSha: shaA }, unresolved: [] },
        {
          pullRequests: [{ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Bump lib", labels: [] }],
          pullRequestFiles: [
            {
              repo: "octo/hello",
              number: 12,
              headSha: shaA,
              changedFiles: 2,
              additions: 2,
              deletions: 1,
              paths: ["vendor/lib", "src/a.ts"],
              renamed: 0,
              submodules: ["vendor/lib"],
              complete: true,
            },
          ],
        },
      )
      const [fact] = sensitive(gathered.facts)
      assert.strictEqual(fact?.value, "vendor/lib (submodule)")
      assert.isTrue(fact !== undefined && factNeedsAttention(fact))
    }),
  )

  it.effect("on a default-branch push's page, by the tree entry's type", () =>
    Effect.gen(function* () {
      const gathered = yield* gather(
        { action: "git.push", targets: { repo: "octo/hello", branch: "main", defaultBranch: "main", sha: shaB }, unresolved: [] },
        {
          commits: [{ repo: "octo/hello", sha: shaB }],
          comparisons: [
            {
              repo: "octo/hello",
              branch: "main",
              sha: shaB,
              baseSha: shaA,
              status: "ahead",
              aheadBy: 1,
              behindBy: 0,
              commits: [{ sha: shaB, headline: "Bump lib" }],
              paths: ["vendor/lib"],
              submodules: ["vendor/lib"],
              complete: true,
            },
          ],
        },
      )
      assert.deepStrictEqual(
        sensitive(gathered.facts).map((fact) => fact.value),
        ["vendor/lib (submodule)"],
      )
    }),
  )
})
