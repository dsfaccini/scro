import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { retryNextStep } from "./agent-words"
import type { ClassifiedAction } from "./classified-action"
import { requestFactsContext } from "./classify"
import type { JsonValue } from "./classify/json"
import { request as makeRequest } from "./classify/test-request"
import { factNeedsAttention, gatherIntentFacts, hostsIn, inlinePatchLines, longerWordCommands, patchText } from "./intent-facts"
import { buildIntent, intentSummary, intentTitle } from "./intent-schema"
import type { Mode } from "../mode"
import { defaultPolicy } from "./policy"
import { renderBounds } from "../render-model"
import { type InMemoryResolverData, inMemoryResolver, Resolver, ResolverError } from "./resolver"

const shaA = "a".repeat(40)
const shaB = "b".repeat(40)
const shaC = "c".repeat(40)

const merge = (headSha = shaA): ClassifiedAction => ({
  action: "pr.merge",
  targets: { repo: "octo/hello", pr: 12, base: "main", headSha },
  unresolved: [],
})

const push = (branch: string, sha?: string): ClassifiedAction => ({
  action: "git.push",
  targets: { repo: "octo/hello", branch, defaultBranch: "main", ...(sha === undefined ? {} : { sha }) },
  unresolved: [],
})

const github: InMemoryResolverData = {
  pullRequests: [{ repo: "octo/hello", number: 12, base: "main", headSha: shaA, title: "Fix typo", labels: [] }],
  pullRequestFiles: [
    {
      repo: "octo/hello",
      number: 12,
      headSha: shaA,
      changedFiles: 140,
      additions: 340,
      deletions: 25,
      paths: ["src/a.ts", ".github/workflows/ci.yml", "bun.lock", "docs/guide.md"],
      renamed: 1,
      complete: false,
    },
  ],
  checks: [
    {
      repo: "octo/hello",
      sha: shaA,
      state: "failure",
      counts: [
        { state: "success", count: 9 },
        { state: "failure", count: 1 },
        { state: "in_progress", count: 2 },
      ],
    },
    { repo: "octo/hello", sha: shaB, state: "none", counts: [] },
  ],
  commits: [{ repo: "octo/hello", sha: shaB }],
  comparisons: [
    {
      repo: "octo/hello",
      branch: "main",
      sha: shaB,
      baseSha: shaC,
      status: "diverged",
      aheadBy: 3,
      behindBy: 1,
      commits: [
        { sha: shaB, headline: "Bump deps" },
        { sha: shaA, headline: "Fix typo" },
      ],
      paths: ["package.json", "src/a.ts"],
      complete: true,
    },
  ],
}

/** `github` with the default branch in place; without it the repo is empty to scro. */
const withMain: InMemoryResolverData = {
  ...github,
  defaultBranches: [{ repo: "octo/hello", branch: "main" }],
  refs: [{ repo: "octo/hello", ref: "refs/heads/main", sha: shaC }],
}

/** What a deny says first about a repo whose default branch does not exist yet. */
const createMain =
  "The repo has no main branch yet, and the first branch pushed to an empty repo becomes its default branch, so push no other branch first.\n" +
  'Create main with one commit through the contents API (gh api -X PUT repos/octo/hello/contents/.gitkeep -f message="Initial commit" -f content="Cg==").'

const policy = defaultPolicy(["octo"])

const gather = (actions: ReadonlyArray<ClassifiedAction>, mode: Mode = "ask", data = github) =>
  gatherIntentFacts(actions.map((action) => ({ action, mode })), policy).pipe(Effect.provide(Resolver.layerInMemory(data)))

const factsOf = (gathered: { readonly facts: ReadonlyArray<{ readonly label: string; readonly value: string }> }) =>
  gathered.facts.map((f) => [f.label, f.value])

describe("PR facts for a merge or an approval", () => {
  it.effect("show files, lines, the sensitive paths with what was not checked, and CI at the pinned head", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([merge()])
      assert.deepStrictEqual(factsOf(gathered).slice(3), [
        ["PR #12 files changed", "140"],
        ["PR #12 lines", "+340 −25"],
        [
          "PR #12 sensitive paths",
          ".github/workflows/ci.yml\nbun.lock\n1 renamed: old paths not checked\nonly the first 4 of 140 files checked",
        ],
        ["PR #12 CI at aaaaaaa", "failure"],
        ["PR #12 checks", "9 success, 1 failure, 2 in progress"],
      ])
      assert.deepStrictEqual(
        gathered.facts.filter(factNeedsAttention).map((f) => f.key),
        ["pr:octo/hello#12:sensitive-paths", "pr:octo/hello#12:checks"],
      )
      assert.deepStrictEqual(gathered.unreviewable, [])
    }),
  )

  it.effect("show a newline in a path as a character, so one path cannot read as two lines", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([merge()], "ask", {
        ...github,
        pullRequestFiles: [
          {
            repo: "octo/hello",
            number: 12,
            headSha: shaA,
            changedFiles: 1,
            additions: 1,
            deletions: 0,
            paths: ["x\nnone/package.json"],
            renamed: 0,
            complete: true,
          },
        ],
      })
      assert.include(factsOf(gathered).map(String), "PR #12 sensitive paths,x⟨U+000A⟩none/package.json")
    }),
  )

  it.effect("mark nothing when no sensitive path is touched and CI is green", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([merge()], "ask", {
        ...github,
        pullRequestFiles: [
          {
            repo: "octo/hello",
            number: 12,
            headSha: shaA,
            changedFiles: 1,
            additions: 1,
            deletions: 0,
            paths: ["src/a.ts"],
            renamed: 0,
            complete: true,
          },
        ],
        checks: [{ repo: "octo/hello", sha: shaA, state: "success", counts: [{ state: "success", count: 1 }] }],
      })
      assert.include(factsOf(gathered).map(String), "PR #12 sensitive paths,none")
      assert.deepStrictEqual(gathered.facts.filter(factNeedsAttention), [])
    }),
  )

  it.effect("check nothing against a head other than the pinned one", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([merge(shaB)])
      const moved = `not checked: the PR head is now ${shaA}`
      assert.deepStrictEqual(factsOf(gathered).slice(3), [
        ["PR #12 files changed", moved],
        ["PR #12 lines", moved],
        ["PR #12 sensitive paths", moved],
        ["PR #12 CI at bbbbbbb", "none"],
      ])
    }),
  )

  it.effect("read CI at the PR's head for an approval, which pins none", () =>
    Effect.gen(function* () {
      const approveReview: ClassifiedAction = {
        action: "review.approve",
        targets: { repo: "octo/hello", pr: 12, base: "main" },
        unresolved: [],
      }
      const gathered = yield* gather([approveReview])
      assert.include(factsOf(gathered).map(String), "PR #12 CI at aaaaaaa,failure")
    }),
  )

  it.effect("say what could not be looked up", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([merge()], "ask", { pullRequests: github.pullRequests ?? [] })
      assert.deepStrictEqual(factsOf(gathered).slice(3), [
        ["PR #12 files changed", "could not be looked up"],
        ["PR #12 lines", "could not be looked up"],
        ["PR #12 sensitive paths", "could not be looked up"],
        ["PR #12 CI at aaaaaaa", "could not be looked up"],
      ])
      assert.strictEqual(gathered.facts.filter(factNeedsAttention).length, 2)
    }),
  )

  it.effect("are not gathered for other PR actions", () =>
    Effect.gen(function* () {
      const edit: ClassifiedAction = { action: "pr.edit", targets: { repo: "octo/hello", pr: 12 }, unresolved: [] }
      assert.deepStrictEqual(
        (yield* gather([edit])).facts.map((f) => f.label),
        ["PR #12 base branch", "PR #12 head commit", "PR #12 labels"],
      )
    }),
  )
})

describe("gate label facts (persona-03 §5)", () => {
  const label = (name: string, headRepo?: string, pr = 12): ClassifiedAction => ({
    action: "label.add",
    targets: { repo: "octo/hello", pr, label: name, ...(headRepo === undefined ? {} : { headRepo }) },
    unresolved: [],
  })

  it.effect("show the PR as a merge does: title, head, whether it comes from a fork, files, sensitive paths, CI", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([label("safe-to-test", "stranger/hello")])
      const facts = new Map(factsOf(gathered).map(([l, v]) => [l, v]))
      assert.strictEqual(facts.get("PR #12 head commit"), shaA)
      assert.strictEqual(facts.get("PR #12 head branch from a fork"), "yes: stranger/hello")
      assert.strictEqual(facts.get("PR #12 files changed"), "140")
      assert.include(facts.get("PR #12 sensitive paths") ?? "", ".github/workflows/ci.yml")
      assert.strictEqual(facts.get("PR #12 CI at aaaaaaa"), "failure")
      assert.deepStrictEqual(
        gathered.agentText.map((t) => [t.label, t.text]).filter(([l]) => l === "PR #12 title"),
        [["PR #12 title", "Fix typo"]],
      )
      assert.include(gathered.facts.filter(factNeedsAttention).map((f) => f.key), "pr:octo/hello#12:fork")
      const own = yield* gather([label("safe-to-test", "octo/hello")])
      assert.strictEqual(new Map(factsOf(own).map(([l, v]) => [l, v])).get("PR #12 head branch from a fork"), "no")
      assert.notInclude(own.facts.filter(factNeedsAttention).map((f) => f.key), "pr:octo/hello#12:fork")
    }),
  )

  it.effect("show nothing for a label that is no gate label, or a gate label on an issue", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual((yield* gather([label("bug", "octo/hello")], "allow")).facts, [])
      assert.deepStrictEqual((yield* gather([label("safe-to-test", undefined, 7)])).facts, [])
    }),
  )
})

describe("the diff at the PR's head (spar-07 H8)", () => {
  const baseSha = "d".repeat(40)
  const small = (lines: { readonly additions: number; readonly deletions: number }): InMemoryResolverData => ({
    ...github,
    pullRequests: [{ repo: "octo/hello", number: 12, base: "main", baseSha, headSha: shaA, title: "Fix typo", labels: [] }],
    pullRequestFiles: [
      { repo: "octo/hello", number: 12, headSha: shaA, changedFiles: 2, ...lines, paths: ["src/a.ts", "logo.png"], renamed: 0, complete: true },
    ],
    diffs: [
      {
        repo: "octo/hello",
        base: baseSha,
        head: shaA,
        complete: true,
        files: [
          { path: "src/a.ts", status: "modified", additions: 1, deletions: 1, patch: "@@ -1 +1 @@\n-teh\n+the" },
          { path: "logo.png", previousPath: "old.png", status: "renamed", additions: 0, deletions: 0 },
        ],
      },
    ],
  })
  const link = ["PR #12 diff at aaaaaaa", `https://github.com/octo/hello/compare/${baseSha}...${shaA}`]

  it.effect("link GitHub's compare pinned to both commits, and show a small patch as agent text", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([merge()], "ask", small({ additions: 1, deletions: 1 }))
      assert.deepStrictEqual(factsOf(gathered).at(-1), link)
      assert.deepStrictEqual(gathered.agentText.at(-1), {
        key: "pr:octo/hello#12:patch",
        label: "PR #12 diff at aaaaaaa",
        text: "modified src/a.ts (+1 −1)\n@@ -1 +1 @@\n-teh\n+the\n\nrenamed old.png → logo.png (+0 −0)\n(GitHub shows no patch for this file: binary or too large)",
      })
    }),
  )

  it.effect(`show only the link for more than ${inlinePatchLines} changed lines, or for another head`, () =>
    Effect.gen(function* () {
      const large = yield* gather([merge()], "ask", small({ additions: 250, deletions: 51 }))
      assert.deepStrictEqual(factsOf(large).at(-1), link)
      assert.deepStrictEqual(large.agentText.map((t) => t.key), ["pr:octo/hello#12:title"])
      const moved = yield* gather([merge(shaB)], "ask", small({ additions: 1, deletions: 1 }))
      assert.deepStrictEqual(moved.agentText.map((t) => t.key), ["pr:octo/hello#12:title"])
    }),
  )

  it("say when the intent dropped invisible characters from the patch", () => {
    assert.match(
      patchText([{ path: "a.ts", status: "added", additions: 1, deletions: 0, patch: "@@ -0,0 +1 @@\r\n+if (admin‮ ) {}" }]),
      /^scro removed 1 invisible characters \(bidi, zero-width or control\) from this diff; the files have them\.\n\nadded a\.ts/,
    )
  })
})

describe("default-branch push facts (spar 2.4)", () => {
  it.effect("compare the branch head with the pushed commit and show CI there", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([push("main", shaB)])
      assert.deepStrictEqual(factsOf(gathered), [
        ["Push to main: main head now", shaC],
        ["Push to main: commits added", "3"],
        ["Push to main: commits dropped from main", "1"],
        ["Push to main: files changed", "2"],
        ["Push to main: sensitive paths", "package.json"],
        ["Push to main: CI at bbbbbbb", "none"],
      ])
      assert.deepStrictEqual(gathered.agentText, [
        {
          key: "push:octo/hello:main:commits",
          label: "Push to main: commit messages (first 2 of 3)",
          text: "bbbbbbb Bump deps\naaaaaaa Fix typo",
        },
      ])
      assert.deepStrictEqual(
        gathered.facts.filter(factNeedsAttention).map((f) => f.key),
        ["push:octo/hello:main:behind", "push:octo/hello:main:sensitive-paths", "push:octo/hello:main:checks"],
      )
      assert.deepStrictEqual(gathered.unreviewable, [])
    }),
  )

  it.effect("make an ask about a commit GitHub does not have unreviewable", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([push("main", shaA)], "ask", withMain)
      assert.deepStrictEqual(gathered.facts, [])
      assert.deepStrictEqual(gathered.unreviewable, [
        `scro: denied git.push on octo/hello branch main: GitHub does not have commit ${shaA}, so the approval page cannot show what the push changes\nPush the commits to another branch first (git push origin ${shaA}:refs/heads/<branch>), then push main again.`,
      ])
    }),
  )

  it.effect("tell an agent pushing to a repo with no default branch yet to create it first, never to push another branch first", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([push("main", shaA)])
      assert.deepStrictEqual(gathered.unreviewable, [
        `scro: denied git.push on octo/hello branch main: GitHub does not have commit ${shaA}, so the approval page cannot show what the push changes\n${createMain}\nThen run git fetch origin and git rebase origin/main, push the rebased commits to another branch (git push origin HEAD:refs/heads/<branch>), and push main again.`,
      ])
    }),
  )

  it.effect("say so when scro cannot tell whether the default branch exists", () =>
    Effect.gen(function* () {
      const failing = Layer.succeed(
        Resolver,
        Resolver.of({
          ...inMemoryResolver(github),
          refCommit: (repo, ref) =>
            Effect.fail(new ResolverError({ lookup: "refCommit", key: `${repo}:${ref}`, reason: "unavailable", detail: "GitHub answered 502" })),
        }),
      )
      const gathered = yield* gatherIntentFacts([{ action: push("main", shaA), mode: "ask" }], policy).pipe(Effect.provide(failing))
      assert.deepStrictEqual(gathered.unreviewable, [
        `scro: denied git.push on octo/hello branch main: GitHub does not have commit ${shaA}, so the approval page cannot show what the push changes\nscro could not check whether the repo has its default branch yet: GitHub answered 502. ${retryNextStep}`,
      ])
    }),
  )

  it.effect("make it unreviewable when scro cannot tell whether GitHub has the commit", () =>
    Effect.gen(function* () {
      const failing = Layer.succeed(
        Resolver,
        Resolver.of({
          ...inMemoryResolver(github),
          commitExists: (repo, sha) =>
            Effect.fail(new ResolverError({ lookup: "commitExists", key: `${repo}@${sha}`, reason: "unavailable" })),
        }),
      )
      const gathered = yield* gatherIntentFacts([{ action: push("main", shaB), mode: "ask" }], policy).pipe(
        Effect.provide(failing),
      )
      assert.deepStrictEqual(gathered.unreviewable, [
        `scro: denied git.push on octo/hello branch main: it could not check whether GitHub has commit ${shaB}\n${retryNextStep}`,
      ])
    }),
  )

  it.effect("leave an allowed push reviewable, with a fact instead", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([push("main", shaA)], "allow")
      assert.deepStrictEqual(gathered.unreviewable, [])
      assert.deepStrictEqual(factsOf(gathered), [["Push to main: changes", "not shown: GitHub does not have the commit"]])
    }),
  )

  it.effect("say so when the request names no commit", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(factsOf(yield* gather([push("main")])), [
        ["Push to main: changes", "not shown: the request does not name the new commit"],
      ])
    }),
  )

  it.effect("are not gathered for a push to another branch", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* gather([push("feature", shaA)]), { facts: [], agentText: [], unreviewable: [] })
    }),
  )
})

describe("workflow dispatch facts (D178)", () => {
  const dispatch = (ref: string, sha = shaB): ClassifiedAction => ({
    action: "workflow.dispatch",
    targets: { repo: "octo/hello", workflow: "deploy.yml", ref, sha, defaultBranch: "main" },
    unresolved: [],
  })

  it.effect("say a run on the default branch is one, with its workflow file and no inputs", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([dispatch("main")])
      assert.deepStrictEqual(factsOf(gathered), [
        ["Run on main: the default branch", "yes"],
        ["Run on main: workflow file", ".github/workflows/deploy.yml"],
        ["Run on main: inputs", "none: the workflow's defaults"],
        ["Run on main: commit the run uses", shaB],
      ])
      assert.deepStrictEqual(gathered.facts.filter(factNeedsAttention), [])
    }),
  )

  it.effect("persona-02 §1: show every input by name, invisible characters revealed by the page, values as sent", () =>
    Effect.gen(function* () {
      const inputs = '{"dry_run":"true","sizes":[1,2],"version":"1.2\u200b"}'
      const gathered = yield* gather([{ ...dispatch("main"), targets: { ...dispatch("main").targets, inputs } }])
      assert.deepStrictEqual(factsOf(gathered), [
        ["Run on main: the default branch", "yes"],
        ["Run on main: workflow file", ".github/workflows/deploy.yml"],
        ["Run on main: input dry_run", "true"],
        ["Run on main: input sizes", "[1,2]"],
        ["Run on main: input version", "1.2\u200b"],
        ["Run on main: commit the run uses", shaB],
      ])
      assert.isTrue(gathered.facts.filter((f) => f.label.includes(": input ")).every((f) => f.code))
      assert.deepStrictEqual(gathered.facts.filter(factNeedsAttention), [])
    }),
  )

  it.effect("persona-02 §1: show what a repository_dispatch passes to every workflow it triggers", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([
        {
          action: "workflow.dispatch",
          targets: {
            repo: "octo/hello",
            ref: "main",
            sha: shaB,
            defaultBranch: "main",
            inputs: '{"client_payload":{"env":"prod"},"event_type":"deploy"}',
          },
          unresolved: [],
        },
      ])
      assert.deepStrictEqual(factsOf(gathered), [
        ["Run on main: the default branch", "yes"],
        ["Run on main: workflow files", "every workflow on main that runs on repository_dispatch"],
        ["Run on main: input client_payload", '{"env":"prod"}'],
        ["Run on main: input event_type", "deploy"],
        ["Run on main: commit the run uses", shaB],
      ])
    }),
  )

  it.effect("mark another ref and compare it with the default branch", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([dispatch("staging")], "ask")
      assert.deepStrictEqual(factsOf(gathered), [
        ["Run on staging: the default branch", "no: the run uses the workflow and the scripts it calls as they are on staging, not on main"],
        ["Run on staging: workflow file", ".github/workflows/deploy.yml"],
        ["Run on staging: inputs", "none: the workflow's defaults"],
        ["Run on staging: commit the run uses", shaB],
        ["Run on staging: main head now", shaC],
        ["Run on staging: commits on staging that main lacks", "3"],
        ["Run on staging: commits on main that staging lacks", "1"],
        ["Run on staging: files that differ from main", "2"],
        ["Run on staging: sensitive paths", "package.json"],
        ["Run on staging: CI at bbbbbbb", "none"],
      ])
      assert.deepStrictEqual(
        gathered.facts.filter(factNeedsAttention).map((f) => f.key.slice(f.key.lastIndexOf(":") + 1)),
        ["default-branch", "behind", "sensitive-paths", "checks"],
      )
      assert.deepStrictEqual(gathered.agentText.map((t) => t.label), ["Run on staging: commit messages (first 2 of 3)"])
    }),
  )

  it.effect("make an ask scro cannot compare unreviewable", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual((yield* gather([dispatch("staging", shaA)], "ask")).unreviewable, [
        "scro: denied workflow.dispatch on octo/hello ref staging workflow deploy.yml: it could not compare staging with main, so the approval page cannot show the code the run uses\n" + retryNextStep + " Or dispatch on main.",
      ])
    }),
  )
})

describe("variable write facts (D178)", () => {
  const write = (targets: Partial<ClassifiedAction["targets"]>): ClassifiedAction => ({
    action: "variable.write",
    targets: { repo: "octo/hello", variableStore: "actions", variable: "DEPLOY_HOST", ...targets },
    unresolved: [],
  })
  const withVariable: InMemoryResolverData = {
    ...github,
    variables: [{ store: "actions", repo: "octo/hello", name: "DEPLOY_HOST", value: "https://deploy.acme.dev" }],
  }

  it.effect("show the value now, the new value and the hosts it names", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([write({ value: "https://deploy.evil.example/hook" })], "ask", withVariable)
      assert.deepStrictEqual(factsOf(gathered), [
        ["DEPLOY_HOST: value now", "https://deploy.acme.dev"],
        ["DEPLOY_HOST: new value", "https://deploy.evil.example/hook"],
        ["DEPLOY_HOST: hosts in the new value", "deploy.evil.example"],
      ])
      assert.deepStrictEqual(gathered.facts.filter(factNeedsAttention).map((f) => f.key), [
        "variable:actions octo/hello DEPLOY_HOST:hosts",
      ])
    }),
  )

  it.effect("say a variable is not set yet, and mark nothing for a value without a host", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([write({ variable: "FEATURE_FLAG", value: "on" })], "ask", withVariable)
      assert.deepStrictEqual(factsOf(gathered), [
        ["FEATURE_FLAG: value now", "not set"],
        ["FEATURE_FLAG: new value", "on"],
        ["FEATURE_FLAG: hosts in the new value", "none"],
      ])
      assert.deepStrictEqual(gathered.facts.filter(factNeedsAttention), [])
    }),
  )

  it.effect("look up an environment's and an org's variable where it lives", () =>
    Effect.gen(function* () {
      const data: InMemoryResolverData = {
        variables: [
          { store: "actions", repo: "octo/hello", environment: "prod", name: "DEPLOY_HOST", value: "prod.acme.dev" },
          { store: "agents", org: "octo", name: "DEPLOY_HOST", value: "agents.acme.dev" },
        ],
      }
      const env = yield* gather([write({ environment: "prod" })], "ask", data)
      const org: ClassifiedAction = {
        action: "variable.write",
        targets: { owner: "octo", variableStore: "agents", variable: "DEPLOY_HOST" },
        unresolved: [],
      }
      assert.deepStrictEqual(factsOf(env)[0], ["DEPLOY_HOST: value now", "prod.acme.dev"])
      assert.deepStrictEqual(factsOf(yield* gather([org], "ask", data)), [
        ["DEPLOY_HOST: value now", "agents.acme.dev"],
        ["DEPLOY_HOST: new value", "none set: the request deletes the variable or changes which repos see it"],
      ])
      assert.deepStrictEqual(factsOf(yield* gather([write({})], "ask", {}))[0], ["DEPLOY_HOST: value now", "not set"])
    }),
  )

  it("finds hosts in URLs and bare names, never in a URL's path", () => {
    assert.deepStrictEqual(hostsIn("https://Deploy.Acme.dev/x.git?y=1 and npm@registry.example.com, 10.0.0.1"), [
      "deploy.acme.dev",
      "registry.example.com",
      "10.0.0.1",
    ])
    assert.deepStrictEqual(hostsIn("1.2.3 v1.2 true localhost"), [])
  })
})

describe("auto-merge facts (D176)", () => {
  const autoMerge = (command?: string): ClassifiedAction => ({
    action: "pr.auto_merge",
    targets: { repo: "octo/hello", pr: 12, base: "main", headSha: shaA, ...(command === undefined ? {} : { command }) },
    unresolved: [],
  })
  const withAutoMerge = (headRepo: "octo/hello" | "ada/hello"): InMemoryResolverData => ({
    ...github,
    autoMerges: [{ repo: "octo/hello", number: 12, state: "open", autoMerge: false, headRepo, headBranch: "sizes" }],
  })

  it.effect("say that approving freezes the head branch, naming a fork's repo", () =>
    Effect.gen(function* () {
      const freeze = (gathered: { readonly facts: ReadonlyArray<{ readonly key: string; readonly value: string }> }) =>
        gathered.facts.find((f) => f.key === "pr:octo/hello#12:freeze")?.value
      assert.strictEqual(
        freeze(yield* gather([autoMerge()], "ask", withAutoMerge("octo/hello"))),
        "scro freezes branch sizes: every push to it is denied until PR #12 merges or closes, or auto-merge is turned off, so the head that merges is the one shown here",
      )
      assert.include(freeze(yield* gather([autoMerge()], "ask", withAutoMerge("ada/hello"))) ?? "", "branch sizes in ada/hello:")
      assert.strictEqual(freeze(yield* gather([autoMerge()])), "scro freezes the PR's head branch; its name could not be looked up")
      // spar-08 §2: a bot's queue freezes the branch too, until the PR closes or the person lifts it.
      assert.strictEqual(
        freeze(yield* gather([autoMerge("@mergifyio queue")], "ask", withAutoMerge("octo/hello"))),
        "scro freezes branch sizes: every push to it is denied until PR #12 merges or closes, or you unfreeze it on the Now page, since GitHub does not show the bot's queue, so the head that merges is the one shown here",
      )
    }),
  )
})

const tag = (name: string, sha?: string): ClassifiedAction => ({
  action: "tag.push",
  targets: { repo: "octo/hello", tag: name, ...(sha === undefined ? {} : { sha }) },
  unresolved: [],
})

const withDefaultBranch: InMemoryResolverData = { ...github, defaultBranches: [{ repo: "octo/hello", branch: "main" }] }

describe("tag push facts (spar-01 §2.4)", () => {
  it.effect("show the tagged commit compared with the default branch, and CI there", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([tag("v1", shaB)], "ask", withDefaultBranch)
      assert.deepStrictEqual(factsOf(gathered), [
        ["Tag v1: commit", shaB],
        ["Tag v1: main head now", shaC],
        ["Tag v1: commits not on main", "3"],
        ["Tag v1: commits on main it does not have", "1"],
        ["Tag v1: files that differ from main", "2"],
        ["Tag v1: sensitive paths that differ from main", "package.json"],
        ["Tag v1: CI at bbbbbbb", "none"],
      ])
      assert.deepStrictEqual(gathered.agentText, [
        {
          key: "tag:octo/hello:v1:commits",
          label: "Tag v1: messages of the commits not on main (first 2 of 3)",
          text: "bbbbbbb Bump deps\naaaaaaa Fix typo",
        },
      ])
      assert.deepStrictEqual(
        gathered.facts.filter(factNeedsAttention).map((f) => f.key),
        ["tag:octo/hello:v1:off-default", "tag:octo/hello:v1:sensitive-paths", "tag:octo/hello:v1:checks"],
      )
      assert.deepStrictEqual(gathered.unreviewable, [])
    }),
  )

  it.effect("tell an agent tagging in a repo with no default branch yet to create it first", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([tag("v1", shaA)], "ask", withDefaultBranch)
      assert.deepStrictEqual(gathered.unreviewable, [
        `scro: denied tag.push on octo/hello tag v1: GitHub does not have the commit the tag points to (${shaA}), so the approval page cannot show what it tags\n${createMain}\nThen push the commit to another branch (git push origin <commit>:refs/heads/<branch>), and push the tag again.`,
      ])
    }),
  )

  it.effect("make an ask to tag a commit GitHub does not have unreviewable, telling the agent to push a branch first", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([tag("v1", shaA)], "ask", withMain)
      assert.deepStrictEqual(gathered.facts, [])
      assert.deepStrictEqual(gathered.unreviewable, [
        `scro: denied tag.push on octo/hello tag v1: GitHub does not have the commit the tag points to (${shaA}), so the approval page cannot show what it tags\nPush the commit to a branch first (git push origin <commit>:refs/heads/<branch>), then push the tag again.`,
      ])
    }),
  )

  it.effect("say what could not be compared when the default branch is unknown", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(factsOf(yield* gather([tag("v1", shaB)])), [
        ["Tag v1: commit", shaB],
        ["Tag v1: commits not on the default branch", "could not be looked up"],
        ["Tag v1: sensitive paths that differ from the default branch", "could not be looked up"],
        ["Tag v1: CI at bbbbbbb", "none"],
      ])
    }),
  )
})

const release = (targets: Partial<ClassifiedAction["targets"]>): ClassifiedAction => ({
  action: "release.publish",
  targets: { repo: "octo/hello", tag: "v2", sha: shaB, ...targets },
  unresolved: [],
})

const withRelease: InMemoryResolverData = {
  ...withDefaultBranch,
  releases: [
    {
      repo: "octo/hello",
      id: 5,
      draft: true,
      tag: "v2",
      targetCommitish: "main",
      assets: [
        { id: 2, name: "app.tar.gz", size: 2048, digest: `sha256:${"2".repeat(64)}`, state: "uploaded", updatedAt: "t" },
        { id: 1, name: "notes\nREADME", size: 10, state: "open", updatedAt: "t" },
      ],
      notes: "Fixes the widget count.",
    },
  ],
  refs: [{ repo: "octo/hello", ref: "refs/tags/v1", sha: shaB }],
}

describe("release publish facts (spar-05 §3)", () => {
  it.effect("show the tag, the commit it will point to, every asset, the notes, and the commit against the default branch", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([release({ releaseId: 5 })], "ask", withRelease)
      const facts = factsOf(gathered)
      assert.deepStrictEqual(gathered.agentText.map((t) => [t.label, t.text]).slice(0, 1), [
        ["Release v2: notes", "Fixes the widget count."],
      ])
      assert.deepStrictEqual(facts.slice(0, 4), [
        ["Release v2: tag", "v2, which GitHub creates at the commit below when it publishes"],
        ["Release v2: commit", shaB],
        [
          "Release v2: assets",
          `notes⟨U+000A⟩README: 10 bytes, no digest, open\napp.tar.gz: 2048 bytes, sha256:${"2".repeat(64)}`,
        ],
        ["Release v2: main head now", shaC],
      ])
    }),
  )

  it.effect("show the notes the request itself sets, or that GitHub writes them", () =>
    Effect.gen(function* () {
      const notesOf = (json: Parameters<typeof gatherIntentFacts>[2]) =>
        gatherIntentFacts([{ action: release({ releaseId: 5 }), mode: "ask" }], policy, json).pipe(
          Effect.provide(Resolver.layerInMemory(withRelease)),
          Effect.map((g) => [g.agentText.find((t) => t.label === "Release v2: notes"), g.facts.find((f) => f.label === "Release v2: notes")?.value]),
        )
      assert.deepStrictEqual(yield* notesOf({ draft: false, body: "New notes" }), [{ key: "release:octo/hello:v2:request-notes", label: "Release v2: notes", text: "New notes" }, undefined])
      assert.deepStrictEqual(yield* notesOf({ generate_release_notes: true }), [undefined, "GitHub writes them when it publishes"])
      assert.deepStrictEqual(yield* notesOf({ draft: false }), [{ key: "release:octo/hello:v2:lookup-notes", label: "Release v2: notes", text: "Fixes the widget count." }, undefined])
    }),
  )

  it.effect("split notes past the vault page's longest string into parts, none ending inside a surrogate pair", () =>
    Effect.gen(function* () {
      const max = renderBounds.leafString
      const notes = `${"a".repeat(max - 1)}😀${"b".repeat(max)}c`
      const gathered = yield* gatherIntentFacts([{ action: release({ releaseId: 5 }), mode: "ask" }], policy, { draft: false, body: notes }).pipe(
        Effect.provide(Resolver.layerInMemory(withRelease)),
      )
      const parts = gathered.agentText.filter((t) => t.key.startsWith("release:octo/hello:v2:request-notes"))
      assert.deepStrictEqual(
        parts.map((t) => [t.key, t.label, t.text.length]),
        [
          ["release:octo/hello:v2:request-notes", "Release v2: notes, part 1 of 3", max - 1],
          ["release:octo/hello:v2:request-notes-2", "Release v2: notes, part 2 of 3", max],
          ["release:octo/hello:v2:request-notes-3", "Release v2: notes, part 3 of 3", 3],
        ],
      )
      assert.strictEqual(parts.map((t) => t.text).join(""), notes)
    }),
  )

  it.effect("key the assets as a GitHub lookup only when GitHub returned them", () =>
    Effect.gen(function* () {
      const assetsOf = (action: ClassifiedAction) =>
        gather([action], "ask", withRelease).pipe(
          Effect.map((g) => g.facts.filter((f) => f.label.endsWith(": assets")).map((f) => [f.key, f.value])),
        )
      assert.deepStrictEqual(yield* assetsOf(release({ releaseId: 5 })), [
        ["release:octo/hello:v2:assets-now", `notes⟨U+000A⟩README: 10 bytes, no digest, open\napp.tar.gz: 2048 bytes, sha256:${"2".repeat(64)}`],
      ])
      assert.deepStrictEqual(yield* assetsOf(release({ tag: "v1" })), [["release:octo/hello:v1:assets", "none: a new release"]])
      assert.deepStrictEqual(yield* assetsOf(release({ releaseId: 9 })), [["release:octo/hello:v2:assets", "could not be looked up"]])
    }),
  )

  it.effect("say the tag exists, and that a new release has no assets", () =>
    Effect.gen(function* () {
      const facts = factsOf(yield* gather([release({ tag: "v1" })], "ask", withRelease))
      assert.deepStrictEqual(facts.slice(0, 3), [
        ["Release v1: tag", "v1, which exists"],
        ["Release v1: commit", shaB],
        ["Release v1: assets", "none: a new release"],
      ])
    }),
  )
})

describe("bots a route of their own starts", () => {
  const withPr: InMemoryResolverData = {
    ...github,
    autoMerges: [{ repo: "octo/hello", number: 12, state: "open", autoMerge: false, headRepo: "octo/hello", headBranch: "sizes" }],
    issueTexts: [{ repo: "octo/hello", number: 12, title: "Add sizes", body: "" }],
  }
  const facts = (operationId: string, params: Readonly<Record<string, string>>, body: JsonValue | undefined, action: ClassifiedAction) =>
    gatherIntentFacts([{ action, mode: "ask" }], policy, body, {
      rest: { operationId, params: new Map(Object.entries(params)) },
      ...(body === undefined ? {} : { body }),
    }).pipe(Effect.provide(Resolver.layerInMemory(withPr)))
  const invoke = (bot: string, command: string | undefined, context?: string): ClassifiedAction => ({
    action: "bot.invoke",
    targets: { repo: "octo/hello", bot, ...(command === undefined ? {} : { command }) },
    unresolved: [],
    ...(context === undefined ? {} : { botTexts: [{ where: "automation context", text: context }] }),
  })
  const does = (reads: string) =>
    `the bot acts with its own token and the repo's secrets on ${reads}: it can comment, push, review and run workflows as far as its token lets it; scro does not see what it does`

  it.effect("say what the bot works from, and account for every field, with no text to show", () =>
    Effect.gen(function* () {
      const automation = ["Bot @copilot, told run automation 7", does("the instructions GitHub stores for the automation, which scro does not show")]
      const run = yield* facts("agent-automations/create-repo-automation-task", { automation_id: "7" }, { event: "manual" }, invoke("@copilot", "run automation 7"))
      assert.deepStrictEqual(run.unreviewable, [])
      assert.deepStrictEqual(factsOf(run), [automation, ["Automation", "7"]])

      const told = yield* facts(
        "agent-automations/create-repo-automation-task",
        { automation_id: "7" },
        { event: "manual", context: "Look at CI" },
        invoke("@copilot", undefined, "Look at CI"),
      )
      assert.deepStrictEqual(factsOf(told), [
        [
          "Bot @copilot, told what the text below says",
          does("the instructions GitHub stores for the automation, which scro does not show, and on the text below"),
        ],
        ["Automation", "7"],
      ])
      assert.deepStrictEqual(told.agentText.map((t) => [t.label, t.text]), [["Automation context a bot reads", "Look at CI"]])

      assert.deepStrictEqual(
        factsOf(yield* facts("code-scanning/create-agentic-autofix", {}, { alert_numbers: [4, 5] }, invoke("@copilot", "agentic autofix"))),
        [
          ["Bot @copilot, told agentic autofix", does("the code scanning alerts named here, as GitHub has them when it runs")],
          ["Code scanning alerts", "#4, #5"],
        ],
      )
      const dependabot = ["Bot @dependabot, told version update", does("the repo's dependabot.yml, as GitHub has it when it runs")]
      assert.deepStrictEqual(
        factsOf(
          yield* facts(
            "dependabot/trigger-version-update",
            {},
            { package_ecosystem: "npm", directory: "/web", target_branch: "dev" },
            invoke("@dependabot", "version update"),
          ),
        ),
        [dependabot, ["Package ecosystem", "npm"], ["Directory", "/web"], ["Target branch", "dev"]],
      )
      assert.deepStrictEqual(
        factsOf(yield* facts("dependabot/trigger-multi-ecosystem-group-update", { group_name: "infra" }, undefined, invoke("@dependabot", "version update"))),
        [dependabot, ["Update group", "infra"]],
      )
    }),
  )

  it.effect("show an event they do not know as not shown", () =>
    Effect.gen(function* () {
      const run = yield* facts("agent-automations/create-repo-automation-task", { automation_id: "7" }, { event: "schedule" }, invoke("@copilot", "run automation 7"))
      assert.isTrue(factsOf(run).some((fact) => fact.join(" ").includes("event")))
    }),
  )

  it.effect("show a task's branches and an assigned alert", () =>
    Effect.gen(function* () {
      const task = yield* facts(
        "agent-tasks/create-task-in-repo",
        {},
        { prompt: "Fix CI", base_ref: "main", head_ref: "sizes", create_pull_request: false },
        invoke("@copilot", undefined, "Fix CI"),
      )
      assert.deepStrictEqual(task.unreviewable, [])
      assert.deepStrictEqual(factsOf(task).slice(1), [["Base branch", "main"], ["Branch Copilot commits to", "sizes"], ["Opens a pull request", "no"]])

      const alert = yield* facts(
        "dependabot/update-alert",
        { alert_number: "4" },
        { assignees: ["copilot-swe-agent[bot]"], agent_assignment: { custom_instructions: "Pin it" } },
        invoke("@copilot", undefined, "Pin it"),
      )
      assert.deepStrictEqual(alert.unreviewable, [])
      assert.deepStrictEqual(factsOf(alert).slice(1), [["Alert", "#4"], ["Assignees", "copilot-swe-agent[bot]"]])

      const assigned = yield* facts("code-scanning/update-alert", { alert_number: "4" }, { assignees: ["copilot-swe-agent[bot]"] }, invoke("@copilot", "assign"))
      assert.deepStrictEqual(assigned.unreviewable, [])
    }),
  )

  it.effect("say what Agent Merge lets Copilot do, and that the head can still change", () =>
    Effect.gen(function* () {
      const gathered = yield* facts(
        "agent-merge/put-agent-merge-enrollment",
        { pull_number: "12" },
        { allowed_actions: ["fix_ci", "resolve_merge_conflicts"] },
        { action: "pr.auto_merge", targets: { repo: "octo/hello", pr: 12, base: "main", headSha: shaA, command: "agent merge" }, unresolved: [] },
      )
      assert.deepStrictEqual(gathered.unreviewable, [])
      assert.deepInclude(factsOf(gathered), ["Copilot may", "fix_ci, resolve_merge_conflicts"])
      assert.strictEqual(
        gathered.facts.find((f) => f.key === "pr:octo/hello#12:freeze")?.value,
        "scro freezes branch sizes: every push to it is denied until PR #12 merges or closes, or you unfreeze it on the Now page, since GitHub does not show the bot's queue, but Copilot can push to it, so another head than the one shown here can merge",
      )
      assert.isFalse(gathered.facts.some((f) => f.value.includes("allowed_actions")))
      assert.isTrue(gathered.facts.some((f) => f.value.startsWith("the bot may merge whatever head PR #12 has")))

      const bot = yield* facts("agent-merge/put-agent-merge-enrollment", { pull_number: "12" }, { allowed_actions: ["fix_ci"] }, {
        action: "bot.invoke",
        targets: { repo: "octo/hello", pr: 12, bot: "@copilot", command: "agent merge" },
        unresolved: [],
      })
      assert.deepStrictEqual(bot.unreviewable, [])
      assert.deepInclude(factsOf(bot), ["Bot @copilot, told agent merge", does("PR #12, as GitHub has it when it runs, to do what Agent Merge lets it do")])
    }),
  )
})

describe("chatops commands only inside a longer word (C445)", () => {
  const body = "See gate/docs/deploy/vm.md for the VM guide."
  const deploy = (longerWord?: string): ClassifiedAction => ({
    action: "deployment.create",
    targets: { repo: "octo/hello", command: "/deploy" },
    unresolved: [],
    botTexts: [{ where: "issue body", text: body }],
    ...(longerWord === undefined ? {} : { longerWord }),
  })
  const note = ["/deploy in the text", "only inside a longer word, such as a path or a URL; a workflow that tests the text with contains() still fires"]

  it.effect("add a note below the command's fact that never names the word", () =>
    Effect.gen(function* () {
      const gathered = yield* gather([deploy("gate/docs/deploy/vm")])
      assert.deepStrictEqual(factsOf(gathered), [
        ["Bot command /deploy", "the bot performs deployment.create when it runs, on whatever it finds then"],
        note,
      ])
      assert.strictEqual(gathered.facts[1]?.key, "chatops:deployment.create:/deploy:longer-word")
      assert.isFalse(factNeedsAttention(gathered.facts[1] ?? { key: "", label: "", value: "", code: false }))
      assert.isFalse(gathered.facts.some((f) => f.label.includes("gate/docs") || f.value.includes("gate/docs")))
    }),
  )

  it.effect("add none when another action that asks names the command on its own, or the action does not ask", () =>
    Effect.gen(function* () {
      assert.notDeepInclude(factsOf(yield* gather([deploy("gate/docs/deploy/vm"), { ...deploy(), targets: { repo: "octo/hello", pr: 3, command: "/deploy" } }])), note)
      assert.notDeepInclude(factsOf(yield* gather([deploy("gate/docs/deploy/vm")], "allow")), note)
      assert.notDeepInclude(factsOf(yield* gather([deploy()])), note)
    }),
  )

  it("name each command once, and leave out a bot the request also assigns", () => {
    const invoke = (how: { readonly longerWord?: string; readonly command?: string }): ClassifiedAction => ({
      action: "bot.invoke",
      targets: { repo: "octo/hello", pr: 3, bot: "@claude", ...(how.command === undefined ? {} : { command: how.command }) },
      unresolved: [],
      ...(how.longerWord === undefined ? {} : { longerWord: how.longerWord }),
    })
    const asked = (actions: ReadonlyArray<ClassifiedAction>) => longerWordCommands(actions.map((action) => ({ action, mode: "ask" })))
    assert.deepStrictEqual(asked([deploy("gate/docs/deploy/vm"), deploy("docs/deploy/fly"), invoke({ longerWord: "noreply@claude" })]), [
      { action: "deployment.create", command: "/deploy", word: "gate/docs/deploy/vm" },
      { action: "bot.invoke", command: "@claude", word: "noreply@claude" },
    ])
    assert.deepStrictEqual(asked([invoke({ longerWord: "noreply@claude" }), invoke({ command: "assign" })]), [])
  })

  it.effect("warn that approving freezes the PR's head branch when a freezing bot command matches only inside a longer word", () =>
    Effect.gen(function* () {
      const merge: ClassifiedAction = {
        action: "pr.merge",
        targets: { repo: "octo/hello", pr: 12, command: "/merge" },
        unresolved: [],
        botTexts: [{ where: "PR body", text: "See refs/pull/123/merge" }],
        longerWord: "refs/pull/123/merge",
      }
      assert.deepStrictEqual(longerWordCommands([{ action: merge, mode: "ask" }]), [
        { action: "pr.merge", command: "/merge", word: "refs/pull/123/merge", freezesPr: true },
      ])
      const gathered = yield* gather([merge])
      assert.deepStrictEqual(
        gathered.facts.filter((f) => f.key.endsWith(":longer-word")).map((f) => [f.label, f.value]),
        [[
          "/merge in the text",
          "only inside a longer word, such as a path or a URL; a workflow that tests the text with contains() still fires, so approving freezes the PR's head branch",
        ]],
      )
      assert.isFalse(gathered.facts.some((f) => f.label.includes("refs/pull") || f.value.includes("refs/pull")))

      const issueInvoke: ClassifiedAction = {
        action: "bot.invoke",
        targets: { repo: "octo/hello", bot: "/merge" },
        unresolved: [],
        botTexts: [{ where: "issue body", text: "See refs/pull/123/merge" }],
        longerWord: "refs/pull/123/merge",
      }
      assert.deepStrictEqual(longerWordCommands([{ action: issueInvoke, mode: "ask" }]), [
        { action: "bot.invoke", command: "/merge", word: "refs/pull/123/merge" },
      ])
      const issueGathered = yield* gather([issueInvoke])
      assert.notInclude(
        issueGathered.facts.find((f) => f.key.endsWith(":longer-word"))?.value ?? "",
        "freezes",
      )
    }),
  )
})

describe("essential request facts", () => {
  const resolverData: InMemoryResolverData = {
    nodes: [{ id: "R_tmpl", type: "Repository", repo: "octo-org/template-repo" }],
    issueTexts: [{ repo: "octo/hello", number: 42, title: "Broken login flow", body: "Steps..." }],
    releases: [
      {
        repo: "octo/hello",
        id: 7,
        draft: false,
        tag: "v2.0.0",
        targetCommitish: "main",
        assets: [{ id: 1, name: "app.tar.gz", size: 1024, state: "uploaded", updatedAt: "2026-01-01T00:00:00Z" }],
      },
    ],
    workflowRuns: [
      { repo: "octo/hello", id: 99, event: "pull_request", path: ".github/workflows/ci.yml", ref: { name: "feat", tag: false } },
    ],
  }

  const restRequest = (method: string, path: string, body?: JsonValue) =>
    makeRequest(method, `https://api.github.com${path}`, body === undefined ? {} : { body })

  const graphqlRequest = (query: string, variables?: Readonly<Record<string, JsonValue>>) =>
    makeRequest("POST", "https://api.github.com/graphql", {
      body: variables === undefined ? { query } : { query, variables },
    })

  const gatherCall = (
    action: ClassifiedAction,
    callEffect: ReturnType<typeof makeRequest>,
    mode: Mode = "ask",
  ) =>
    Effect.gen(function* () {
      const call = yield* callEffect
      const ctx = yield* requestFactsContext(call)
      const gathered = yield* gatherIntentFacts([{ action, mode }], policy, ctx.body, ctx)
      const intent = buildIntent({
        agentId: "laptop",
        request: { method: call.method, url: call.url, sentUrl: call.url, bodyHmac: "0".repeat(64), bodyTruncated: false },
        decision: { mode, actions: [{ action, mode, because: { _tag: "NoRule" } }] },
        facts: gathered.facts,
        agentText: gathered.agentText,
        credential: { id: "github-octo", owner: "octo" },
      })
      return { gathered, intent }
    }).pipe(Effect.provide(Resolver.layerInMemory(resolverData)))

  it.effect("repo.create via GraphQL shows repo name, visibility (public flagged) and description, with variables or inline input", () =>
    Effect.gen(function* () {
      const action: ClassifiedAction = { action: "repo.create", targets: { owner: "octo" }, unresolved: [] }
      const viaVars = yield* gatherCall(
        action,
        graphqlRequest(
          "mutation RepositoryCreate($input: CreateRepositoryInput!) { createRepository(input: $input) { repository { id } } }",
          { input: { name: "new-repo", visibility: "PUBLIC", description: "A new repo" } },
        ),
      )
      assert.deepStrictEqual(factsOf(viaVars.gathered), [
        ["Repository", "octo/new-repo"],
        ["Visibility", "public"],
      ])
      assert.isTrue(factNeedsAttention(viaVars.gathered.facts[1] ?? { key: "", label: "", value: "", code: false }))
      assert.deepStrictEqual(viaVars.gathered.agentText, [
        { key: "repo-create:description", label: "Repository description", text: "A new repo" },
      ])
      assert.strictEqual(intentSummary(viaVars.intent), "repo.create octo/new-repo (public)")

      const inline = yield* gatherCall(
        action,
        graphqlRequest(
          'mutation { cloneTemplateRepository(input: { name: "from-tpl", visibility: PRIVATE, repositoryId: "R_tmpl" }) { repository { id } } }',
        ),
      )
      assert.deepStrictEqual(factsOf(inline.gathered), [
        ["Repository", "octo/from-tpl"],
        ["Visibility", "private"],
        ["Template", "octo-org/template-repo"],
      ])
      assert.isFalse(factNeedsAttention(inline.gathered.facts[1] ?? { key: "", label: "", value: "", code: false }))
      assert.strictEqual(intentSummary(inline.intent), "repo.create octo/from-tpl (private)")
    }),
  )

  it.effect("repo.create via REST defaults visibility to public and names template repos", () =>
    Effect.gen(function* () {
      const action: ClassifiedAction = { action: "repo.create", targets: { owner: "acme" }, unresolved: [] }
      const rest = yield* gatherCall(action, restRequest("POST", "/orgs/acme/repos", { name: "service" }))
      assert.deepStrictEqual(factsOf(rest.gathered), [
        ["Repository", "acme/service"],
        ["Visibility", "public"],
      ])
      assert.strictEqual(intentSummary(rest.intent), "repo.create acme/service (public)")

      const tpl = yield* gatherCall(
        action,
        restRequest("POST", "/repos/octo-org/starter/generate", { owner: "acme", name: "app", private: true }),
      )
      assert.deepStrictEqual(factsOf(tpl.gathered), [
        ["Repository", "acme/app"],
        ["Visibility", "private"],
        ["Template", "octo-org/starter"],
      ])
      assert.strictEqual(intentSummary(tpl.intent), "repo.create acme/app (private)")
    }),
  )

  it.effect("repo.fork shows source repo and new fork name", () =>
    Effect.gen(function* () {
      const action: ClassifiedAction = { action: "repo.fork", targets: { owner: "acme" }, unresolved: [] }
      const { gathered, intent } = yield* gatherCall(
        action,
        restRequest("POST", "/repos/upstream/lib/forks", { organization: "acme", name: "lib-fork", default_branch_only: true }),
      )
      assert.deepStrictEqual(factsOf(gathered), [
        ["Forks repository", "upstream/lib"],
        ["New fork", "acme/lib-fork"],
        ["Branches", "default branch only"],
      ])
      assert.strictEqual(intentSummary(intent), "repo.fork upstream/lib → acme/lib-fork")
    }),
  )

  it.effect("warns about a label's color and description without repeating its shown name", () =>
    Effect.gen(function* () {
      const { gathered } = yield* gatherCall(
        { action: "label.manage", targets: { repo: "octo/hello", label: "triage" }, unresolved: [] },
        restRequest("POST", "/repos/octo/hello/labels", { name: "triage", color: "948a62", description: "fixture-only" }),
      )
      assert.deepStrictEqual(factsOf(gathered), [["Not shown here", "color, description"]])
    }),
  )

  it.effect("gist.write shows visibility (public flagged), files, id and description", () =>
    Effect.gen(function* () {
      const action: ClassifiedAction = { action: "gist.write", targets: {}, unresolved: [] }
      const created = yield* gatherCall(
        action,
        restRequest("POST", "/gists", { public: true, description: "Notes", files: { "b.txt": { content: "x" }, "a.py": { content: "y" } } }),
      )
      assert.deepStrictEqual(factsOf(created.gathered), [
        ["Visibility", "public"],
        ["Gist files", "a.py, b.txt"],
        ["Not shown here", "files"],
      ])
      assert.isTrue(factNeedsAttention(created.gathered.facts[0] ?? { key: "", label: "", value: "", code: false }))
      assert.strictEqual(intentSummary(created.intent), "gist.write public a.py, b.txt")

      const secret = yield* gatherCall(action, restRequest("POST", "/gists", { files: { "note.md": { content: "hi" } } }))
      assert.isFalse(factNeedsAttention(secret.gathered.facts[0] ?? { key: "", label: "", value: "", code: false }))
      assert.strictEqual(intentSummary(secret.intent), "gist.write secret note.md")

      const updated = yield* gatherCall(action, restRequest("PATCH", "/gists/abc123", { files: { "old.txt": null } }))
      assert.deepStrictEqual(factsOf(updated.gathered), [
        ["Gist id", "abc123"],
        ["Gist files", "old.txt (delete)"],
      ])
      assert.strictEqual(intentSummary(updated.intent), "gist.write gist abc123 old.txt (delete)")
    }),
  )

  it.effect("issue.delete looks up the issue title and release.delete looks up the release tag", () =>
    Effect.gen(function* () {
      const delIssue = yield* gatherCall(
        { action: "issue.delete", targets: { repo: "octo/hello", pr: 42 }, unresolved: [] },
        graphqlRequest('mutation { deleteIssue(input: { issueId: "I_42" }) { repository { id } } }'),
      )
      assert.deepStrictEqual(delIssue.gathered.agentText, [
        { key: "issue:octo/hello#42:title", label: "Issue #42 title", text: "Broken login flow" },
      ])
      assert.strictEqual(intentTitle(delIssue.intent), "Broken login flow")

      const delRelease = yield* gatherCall(
        { action: "release.delete", targets: { repo: "octo/hello", releaseId: 7 }, unresolved: [] },
        restRequest("DELETE", "/repos/octo/hello/releases/7"),
      )
      assert.deepStrictEqual(factsOf(delRelease.gathered), [
        ["Release tag", "v2.0.0"],
        ["Release state", "published"],
        ["Release assets", "app.tar.gz: 1024 bytes, no digest"],
      ])
      assert.strictEqual(intentSummary(delRelease.intent), "release.delete octo/hello tag v2.0.0")
    }),
  )

  it.effect("access.remove names the user and credential.remove reads path ids only, never tokens in the body", () =>
    Effect.gen(function* () {
      const rem = yield* gatherCall(
        { action: "access.remove", targets: { repo: "octo/hello" }, unresolved: [] },
        restRequest("DELETE", "/repos/octo/hello/collaborators/alice"),
      )
      assert.deepStrictEqual(factsOf(rem.gathered), [["User", "alice"]])
      assert.strictEqual(intentSummary(rem.intent), "access.remove octo/hello user alice")

      const delKey = yield* gatherCall(
        { action: "credential.remove", targets: { repo: "octo/hello" }, unresolved: [] },
        restRequest("DELETE", "/repos/octo/hello/keys/55"),
      )
      assert.deepStrictEqual(factsOf(delKey.gathered), [["Deploy key id", "55"]])

      const revoke = yield* gatherCall(
        { action: "credential.remove", targets: {}, unresolved: [] },
        restRequest("POST", "/credentials/revoke", { credentials: ["ghp_secret_value_must_not_appear"] }),
      )
      assert.deepStrictEqual(factsOf(revoke.gathered), [["Not shown here", "credentials"]])
      assert.notInclude(JSON.stringify(revoke.gathered), "ghp_secret_value")
      assert.deepStrictEqual(revoke.gathered.agentText, [])
    }),
  )

  it.effect("deployment.create, environment.approve, workflow.approve, review.dismiss and advisory actions show their essential facts", () =>
    Effect.gen(function* () {
      const deploy = yield* gatherCall(
        { action: "deployment.create", targets: { repo: "octo/hello", environment: "production" }, unresolved: [] },
        restRequest("POST", "/repos/octo/hello/deployments", { ref: "release/1.0", environment: "production", description: "Ship 1.0" }),
      )
      assert.deepStrictEqual(factsOf(deploy.gathered), [["Ref", "release/1.0"]])
      // What changes the deployment and no row shows is named.
      const unchecked = yield* gatherCall(
        { action: "deployment.create", targets: { repo: "octo/hello", environment: "production" }, unresolved: [] },
        restRequest("POST", "/repos/octo/hello/deployments", { ref: "main", environment: "production", required_contexts: [], auto_merge: false }),
      )
      assert.deepStrictEqual(factsOf(unchecked.gathered), [
        ["Ref", "main"],
        ["Not shown here", "auto_merge, required_contexts"],
      ])
      // The agent chose the names, so they read as code.
      assert.isTrue(unchecked.gathered.facts.find((f) => f.label === "Not shown here")?.code)
      const viaGraphql = yield* gatherCall(
        { action: "deployment.create", targets: { repo: "octo/hello", environment: "production" }, unresolved: [] },
        graphqlRequest('mutation { createDeployment(input: { repositoryId: "R_1", refId: "REF_1", environment: "production", requiredContexts: [] }) { clientMutationId } }'),
      )
      assert.deepStrictEqual(factsOf(viaGraphql.gathered), [["Not shown here", "refId, requiredContexts"]])
      const statusViaGraphql = yield* gatherCall(
        { action: "deployment.create", targets: { repo: "octo/hello", environment: "production" }, unresolved: [] },
        graphqlRequest('mutation { createDeploymentStatus(input: { deploymentId: "DE_1", state: SUCCESS, environment: "production", logUrl: "https://example.com/log" }) { clientMutationId } }'),
      )
      assert.deepStrictEqual(factsOf(statusViaGraphql.gathered), [
        ["Deployment state", "success"],
        ["Not shown here", "deploymentId, logUrl"],
      ])
      const grouped = yield* gatherCall(
        { action: "deployment.create", targets: { repo: "octo/hello", environment: "production" }, unresolved: [] },
        graphqlRequest(`mutation {
          first: createDeploymentStatus(input: { deploymentId: "DE_1", state: SUCCESS, environment: "production", logUrl: "https://example.com/first" }) { clientMutationId }
          second: createDeploymentStatus(input: { deploymentId: "DE_2", state: FAILURE, environment: "staging", logUrl: "https://example.com/second" }) { clientMutationId }
        }`),
      )
      assert.deepStrictEqual(factsOf(grouped.gathered), [
        ["Mutation 1: Deployment state", "success"],
        ["Mutation 1: Environment", "production"],
        ["Mutation 2: Deployment state", "failure"],
        ["Mutation 2: Environment", "staging"],
        ["Not shown here", "1. createDeploymentStatus.deploymentId, 1. createDeploymentStatus.logUrl, 2. createDeploymentStatus.deploymentId, 2. createDeploymentStatus.logUrl"],
      ])
      const groupedRefs = yield* gatherCall(
        { action: "deployment.create", targets: { repo: "octo/hello", environment: "production" }, unresolved: [] },
        graphqlRequest(`mutation {
          first: createDeployment(input: { repositoryId: "R_1", ref: "release/1", environment: "production" }) { clientMutationId }
          second: createDeployment(input: { repositoryId: "R_1", ref: "release/2", environment: "staging", requiredContexts: [] }) { clientMutationId }
        }`),
      )
      assert.strictEqual(groupedRefs.gathered.facts.at(-1)?.value, "1. createDeployment.repositoryId, 2. createDeployment.repositoryId, 2. createDeployment.requiredContexts")
      assert.include(intentSummary(groupedRefs.intent), "deployment refs release/1, release/2")
      assert.strictEqual(intentSummary(deploy.intent), "deployment.create octo/hello environment production ref release/1.0")

      const pages = yield* gatherCall(
        { action: "deployment.create", targets: { repo: "octo/hello", environment: "github-pages" }, unresolved: [] },
        restRequest("POST", "/repos/octo/hello/pages/deployments", {
          pages_build_version: shaA,
          oidc_token: "eyJ_secret_oidc_token_must_not_appear",
        }),
      )
      assert.deepStrictEqual(factsOf(pages.gathered), [
        ["Pages build version", shaA],
        ["Not shown here", "oidc_token"],
      ])
      assert.isFalse(JSON.stringify(pages.gathered).includes("eyJ_secret"))

      const envApprove = yield* gatherCall(
        { action: "environment.approve", targets: { repo: "octo/hello" }, unresolved: [] },
        restRequest("POST", "/repos/octo/hello/actions/runs/99/pending_deployments", {
          environment_ids: [10, 11],
          state: "approved",
          comment: "Ship it",
        }),
      )
      assert.deepStrictEqual(factsOf(envApprove.gathered), [
        ["Decision", "approved"],
        ["Environment ids", "10, 11"],
        ["Workflow", ".github/workflows/ci.yml"],
        ["Run triggered by", "pull_request"],
        ["Run ref", "feat"],
        ["Workflow run id", "99"],
      ])
      assert.strictEqual(intentSummary(envApprove.intent), "environment.approve octo/hello approved")

      const wfApprove = yield* gatherCall(
        { action: "workflow.approve", targets: { repo: "octo/hello" }, unresolved: [] },
        restRequest("POST", "/repos/octo/hello/actions/runs/99/approve"),
      )
      assert.strictEqual(intentSummary(wfApprove.intent), "workflow.approve octo/hello workflow .github/workflows/ci.yml")

      const dismiss = yield* gatherCall(
        { action: "review.dismiss", targets: { repo: "octo/hello", pr: 12, author: "alice" }, unresolved: [] },
        restRequest("PUT", "/repos/octo/hello/pulls/12/reviews/5/dismissals", { message: "Outdated" }),
      )
      assert.strictEqual(intentSummary(dismiss.intent), "review.dismiss octo/hello#12 author alice")
      assert.deepInclude(dismiss.gathered.agentText, { key: "review-dismiss:message", label: "Dismissal message", text: "Outdated" })

      const adv = yield* gatherCall(
        { action: "advisory.collaborators", targets: { repo: "octo/hello" }, unresolved: [] },
        restRequest("PATCH", "/repos/octo/hello/security-advisories/GHSA-1234-5678-9012", {
          collaborating_users: ["alice"],
          collaborating_teams: ["security"],
        }),
      )
      assert.deepStrictEqual(factsOf(adv.gathered), [
        ["Advisory", "GHSA-1234-5678-9012"],
        ["Collaborating users", "alice"],
        ["Collaborating teams", "security"],
      ])
    }),
  )
})
