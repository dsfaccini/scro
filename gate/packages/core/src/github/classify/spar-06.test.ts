/**
 * spar-06 (`docs/reviews/spar-06-fixes-agent-api.md`): each test began as the
 * review's probe of a bug and now asserts the fix.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { defaultChatops, defaultPolicy, evaluate } from "../policy"
import { inMemoryResolver, Resolver, ResolverError } from "../resolver"
import { ChatopsCommands } from "./chatops"
import { classify as classifyGraphql, ids, names } from "./graphql-resolver.fixture"
import { classify } from "./index"
import { type RequestOptions, request, resolverLayer } from "./test-request"

const r = "https://api.github.com/repos/acme/web"
const policy = defaultPolicy(["acme"])

const run = (method: string, url: string, body?: RequestOptions["body"]) =>
  Effect.gen(function* () {
    const actions = yield* classify(yield* request(method, url, body === undefined ? {} : { body }))
    return { names: actions.map((a) => a.action), mode: evaluate(policy, { agentId: "laptop-claude", actions }).mode }
  }).pipe(Effect.provide(resolverLayer), Effect.provideService(ChatopsCommands, defaultChatops))

const graphql = (mutation: string) =>
  Effect.gen(function* () {
    const actions = yield* classifyGraphql({ query: `mutation { ${mutation} { clientMutationId } }` })
    return { names: names(actions), mode: evaluate(policy, { agentId: "laptop-claude", actions }).mode, actions }
  })

describe("spar-06 §2: one fold for chatops commands and gate labels", () => {
  it.effect("control: 'bors r+' in a comment asks", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* run("POST", `${r}/issues/12/comments`, { body: "bors r+" })).mode, "ask")
    }),
  )

  it.effect("'borſ r+' (U+017F, which Go's (?i) and Python's re.I read as s) is a merge command", () =>
    Effect.gen(function* () {
      const c = yield* run("POST", `${r}/issues/12/comments`, { body: "borſ r+" })
      assert.deepStrictEqual(c.names, ["comment.create", "pr.merge"])
      assert.strictEqual(c.mode, "ask")
    }),
  )

  it.effect("'@mergıfyio queue' (U+0131, which Python's re.I reads as i) queues a merge", () =>
    Effect.gen(function* () {
      const c = yield* run("POST", `${r}/issues/12/comments`, { body: "@mergıfyio queue" })
      // The bare mention (spar-07 H5) matches too.
      assert.deepStrictEqual(c.names, ["comment.create", "pr.auto_merge", "bot.invoke"])
      assert.strictEqual(c.mode, "ask")
    }),
  )

  it.effect("accents, fullwidth letters and an uppercase command still match", () =>
    Effect.gen(function* () {
      for (const body of ["/dé́ploy", "／ｄｅｐｌｏｙ", "Please /DEPLOY now", "/de​ploy"]) {
        const c = yield* run("POST", `${r}/issues/12/comments`, { body })
        assert.deepStrictEqual(c.names, ["comment.create", "deployment.create"], body)
      }
    }),
  )

  it.effect("control: adding the gate label safe-to-test asks", () =>
    Effect.gen(function* () {
      assert.strictEqual((yield* run("POST", `${r}/issues/12/labels`, { labels: ["safe-to-test"] })).mode, "ask")
    }),
  )

  it.effect("'ſafe-to-test', 'safé-to-test' and fullwidth 'ｓafe-to-test' are gate labels too", () =>
    Effect.gen(function* () {
      for (const label of ["ſafe-to-test", "safé-to-test", "safé-to-test", "ｓafe-to-test", "SAFE-TO-TEST"]) {
        const c = yield* run("POST", `${r}/issues/12/labels`, { labels: [label] })
        assert.deepStrictEqual([c.names, c.mode], [["label.add"], "ask"], label)
      }
    }),
  )

  it.effect("replacing the labels diffs names exactly, so a respelled gate label asks to add and to remove", () =>
    Effect.gen(function* () {
      // Issue 3 carries `bug` and `LGTM`. GitHub may read `lgtm` as the same label or as a new one.
      const c = yield* run("PATCH", `${r}/issues/3`, { labels: ["bug", "lgtm"] })
      assert.deepStrictEqual([c.names, c.mode], [["label.add", "label.remove"], "ask"])
    }),
  )
})

describe("spar-06 §3: chatops in issue and PR bodies", () => {
  it.effect("REST: an issue body or a PR body carrying a command adds the command's action", () =>
    Effect.gen(function* () {
      const issue = yield* run("POST", `${r}/issues`, { title: "x", body: "/deploy" })
      assert.deepStrictEqual([issue.names, issue.mode], [["issue.create", "deployment.create"], "ask"])
      const edited = yield* run("PATCH", `${r}/issues/3`, { body: "see /deploy" })
      assert.deepStrictEqual([edited.names, edited.mode], [["issue.edit", "deployment.create"], "ask"])
      const pr = yield* run("PATCH", `${r}/pulls/12`, { body: "/merge" })
      assert.deepStrictEqual([pr.names, pr.mode], [["pr.edit", "pr.merge"], "ask"])
      const opened = yield* run("POST", `${r}/pulls`, { title: "x", head: "feature", base: "main", body: "bors r+" })
      assert.deepStrictEqual([opened.names, opened.mode], [["pr.create", "pr.merge"], "ask"])
    }),
  )

  it.effect("REST: a body without a command, or a cleared one, adds nothing", () =>
    Effect.gen(function* () {
      const plain = yield* run("POST", `${r}/issues`, { title: "x", body: "Widgets are slow" })
      assert.deepStrictEqual([plain.names, plain.mode], [["issue.create"], "allow"])
      const cleared = yield* run("PATCH", `${r}/pulls/12`, { body: null })
      assert.deepStrictEqual([cleared.names, cleared.mode], [["pr.edit"], "allow"])
    }),
  )

  it.effect("REST: a merge command in a new PR's body merges into the base the request names", () =>
    Effect.gen(function* () {
      const actions = yield* classify(
        yield* request("POST", `${r}/pulls`, { body: { title: "x", head: "feature", base: "release", body: "/merge" } }),
      ).pipe(Effect.provide(resolverLayer))
      assert.deepStrictEqual(actions[1], {
        action: "pr.merge",
        targets: { repo: "acme/web", command: "/merge", base: "release" },
        unresolved: [],
        botTexts: [{ where: "PR body", text: "/merge" }],
      })
    }),
  )

  it.effect("REST: a merge command in a new issue's body emits bot.invoke with no base lookup (C-chatops-issue-scope)", () =>
    Effect.gen(function* () {
      const actions = yield* classify(
        yield* request("POST", `${r}/issues`, { body: { title: "x", body: "/merge" } }),
      ).pipe(Effect.provide(resolverLayer), Effect.provideService(ChatopsCommands, defaultChatops))
      assert.deepStrictEqual(actions[1], {
        action: "bot.invoke",
        targets: { repo: "acme/web", bot: "/merge" },
        unresolved: [],
        botTexts: [{ where: "issue body", text: "/merge" }],
      })
      assert.strictEqual(evaluate(policy, { agentId: "laptop-claude", actions }).mode, "ask")
    }),
  )

  it.effect("issue #61: refs/pull/123/merge on confirmed non-PRs emits bot.invoke with longerWord and asks; on unknown/missing repo fails closed", () =>
    Effect.gen(function* () {
      const refBody = "See refs/pull/123/merge for details."
      const created = yield* classify(
        yield* request("POST", `${r}/issues`, { body: { title: "Ref", body: refBody } }),
      ).pipe(Effect.provide(resolverLayer), Effect.provideService(ChatopsCommands, defaultChatops))
      assert.deepStrictEqual(created[1], {
        action: "bot.invoke",
        targets: { repo: "acme/web", bot: "/merge" },
        unresolved: [],
        botTexts: [{ where: "issue body", text: refBody }],
        longerWord: "refs/pull/123/merge",
      })
      assert.strictEqual(evaluate(policy, { agentId: "laptop-claude", actions: created }).mode, "ask")

      // Dual REST endpoints treat a target as a confirmed issue only on `no such pull request`.
      const withPullDetail = (detail: string, reason: "not-found" | "unavailable" = "not-found") => {
        const base = inMemoryResolver({ defaultBranches: [{ repo: "acme/web", branch: "main" }] })
        return Resolver.of({
          ...base,
          pullRequest: (repo, number) =>
            Effect.fail(new ResolverError({ lookup: "pullRequest", key: `${repo}#${number}`, reason, detail })),
        })
      }
      const editedIssue = yield* classify(
        yield* request("PATCH", `${r}/issues/3`, { body: { body: refBody } }),
      ).pipe(Effect.provideService(Resolver, withPullDetail("no such pull request")), Effect.provideService(ChatopsCommands, defaultChatops))
      assert.deepStrictEqual(editedIssue.map((a) => a.action), ["issue.edit", "bot.invoke"])
      assert.strictEqual(editedIssue[1]?.longerWord, "refs/pull/123/merge")
      assert.isUndefined(editedIssue[1]?.targets.command)
      assert.strictEqual(evaluate(policy, { agentId: "laptop-claude", actions: editedIssue }).mode, "ask")

      const commentedIssue = yield* classify(
        yield* request("POST", `${r}/issues/3/comments`, { body: { body: refBody } }),
      ).pipe(Effect.provideService(Resolver, withPullDetail("no such pull request")), Effect.provideService(ChatopsCommands, defaultChatops))
      assert.deepStrictEqual(commentedIssue.map((a) => a.action), ["comment.create", "bot.invoke"])
      assert.strictEqual(commentedIssue[1]?.longerWord, "refs/pull/123/merge")

      for (const [reason, detail] of [
        ["not-found", "no such repo"],
        ["unavailable", "timeout"],
      ] as const) {
        const failed = yield* classify(
          yield* request("POST", `${r}/issues/3/comments`, { body: { body: refBody } }),
        ).pipe(Effect.provideService(Resolver, withPullDetail(detail, reason)), Effect.provideService(ChatopsCommands, defaultChatops))
        assert.deepStrictEqual(failed.map((a) => a.action), ["comment.create", "pr.merge"])
        assert.deepStrictEqual(failed[1]?.unresolved, ["base"])
        assert.strictEqual(evaluate(policy, { agentId: "laptop-claude", actions: failed }).mode, "deny")
      }

      // GraphQL createIssue, updateIssue and addComment on an Issue emit bot.invoke with no base lookup.
      for (const mutation of [
        `createIssue(input: {repositoryId: "${ids.repo}", title: "x", body: "${refBody}"})`,
        `updateIssue(input: {id: "${ids.issue}", body: "${refBody}"})`,
        `addComment(input: {subjectId: "${ids.issue}", body: "${refBody}"})`,
      ]) {
        const res = yield* graphql(mutation)
        assert.strictEqual(res.names[1], "bot.invoke", mutation)
        assert.strictEqual(res.actions[1]?.targets.bot, "/merge", mutation)
        assert.isUndefined(res.actions[1]?.targets.command, mutation)
        assert.strictEqual(res.actions[1]?.longerWord, "refs/pull/123/merge", mutation)
        assert.strictEqual(res.mode, "ask", mutation)
      }
    }),
  )

  it.effect("issue #61 & C187: PR bodies/comments keep pr.merge and ask on git refs and adversarial contains() strings", () =>
    Effect.gen(function* () {
      const cases: ReadonlyArray<readonly [string, string | undefined]> = [
        ["See refs/pull/123/merge", "refs/pull/123/merge"],
        ["foo/mergebar", "foo/mergebar"],
        ["https://example.com/merge", "com/merge"],
        ["x\u200b/merge", undefined],
        ["See refs/pull/123/merge and /merge", undefined],
        ["/merge", undefined],
      ]
      for (const [body, expectedWord] of cases) {
        const prBody = yield* classify(
          yield* request("PATCH", `${r}/pulls/12`, { body: { body } }),
        ).pipe(Effect.provide(resolverLayer), Effect.provideService(ChatopsCommands, defaultChatops))
        assert.deepStrictEqual(prBody.map((a) => a.action), ["pr.edit", "pr.merge"], body)
        assert.strictEqual(prBody[1]?.longerWord, expectedWord, body)
        assert.strictEqual(evaluate(policy, { agentId: "laptop-claude", actions: prBody }).mode, "ask", body)

        const prComment = yield* classify(
          yield* request("POST", `${r}/issues/12/comments`, { body: { body } }),
        ).pipe(Effect.provide(resolverLayer), Effect.provideService(ChatopsCommands, defaultChatops))
        assert.deepStrictEqual(prComment.map((a) => a.action), ["comment.create", "pr.merge"], body)
        assert.strictEqual(prComment[1]?.longerWord, expectedWord, body)
        assert.strictEqual(evaluate(policy, { agentId: "laptop-claude", actions: prComment }).mode, "ask", body)
      }
    }),
  )

  it.effect("GraphQL: createIssue, updateIssue, createPullRequest and updatePullRequest check the body", () =>
    Effect.gen(function* () {
      const created = yield* graphql(`createIssue(input: {repositoryId: "${ids.repo}", title: "x", body: "/deploy"})`)
      assert.deepStrictEqual([created.names, created.mode], [["issue.create", "deployment.create"], "ask"])
      const updated = yield* graphql(`updateIssue(input: {id: "${ids.issue}", body: "please /deploy"})`)
      assert.deepStrictEqual([updated.names, updated.mode], [["issue.edit", "deployment.create"], "ask"])
      const opened = yield* graphql(
        `createPullRequest(input: {repositoryId: "${ids.repo}", baseRefName: "dev", headRefName: "feature", title: "x", body: "bors r+"})`,
      )
      assert.deepStrictEqual([opened.names, opened.mode], [["pr.create", "pr.merge"], "ask"])
      assert.deepStrictEqual(opened.actions[1]?.targets, {
        nodeId: ids.repo,
        repo: "acme/web",
        command: "bors r+",
        base: "dev",
        defaultBranch: "main",
      })
      const edited = yield* graphql(`updatePullRequest(input: {pullRequestId: "${ids.pr}", body: "/merge"})`)
      assert.deepStrictEqual([edited.names, edited.mode], [["pr.edit", "pr.merge"], "ask"])
      const plain = yield* graphql(`updatePullRequest(input: {pullRequestId: "${ids.pr}", body: "Faster widgets"})`)
      assert.deepStrictEqual([plain.names, plain.mode], [["pr.edit"], "allow"])
    }),
  )
})

describe("spar-06 small item 1: names git reads as another ref", () => {
  it.effect("branch 'heads/main' and its kin are denied like HEAD", () =>
    Effect.gen(function* () {
      for (const branch of ["heads/main", "tags/v1", "remotes/origin/main", "Heads/main", "refs/heads/heads/main"]) {
        const result = yield* Effect.result(
          run("PUT", `${r}/contents/README.md`, { message: "x", content: "eA==", branch }),
        )
        assert.isTrue(Result.isFailure(result), branch)
      }
      const plain = yield* run("PUT", `${r}/contents/README.md`, { message: "x", content: "eA==", branch: "feature/heads" })
      assert.deepStrictEqual([plain.names, plain.mode], [["git.push"], "allow"])
    }),
  )
})
