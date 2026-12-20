/**
 * spar-06 (`docs/reviews/spar-06-fixes-agent-api.md`): each test began as the
 * review's probe of a bug and now asserts the fix.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Result } from "effect"
import { defaultChatops, defaultPolicy, evaluate } from "../policy"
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

  it.effect("REST: a merge command in a new issue's body names no PR, so it denies", () =>
    Effect.gen(function* () {
      const issue = yield* run("POST", `${r}/issues`, { title: "x", body: "/merge" })
      assert.deepStrictEqual([issue.names, issue.mode], [["issue.create", "pr.merge"], "deny"])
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
