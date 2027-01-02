import { defaultPolicy, lookupCredentials, lookupFailure, Resolver, ResolverError } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Cause, ConfigProvider, Duration, Effect, Exit, Layer, Option, Redacted, Result } from "effect"
import { TestConsole } from "effect/testing"
import { brokerSecret, credentialId, type FakeReply, fakeBroker, type GithubCall } from "../../../../test/fake-broker"
import { InvalidWebConfig, WebConfig } from "../../config"
import { PolicySource } from "../../policy/source"
import { type ProxyCredential, ProxyCredentials } from "../../proxy-credentials"
import { brokerGraphql, brokerRest } from "./broker-fetch"
import { makeBrokerFetchConfig } from "./config"
import {
  brokerResolver,
  maxPullRequestFilePages,
  maxTreeFetches,
  memoize,
  memoizeRest,
  ReadThrough,
  withFreshResolver,
} from "./resolver"

const head = "a".repeat(40)

/**
 * GitHub as the fake broker reaches it: GraphQL `data` per operation, a REST
 * body per `GET {path}`, `NOT_FOUND` for the rest.
 */
const github =
  (answers: Readonly<Record<string, (variables: GithubCall["variables"]) => unknown>>) =>
  (call: GithubCall): FakeReply => {
    const answer = answers[call.operation]
    if (answer === undefined) return { json: { data: null, errors: [{ type: "NOT_FOUND", message: "Could not resolve" }] } }
    return call.operation.startsWith("GET ") ? { json: answer(call.variables) } : { json: { data: answer(call.variables) } }
  }

const labels = (...names: ReadonlyArray<string>) => ({ totalCount: names.length, nodes: names.map((name) => ({ name })) })

const repository = (fields: object) => () => ({ repository: fields })

/** Every lookup reads with the one configured credential: a policy that maps none. */
const single = lookupCredentials({}, credentialId)

/** A memoized resolver over a fake broker that answers with `reply`. */
const overBroker = (reply: (call: GithubCall) => FakeReply, timeout = Duration.seconds(5)) =>
  Effect.gen(function* () {
    const { broker, url } = yield* fakeBroker(reply)
    const config = yield* makeBrokerFetchConfig({ url, secret: Redacted.make(brokerSecret), credentialId, timeout })
    return { broker, resolver: brokerResolver(memoize(brokerGraphql(config)), memoizeRest(brokerRest(config)), single) }
  })

const failure = <A>(lookup: Effect.Effect<A, ResolverError>) =>
  Effect.flip(lookup).pipe(Effect.map((error) => ({ lookup: error.lookup, key: error.key, reason: error.reason })))

describe("brokerResolver over the proxy process's read-through fetch", () => {
  it.live("answers every lookup from the persisted queries", () =>
    Effect.gen(function* () {
      const { broker, resolver } = yield* overBroker(
        github({
          ScroNode: () => ({ node: { __typename: "PullRequest", repository: { nameWithOwner: "Octo/Repo" }, number: 12 } }),
          ScroPullRequest: repository({
            pullRequest: {
              title: "Fix",
              baseRefName: "main",
              baseRefOid: "b".repeat(40),
              headRefName: "fix",
              headRefOid: head,
              labels: labels("lgtm", "bug"),
            },
          }),
          ScroIssueLabels: repository({ issueOrPullRequest: { labels: labels("bug") } }),
          "GET /repos/octo/repo": () => ({ full_name: "Octo/Repo", default_branch: "trunk" }),
          ScroLabelNames: (variables) => ({
            nodes: [
              { id: "LA_2", name: "safe-to-test" },
              { id: "LA_1", name: "bug" },
            ].filter((n) => Array.isArray(variables["ids"]) && variables["ids"].includes(n.id)),
          }),
          "GET /repos/octo/repo/releases/7": () => ({
            id: 7,
            tag_name: "v1",
            target_commitish: "main",
            draft: true,
            body: "Fixes the widget count.",
            assets: [
              { id: 70, name: "app.tar.gz", size: 3, state: "uploaded", updated_at: "2026-10-01T00:00:00Z", digest: `sha256:${"d".repeat(64)}` },
              { id: 71, name: "old.zip", size: 4, state: "uploaded", updated_at: "2026-10-01T00:00:00Z", digest: null },
            ],
          }),
          ScroRefCommit: repository({ ref: { prefix: "refs/tags/", name: "v1", target: { __typename: "Tag", oid: "c".repeat(40), target: { __typename: "Commit", oid: head } } } }),
          ScroCommitExists: repository({ object: { __typename: "Commit" } }),
          ScroViewer: () => ({ viewer: { login: "Ada" } }),
        }),
      )
      assert.deepStrictEqual(yield* resolver.node("PR_1"), { type: "PullRequest", repo: "octo/repo", number: 12 })
      assert.deepStrictEqual(yield* resolver.pullRequest("octo/repo", 12), {
        base: "main",
        baseSha: "b".repeat(40),
        headSha: head,
        title: "Fix",
        labels: ["lgtm", "bug"],
      })
      assert.deepStrictEqual(yield* resolver.issueLabels("octo/repo", 3), ["bug"])
      assert.strictEqual(yield* resolver.defaultBranch("octo/repo"), "trunk")
      assert.deepStrictEqual(yield* resolver.labelNames(["LA_2", "LA_1"]), ["safe-to-test", "bug"])
      assert.deepStrictEqual(yield* resolver.release("octo/repo", 7), {
        draft: true,
        tag: "v1",
        targetCommitish: "main",
        notes: "Fixes the widget count.",
        assets: [
          { id: 70, name: "app.tar.gz", size: 3, digest: `sha256:${"d".repeat(64)}`, state: "uploaded", updatedAt: "2026-10-01T00:00:00Z" },
          { id: 71, name: "old.zip", size: 4, state: "uploaded", updatedAt: "2026-10-01T00:00:00Z" },
        ],
      })
      assert.strictEqual(yield* resolver.refCommit("octo/repo", "refs/tags/v1"), head)
      assert.isTrue(yield* resolver.commitExists("octo/repo", head))
      assert.strictEqual(yield* resolver.viewer(), "ada")
      assert.deepStrictEqual(broker.forwarded, [
        { operation: "ScroNode", variables: { id: "PR_1" } },
        { operation: "ScroPullRequest", variables: { owner: "octo", name: "repo", number: 12 } },
        { operation: "ScroIssueLabels", variables: { owner: "octo", name: "repo", number: 3 } },
        { operation: "GET /repos/octo/repo", variables: {} },
        { operation: "ScroLabelNames", variables: { ids: ["LA_2", "LA_1"] } },
        { operation: "GET /repos/octo/repo/releases/7", variables: {} },
        { operation: "ScroRefCommit", variables: { owner: "octo", name: "repo", ref: "refs/tags/v1" } },
        { operation: "ScroCommitExists", variables: { owner: "octo", name: "repo", oid: head } },
        { operation: "ScroViewer", variables: {} },
      ])
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("spar-07 H8: GETs the compare of two commits through a shipped fetch path", () =>
    Effect.gen(function* () {
      const base = "b".repeat(40)
      const files = [
        { filename: "src/a.ts", status: "modified", additions: 1, deletions: 1, changes: 2, patch: "@@ -1 +1 @@\n-a\n+b" },
        { filename: "logo.png", previous_filename: "old.png", status: "renamed", additions: 0, deletions: 0, changes: 0 },
      ]
      const { broker, resolver } = yield* overBroker((call) =>
        call.operation === `GET /repos/octo/repo/compare/${base}...${head}`
          ? { json: { status: "ahead", files, commits: [] } }
          : { json: { message: "Not Found" }, status: 404 },
      )
      assert.deepStrictEqual(yield* resolver.diff("octo/repo", base, head), {
        files: [
          { path: "src/a.ts", status: "modified", additions: 1, deletions: 1, patch: "@@ -1 +1 @@\n-a\n+b" },
          { path: "logo.png", previousPath: "old.png", status: "renamed", additions: 0, deletions: 0 },
        ],
        complete: true,
      })
      assert.strictEqual((yield* failure(resolver.diff("octo/repo", head, base))).reason, "not-found")
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("spar-08 §5: never sends a query string or fragment on a fetch GET", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(() => ({ json: {} }))
      const config = yield* makeBrokerFetchConfig({ url, secret: Redacted.make(brokerSecret), credentialId })
      const rest = brokerRest(config)(credentialId)
      for (const path of [`/repos/octo/repo/compare/${head}...${head}?page=2`, "/repos/octo/repo/releases/7?", "/repos/octo/repo/releases/7#x"]) {
        assert.strictEqual((yield* Effect.flip(rest(path))).reason, "unavailable", path)
      }
      assert.deepStrictEqual(broker.forwarded, [])
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live.each([
    { status: 403, error: "a fetch GET URL carries no query string" },
    { status: 429, error: "fetch GET budget exhausted" },
    { status: 503, error: "audit log unavailable" },
  ])("spar-08 §5: the proxy process's $status \"$error\" on a fetch GET fails the lookup", ({ status, error }) =>
    Effect.gen(function* () {
      const { broker, resolver } = yield* overBroker(() => ({ brokerStatus: status, error }))
      assert.strictEqual((yield* failure(resolver.diff("octo/repo", "b".repeat(40), head))).reason, "unavailable")
      assert.strictEqual((yield* failure(resolver.release("octo/repo", 7))).reason, "unavailable")
      // One try each: nothing retries inside the lookup.
      assert.strictEqual(broker.forwarded.length, 2)
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("persona-02 §1: reads an issue's or PR's title and body through the persisted query", () =>
    Effect.gen(function* () {
      const { broker, resolver } = yield* overBroker(
        github({
          ScroIssueText: (v) =>
            v["number"] === 3 ? { repository: { issueOrPullRequest: { title: "CI fails", body: "Fix it" } } } : { repository: { issueOrPullRequest: null } },
        }),
      )
      assert.deepStrictEqual(yield* resolver.issueText("octo/repo", 3), { title: "CI fails", body: "Fix it" })
      assert.strictEqual((yield* failure(resolver.issueText("octo/repo", 4))).reason, "not-found")
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("persona-02 §1: GETs a workflow's file path by its id through a shipped fetch path", () =>
    Effect.gen(function* () {
      const { broker, resolver } = yield* overBroker((call) =>
        call.operation === "GET /repos/octo/repo/actions/workflows/4242"
          ? { json: { id: 4242, name: "Release", path: ".github/workflows/release.yml", state: "active" } }
          : call.operation === "GET /repos/octo/repo/actions/workflows/7"
            ? { json: { id: 8, name: "Other", path: ".github/workflows/other.yml", state: "active" } }
            : { json: { message: "Not Found" }, status: 404 },
      )
      assert.strictEqual(yield* resolver.workflowFile("octo/repo", 4242), ".github/workflows/release.yml")
      assert.strictEqual((yield* failure(resolver.workflowFile("octo/repo", 5))).reason, "not-found")
      // An answer for another workflow is no answer.
      assert.strictEqual((yield* failure(resolver.workflowFile("octo/repo", 7))).reason, "unavailable")
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("C231: GETs a review's author by its id through a shipped fetch path, a bot's as name[bot]", () =>
    Effect.gen(function* () {
      const { broker, resolver } = yield* overBroker((call) =>
        call.operation === "GET /repos/octo/repo/pulls/12/reviews/501"
          ? { json: { id: 501, user: { login: "coderabbitai[bot]", type: "Bot" }, state: "COMMENTED" } }
          : call.operation === "GET /repos/octo/repo/pulls/12/reviews/502"
            ? { json: { id: 502, user: { login: "Ada", type: "User" }, state: "APPROVED" } }
            : call.operation === "GET /repos/octo/repo/pulls/12/reviews/503"
              ? { json: { id: 503, user: null, state: "APPROVED" } }
              : { json: { message: "Not Found" }, status: 404 },
      )
      assert.strictEqual(yield* resolver.reviewAuthor("octo/repo", 12, 501), "coderabbitai[bot]")
      assert.strictEqual(yield* resolver.reviewAuthor("octo/repo", 12, 502), "ada")
      assert.strictEqual((yield* failure(resolver.reviewAuthor("octo/repo", 12, 503))).reason, "unavailable")
      assert.strictEqual((yield* failure(resolver.reviewAuthor("octo/repo", 12, 504))).reason, "not-found")
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("C-comment-delete-conditions: GETs issue, review and commit comment authors through shipped fetch paths", () =>
    Effect.gen(function* () {
      const { broker, resolver } = yield* overBroker((call) => {
        switch (call.operation) {
          case "GET /repos/octo/repo/issues/comments/101":
            return { json: { id: 101, user: { login: "Ada", type: "User" } } }
          case "GET /repos/octo/repo/pulls/comments/201":
            return { json: { id: 201, user: { login: "coderabbitai[bot]", type: "Bot" } } }
          case "GET /repos/octo/repo/comments/301":
            return { json: { id: 301, user: { login: "octocat", type: "User" } } }
          case "GET /repos/octo/repo/issues/comments/102":
            return { json: { id: 102, user: null } }
          case "GET /repos/octo/repo/issues/comments/103":
            return { json: { id: 999, user: { login: "wrong", type: "User" } } }
          default:
            return { json: { message: "Not Found" }, status: 404 }
        }
      })
      assert.strictEqual(yield* resolver.commentAuthor("octo/repo", "issue", 101), "ada")
      assert.strictEqual(yield* resolver.commentAuthor("octo/repo", "review", 201), "coderabbitai[bot]")
      assert.strictEqual(yield* resolver.commentAuthor("octo/repo", "commit", 301), "octocat")
      assert.strictEqual((yield* failure(resolver.commentAuthor("octo/repo", "issue", 102))).reason, "unavailable")
      assert.strictEqual((yield* failure(resolver.commentAuthor("octo/repo", "issue", 103))).reason, "unavailable")
      assert.strictEqual((yield* failure(resolver.commentAuthor("octo/repo", "issue", 404))).reason, "not-found")
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("C-comment-delete-conditions: reads comment authors from GraphQL ScroNode fragments", () =>
    Effect.gen(function* () {
      const { broker, resolver } = yield* overBroker((call) => {
        if (call.operation === "ScroNode" && call.variables?.["id"] === "IC_1") {
          return {
            json: {
              data: {
                node: {
                  __typename: "IssueComment",
                  repository: { nameWithOwner: "Octo/Repo" },
                  issue: { number: 12 },
                  author: { __typename: "Bot", login: "dependabot" },
                },
              },
            },
          }
        }
        return { json: { data: { node: null } } }
      })
      assert.deepStrictEqual(yield* resolver.node("IC_1"), {
        type: "IssueComment",
        repo: "octo/repo",
        number: 12,
        author: "dependabot[bot]",
      })
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("D178: GETs a variable where it lives through a shipped fetch path", () =>
    Effect.gen(function* () {
      const values: Record<string, string> = {
        "GET /repos/octo/repo/actions/variables/DEPLOY_HOST": "https://deploy.acme.dev",
        "GET /repos/octo/repo/environments/prod%20eu/variables/DEPLOY_HOST": "prod.acme.dev",
        "GET /orgs/octo/agents/variables/API_URL": "https://api.acme.dev",
      }
      const { broker, resolver } = yield* overBroker((call) => {
        const value = values[call.operation]
        return value === undefined
          ? { json: { message: "Not Found" }, status: 404 }
          : { json: { name: call.operation.slice(call.operation.lastIndexOf("/") + 1), value, created_at: "x" } }
      })
      assert.strictEqual(
        yield* resolver.variable({ store: "actions", repo: "octo/repo", name: "DEPLOY_HOST" }),
        "https://deploy.acme.dev",
      )
      assert.strictEqual(
        yield* resolver.variable({ store: "actions", repo: "octo/repo", environment: "prod eu", name: "DEPLOY_HOST" }),
        "prod.acme.dev",
      )
      assert.strictEqual(yield* resolver.variable({ store: "agents", org: "octo", name: "API_URL" }), "https://api.acme.dev")
      assert.deepStrictEqual(yield* failure(resolver.variable({ store: "actions", repo: "octo/repo", name: "NEW" })), {
        lookup: "variable",
        key: "actions octo/repo NEW",
        reason: "not-found",
      })
      assert.deepStrictEqual(broker.refused, [])
      // A path no shipped glob matches never leaves the proxy process.
      const slash = yield* failure(resolver.variable({ store: "actions", repo: "octo/repo", environment: "a/b", name: "X" }))
      assert.strictEqual(slash.reason, "unavailable")
      assert.strictEqual(broker.refused.length, 1)
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("D178: reads the commit a ref points at, peeling an annotated tag once", () =>
    Effect.gen(function* () {
      const targets: Record<string, object | null> = {
        "refs/heads/staging": { __typename: "Commit", oid: head },
        "refs/tags/v1": { __typename: "Tag", oid: "c".repeat(40), target: { __typename: "Commit", oid: "d".repeat(40) } },
        "refs/tags/tree": { __typename: "Tag", oid: "c".repeat(40), target: { __typename: "Tree", oid: "e".repeat(40) } },
        "refs/heads/empty": null,
      }
      const { broker, resolver } = yield* overBroker(
        github({
          ScroRefCommit: (variables) => {
            const ref = String(variables["ref"])
            const prefix = ref.startsWith("refs/tags/") ? "refs/tags/" : "refs/heads/"
            return {
              repository: { ref: ref in targets ? { prefix, name: ref.slice(prefix.length), target: targets[ref] } : null },
            }
          },
        }),
      )
      assert.strictEqual(yield* resolver.refCommit("octo/repo", "refs/heads/staging"), head)
      assert.strictEqual(yield* resolver.refCommit("octo/repo", "refs/tags/v1"), "d".repeat(40))
      // A ref that points at no commit is not a missing ref: a release onto that tag must not fall back to its target.
      for (const ref of ["refs/tags/tree", "refs/heads/empty"]) {
        assert.strictEqual((yield* failure(resolver.refCommit("octo/repo", ref))).reason, "unavailable", ref)
      }
      assert.strictEqual((yield* failure(resolver.refCommit("octo/repo", "refs/heads/gone"))).reason, "not-found")
      assert.deepStrictEqual(broker.forwarded[0], {
        operation: "ScroRefCommit",
        variables: { owner: "octo", name: "repo", ref: "refs/heads/staging" },
      })
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("C225: reads a PR's state, auto-merge, head branch and labels with one REST GET, and the merge queue with GraphQL", () =>
    Effect.gen(function* () {
      const pull = (number: number, fields: object) => () => ({
        number,
        state: "open",
        merged: false,
        head: { ref: "fix", repo: { full_name: "Ada/Repo" } },
        base: { repo: { full_name: "Octo/Repo" } },
        auto_merge: null,
        labels: [],
        ...fields,
      })
      const answers = github({
          "GET /repos/octo/repo/pulls/1": pull(1, { auto_merge: { merge_method: "squash" }, labels: [{ name: "merge-me" }] }),
          "GET /repos/octo/repo/pulls/2": pull(2, { head: { ref: "fix", repo: null } }),
          "GET /repos/octo/repo/pulls/3": pull(3, { state: "closed", merged: true, head: { ref: "done", repo: { full_name: "octo/repo" } } }),
          "GET /repos/octo/repo/pulls/4": pull(4, { state: "draft" }),
          "GET /repos/octo/repo/pulls/6": pull(9, {}),
          ScroPullRequestInMergeQueue: (variables) => ({
            repository: { pullRequest: variables["number"] === 2 ? { isInMergeQueue: true } : variables["number"] === 1 ? { isInMergeQueue: false } : null },
          }),
        })
      const { broker, resolver } = yield* overBroker((call) =>
        call.operation === "GET /repos/octo/repo/pulls/5" ? { json: { message: "Not Found" }, status: 404 } : answers(call),
      )
      assert.deepStrictEqual(yield* resolver.pullRequestAutoMerge("octo/repo", 1), {
        state: "open",
        autoMerge: true,
        headRepo: "ada/repo",
        headBranch: "fix",
        labels: ["merge-me"],
      })
      assert.deepStrictEqual(yield* resolver.pullRequestAutoMerge("octo/repo", 2), { state: "open", autoMerge: false, headBranch: "fix", labels: [] })
      assert.deepStrictEqual(yield* resolver.pullRequestAutoMerge("octo/repo", 3), {
        state: "merged",
        autoMerge: false,
        headRepo: "octo/repo",
        headBranch: "done",
        labels: [],
      })
      assert.strictEqual((yield* failure(resolver.pullRequestAutoMerge("octo/repo", 4))).reason, "unavailable")
      assert.strictEqual((yield* failure(resolver.pullRequestAutoMerge("octo/repo", 5))).reason, "not-found")
      // Only the PR asked for: a renumbered answer is no answer.
      assert.strictEqual((yield* failure(resolver.pullRequestAutoMerge("octo/repo", 6))).reason, "unavailable")
      assert.isTrue(yield* resolver.pullRequestInMergeQueue("octo/repo", 2))
      assert.isFalse(yield* resolver.pullRequestInMergeQueue("octo/repo", 1))
      assert.strictEqual((yield* failure(resolver.pullRequestInMergeQueue("octo/repo", 7))).reason, "not-found")
      assert.deepStrictEqual(broker.forwarded.slice(0, 1), [{ operation: "GET /repos/octo/repo/pulls/1", variables: {} }])
      assert.deepStrictEqual(
        broker.forwarded.find((call) => call.operation === "ScroPullRequestInMergeQueue"),
        { operation: "ScroPullRequestInMergeQueue", variables: { owner: "octo", name: "repo", number: 2 } },
      )
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("D123: reads a workflow run by its page URL and accepts only that run of that repo", () =>
    Effect.gen(function* () {
      const run = (databaseId: number, fields: object) => ({
        __typename: "WorkflowRun",
        databaseId,
        event: "push",
        file: { path: ".github/workflows/deploy.yml" },
        checkSuite: { branch: { name: "main", prefix: "refs/heads/" }, repository: { nameWithOwner: "Octo/Repo" } },
        ...fields,
      })
      const answers: Record<string, object> = {
        "https://github.com/octo/repo/actions/runs/123": run(123, {
          workflow: { name: "Deploy", resourcePath: "/Octo/Repo/actions/workflows/deploy.yml" },
          checkSuite: {
            branch: { name: "main", prefix: "refs/heads/" },
            repository: { nameWithOwner: "Octo/Repo" },
            matchingPullRequests: { nodes: [{ number: 42, headRepository: { nameWithOwner: "Octo/Repo" } }] },
          },
        }),
        "https://github.com/octo/repo/actions/runs/124": run(124, { checkSuite: { branch: null, repository: { nameWithOwner: "octo/repo" } } }),
        "https://github.com/octo/repo/actions/runs/125": run(125, { checkSuite: { branch: null, repository: { nameWithOwner: "octo/moved" } } }),
        "https://github.com/octo/repo/actions/runs/126": run(1, {}),
        "https://github.com/octo/repo/actions/runs/130": run(130, { checkSuite: { branch: { name: "v1.2.0", prefix: "refs/tags/" }, repository: { nameWithOwner: "octo/repo" } } }),
        "https://github.com/octo/repo/actions/runs/127": run(127, { file: null }),
        // CodeQL default setup's run, as GitHub answers it for pydantic/pydantic-ai run 45916460428.
        "https://github.com/octo/repo/actions/runs/131": run(131, {
          event: "dynamic",
          file: null,
          workflow: { resourcePath: "/Octo/Repo/actions/workflows/github-code-scanning/codeql" },
          checkSuite: { branch: null, repository: { nameWithOwner: "octo/repo" } },
        }),
        "https://github.com/octo/repo/actions/runs/132": run(132, { file: null, workflow: { resourcePath: "/octo/other/actions/workflows/x" } }),
        "https://github.com/octo/repo/actions/runs/133": run(133, {
          checkSuite: {
            branch: { name: "fork-branch", prefix: "refs/heads/" },
            repository: { nameWithOwner: "octo/repo" },
            matchingPullRequests: { nodes: [{ number: 99, headRepository: { nameWithOwner: "someone/repo" } }] },
          },
        }),
        "https://github.com/octo/repo/actions/runs/128": { __typename: "CheckRun" },
      }
      const { broker, resolver } = yield* overBroker(
        github({ ScroWorkflowRun: (variables) => ({ resource: answers[String(variables["url"])] ?? null }) }),
      )
      assert.deepStrictEqual(yield* resolver.workflowRun("octo/repo", 123), {
        event: "push",
        path: ".github/workflows/deploy.yml",
        workflowName: "Deploy",
        ref: { name: "main", tag: false },
        pr: 42,
      })
      // Fork PRs are excluded from `pr` (only same-repo open PRs qualify).
      assert.deepStrictEqual(yield* resolver.workflowRun("octo/repo", 133), {
        event: "push",
        path: ".github/workflows/deploy.yml",
        ref: { name: "fork-branch", tag: false },
      })
      // A tag's run: its check suite names the tag's ref (checked against GitHub on pydantic/pydantic-ai's v2.76.0 run).
      assert.deepStrictEqual(yield* resolver.workflowRun("octo/repo", 130), {
        event: "push",
        path: ".github/workflows/deploy.yml",
        ref: { name: "v1.2.0", tag: true },
      })
      assert.deepStrictEqual(yield* resolver.workflowRun("octo/repo", 124), { event: "push", path: ".github/workflows/deploy.yml" })
      // A run without a file names its workflow by the path under the repo's actions/workflows/.
      assert.deepStrictEqual(yield* resolver.workflowRun("octo/repo", 131), { event: "dynamic", path: "github-code-scanning/codeql" })
      for (const id of [125, 126, 127, 128, 129, 132]) {
        assert.strictEqual((yield* failure(resolver.workflowRun("octo/repo", id))).reason, "not-found", String(id))
      }
      assert.deepStrictEqual(broker.forwarded[0], {
        operation: "ScroWorkflowRun",
        variables: { url: "https://github.com/octo/repo/actions/runs/123" },
      })
      assert.deepStrictEqual(broker.refused, [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  const nodes: ReadonlyArray<{ readonly node: object; readonly info: object }> = [
    { node: { __typename: "Repository", nameWithOwner: "Octo/Repo" }, info: { type: "Repository", repo: "octo/repo" } },
    {
      node: { __typename: "Ref", prefix: "refs/heads/", name: "main", repository: { nameWithOwner: "o/r" } },
      info: { type: "Ref", repo: "o/r", name: "refs/heads/main" },
    },
    {
      node: { __typename: "Label", name: "Bug", repository: { nameWithOwner: "o/r" } },
      info: { type: "Label", repo: "o/r", name: "Bug" },
    },
    { node: { __typename: "User", login: "Ada" }, info: { type: "User", login: "ada" } },
    { node: { __typename: "Organization", login: "Octo" }, info: { type: "Organization", login: "octo" } },
    { node: { __typename: "Environment", name: "prod" }, info: { type: "Environment", name: "prod" } },
    {
      node: { __typename: "IssueComment", repository: { nameWithOwner: "o/r" }, issue: { number: 3 } },
      info: { type: "IssueComment", repo: "o/r", number: 3 },
    },
    {
      node: { __typename: "PullRequestReview", repository: { nameWithOwner: "o/r" }, pullRequest: { number: 9 } },
      info: { type: "PullRequestReview", repo: "o/r", number: 9 },
    },
    {
      node: { __typename: "DiscussionComment", discussion: { number: 4, repository: { nameWithOwner: "o/r" } } },
      info: { type: "DiscussionComment", repo: "o/r", number: 4 },
    },
    { node: { __typename: "DiscussionComment", discussion: null }, info: { type: "DiscussionComment" } },
    {
      node: { __typename: "WorkflowRun", checkSuite: { repository: { nameWithOwner: "o/r" } } },
      info: { type: "WorkflowRun", repo: "o/r" },
    },
    {
      node: { __typename: "BranchProtectionRule", protectedRepository: { nameWithOwner: "o/r" } },
      info: { type: "BranchProtectionRule", repo: "o/r" },
    },
    {
      node: { __typename: "RepositoryRuleset", source: { __typename: "Repository", nameWithOwner: "o/r" } },
      info: { type: "RepositoryRuleset", repo: "o/r" },
    },
    {
      node: { __typename: "RepositoryRuleset", source: { __typename: "Organization", login: "Octo" } },
      info: { type: "RepositoryRuleset", login: "octo" },
    },
    {
      node: { __typename: "RepositoryRuleset", source: { __typename: "Enterprise" } },
      info: { type: "RepositoryRuleset" },
    },
  ]

  it.live.each(nodes)("maps a $node.__typename node", ({ node, info }) =>
    Effect.gen(function* () {
      const { resolver } = yield* overBroker(github({ ScroNode: () => ({ node }) }))
      assert.deepStrictEqual(yield* resolver.node("N_1"), info)
    }),
  )

  it.live("reads whether the object is a commit", () =>
    Effect.gen(function* () {
      const objects: Record<string, unknown> = { [head]: { __typename: "Commit" }, ["c".repeat(40)]: { __typename: "Tree" } }
      const { resolver } = yield* overBroker(
        github({ ScroCommitExists: (v) => ({ repository: { object: objects[String(v["oid"])] ?? null } }) }),
      )
      assert.isTrue(yield* resolver.commitExists("o/r", head))
      assert.isFalse(yield* resolver.commitExists("o/r", "c".repeat(40)))
      assert.isFalse(yield* resolver.commitExists("o/r", "d".repeat(40)))
    }),
  )

  it.live("fetches each answer once per resolver, concurrent callers included", () =>
    Effect.gen(function* () {
      const { broker, resolver } = yield* overBroker(
        github({
          "GET /repos/o/r": () => ({ full_name: "o/r", default_branch: "main" }),
          "GET /repos/o/other": () => ({ full_name: "o/other", default_branch: "main" }),
        }),
      )
      const branches = yield* Effect.all(
        [resolver.defaultBranch("o/r"), resolver.defaultBranch("o/r"), resolver.defaultBranch("o/r")],
        { concurrency: "unbounded" },
      )
      assert.deepStrictEqual(branches, ["main", "main", "main"])
      yield* resolver.defaultBranch("o/r")
      yield* Effect.flip(resolver.node("N_9"))
      yield* Effect.flip(resolver.node("N_9"))
      yield* resolver.defaultBranch("o/other")
      assert.deepStrictEqual(
        broker.forwarded.map((call) => call.operation),
        ["GET /repos/o/r", "ScroNode", "GET /repos/o/other"],
      )
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  const failures: ReadonlyArray<{
    readonly name: string
    readonly reply: FakeReply
    readonly reason: ResolverError["reason"]
  }> = [
    { name: "GraphQL NOT_FOUND", reply: { json: { data: { repository: null }, errors: [{ type: "NOT_FOUND" }] } }, reason: "not-found" },
    { name: "a GraphQL rate limit", reply: { json: { errors: [{ type: "RATE_LIMITED" }] } }, reason: "unavailable" },
    {
      name: "GraphQL errors next to data",
      reply: { json: { data: { repository: { pullRequest: null } }, errors: [{ message: "Something went wrong" }] } },
      reason: "unavailable",
    },
    { name: "a repo the token cannot see", reply: { json: { data: { repository: null } } }, reason: "not-found" },
    { name: "no such pull request", reply: { json: { data: { repository: { pullRequest: null } } } }, reason: "not-found" },
    { name: "GitHub answering 502", reply: { json: { message: "Server Error" }, status: 502 }, reason: "unavailable" },
    { name: "GitHub answering 401", reply: { json: { message: "Bad credentials" }, status: 401 }, reason: "unavailable" },
    { name: "a locked vault", reply: { brokerStatus: 503, error: "vault locked" }, reason: "unavailable" },
    { name: "an envelope that does not decode", reply: { brokerBody: '{"status":"200"}' }, reason: "unavailable" },
    { name: "a body that is not JSON", reply: { text: "<html>unicorn</html>" }, reason: "unavailable" },
    { name: "an answer without data", reply: { json: {} }, reason: "unavailable" },
    {
      name: "a head that is not a SHA",
      reply: {
        json: {
          data: {
            repository: {
              pullRequest: { title: "t", baseRefName: "main", headRefOid: "main", labels: labels() },
            },
          },
        },
      },
      reason: "unavailable",
    },
    {
      name: "more labels than one page",
      reply: {
        json: {
          data: {
            repository: {
              pullRequest: { title: "t", baseRefName: "main", headRefOid: head, labels: { totalCount: 101, nodes: [] } },
            },
          },
        },
      },
      reason: "unavailable",
    },
    {
      name: "a null label in the page",
      reply: {
        json: {
          data: {
            repository: {
              pullRequest: { title: "t", baseRefName: "main", headRefOid: head, labels: { totalCount: 1, nodes: [null] } },
            },
          },
        },
      },
      reason: "unavailable",
    },
  ]

  it.live.each(failures)("fails the lookup on $name", ({ reply, reason }) =>
    Effect.gen(function* () {
      const { resolver } = yield* overBroker(() => reply)
      assert.deepStrictEqual(yield* failure(resolver.pullRequest("o/r", 12)), {
        lookup: "pullRequest",
        key: "o/r#12",
        reason,
      })
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("fails the lookup when the proxy process does not answer in time", () =>
    Effect.gen(function* () {
      const { resolver } = yield* overBroker(() => "hang", Duration.millis(200))
      assert.strictEqual((yield* failure(resolver.viewer())).reason, "unavailable")
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("fails the lookup when the proxy process is unreachable", () =>
    Effect.gen(function* () {
      const config = yield* makeBrokerFetchConfig({
        url: "http://127.0.0.1:1",
        secret: Redacted.make(brokerSecret),
        credentialId,
      })
      const resolver = brokerResolver(brokerGraphql(config), brokerRest(config), single)
      assert.strictEqual((yield* failure(resolver.defaultBranch("o/r"))).reason, "unavailable")
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("fails the lookup when the proxy process refuses the secret or the credential", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(github({ ScroViewer: () => ({ viewer: { login: "ada" } }) }))
      for (const settings of [
        { secret: "another-secret-of-at-least-32-characters", credentialId },
        { secret: brokerSecret, credentialId: "github-other" },
      ]) {
        const config = yield* makeBrokerFetchConfig({ url, secret: Redacted.make(settings.secret), credentialId: settings.credentialId })
        const lookups = lookupCredentials({}, settings.credentialId)
        assert.strictEqual(
          (yield* failure(brokerResolver(brokerGraphql(config), brokerRest(config), lookups).viewer())).reason,
          "unavailable",
        )
      }
      assert.deepStrictEqual(
        broker.refused.map((r) => r.status),
        [401, 403],
      )
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("fails labelNames on an id that is not a label", () =>
    Effect.gen(function* () {
      const { resolver } = yield* overBroker(
        github({ ScroLabelNames: () => ({ nodes: [{ id: "LA_1", name: "bug" }, {}] }) }),
      )
      assert.deepStrictEqual(yield* failure(resolver.labelNames(["LA_1", "PR_1"])), {
        lookup: "labelNames",
        key: "LA_1,PR_1",
        reason: "not-found",
      })
      assert.include((yield* TestConsole.logLines).map(String).join("\n"), "no label PR_1")
      assert.deepStrictEqual(yield* resolver.labelNames([]), [])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("spar-05 §3: fails a release GitHub does not have, and one that is another release", () =>
    Effect.gen(function* () {
      const { resolver } = yield* overBroker((call) =>
        call.operation === "GET /repos/o/r/releases/8"
          ? { json: { id: 9, tag_name: "v2", target_commitish: "main", draft: false, assets: [] } }
          : { json: { message: "Not Found" }, status: 404 },
      )
      assert.deepStrictEqual(yield* failure(resolver.release("o/r", 7)), {
        lookup: "release",
        key: "o/r/7",
        reason: "not-found",
      })
      assert.strictEqual((yield* failure(resolver.release("o/r", 8))).reason, "unavailable")
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("spar-05 §3: reads a ref's commit only for the ref asked for", () =>
    Effect.gen(function* () {
      const ref = (prefix: string, name: string, target: object | null) => ({ ref: { prefix, name, target } })
      const answers: Record<string, object> = {
        "refs/heads/main": ref("refs/heads/", "main", { __typename: "Commit", oid: head }),
        "refs/tags/v1": ref("refs/heads/", "v1", { __typename: "Commit", oid: head }),
        "refs/tags/tree": ref("refs/tags/", "tree", { __typename: "Tree", oid: head }),
        "refs/tags/gone": { ref: null },
      }
      const { resolver } = yield* overBroker(
        github({ ScroRefCommit: (variables) => ({ repository: answers[String(variables["ref"])] }) }),
      )
      assert.strictEqual(yield* resolver.refCommit("o/r", "refs/heads/main"), head)
      assert.strictEqual((yield* failure(resolver.refCommit("o/r", "refs/tags/v1"))).reason, "not-found")
      assert.strictEqual((yield* failure(resolver.refCommit("o/r", "refs/tags/tree"))).reason, "unavailable")
      assert.strictEqual((yield* failure(resolver.refCommit("o/r", "refs/tags/gone"))).reason, "not-found")
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("logs why a lookup failed, never the secret", () =>
    Effect.gen(function* () {
      const { resolver } = yield* overBroker(() => ({ brokerStatus: 503, error: "vault locked" }))
      yield* Effect.flip(resolver.defaultBranch("o/r"))
      const lines = (yield* TestConsole.logLines).map(String).join("\n")
      assert.include(lines, "read-through defaultBranch o/r failed: proxy process answered 503: vault locked")
      assert.notInclude(lines, brokerSecret)
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("names the limit that refused a lookup, and when it frees up: GitHub's rate limit, the fetch budget", () =>
    Effect.gen(function* () {
      const spent = { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1795709301", "x-ratelimit-resource": "core" }
      const { resolver } = yield* overBroker((call): FakeReply => {
        switch (call.operation) {
          case "GET /repos/o/primary":
            return { json: { message: "API rate limit exceeded" }, status: 403, headers: spent }
          case "GET /repos/o/secondary":
            return { json: { message: "secondary rate limit" }, status: 403, headers: { "retry-after": "30" } }
          case "GET /repos/o/bare":
            return { json: { message: "Too Many Requests" }, status: 429 }
          case "GET /repos/o/forbidden":
            return { json: { message: "Resource not accessible" }, status: 403 }
          default:
            return { brokerStatus: 429, error: "fetch GET budget exhausted", retryAfter: "7" }
        }
      })
      const flip = (repo: string) => Effect.flip(resolver.defaultBranch(repo))
      const before = Date.now()
      const primary = yield* flip("o/primary")
      assert.deepStrictEqual([primary.detail, primary.retryAt], ["GitHub's rate limit for the vaulted token is spent", 1795709301000])
      const near = (error: ResolverError, seconds: number) =>
        error.retryAt !== undefined && error.retryAt >= before + seconds * 1000 && error.retryAt <= Date.now() + seconds * 1000
      const secondary = yield* flip("o/secondary")
      assert.isTrue(secondary.detail === "GitHub's rate limit for the vaulted token is spent" && near(secondary, 30), secondary.message)
      assert.isTrue(near(yield* flip("o/bare"), 60))
      const forbidden = yield* flip("o/forbidden")
      assert.deepStrictEqual([forbidden.reason, forbidden.detail, forbidden.retryAt], ["unavailable", "GitHub answered 403", undefined])
      const budget = yield* flip("o/budget")
      assert.isTrue(budget.detail === "the fetch budget of the gate on the proxy process is spent" && near(budget, 7), budget.message)
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("names GitHub's rate limit and reset time on GraphQL 200-with-errors and 403/429 answers", () =>
    Effect.gen(function* () {
      const spent = { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1795709301", "x-ratelimit-resource": "graphql" }
      const { resolver } = yield* overBroker((call): FakeReply => {
        switch (call.variables["id"]) {
          case "N_200":
            return { json: { errors: [{ type: "RATE_LIMIT", message: "API rate limit already exceeded" }] }, status: 200, headers: spent }
          case "N_200_RETRY_AFTER":
            return { json: { errors: [{ type: "RATE_LIMITED", message: "secondary rate limit" }] }, status: 200, headers: { "retry-after": "25" } }
          case "N_200_NO_HEADER":
            return { json: { errors: [{ type: "RATE_LIMIT", message: "API rate limit exceeded" }] }, status: 200 }
          case "N_403":
            return { json: { message: "API rate limit exceeded" }, status: 403, headers: spent }
          case "N_403_RETRY":
            return { json: { message: "secondary rate limit" }, status: 403, headers: { "retry-after": "30" } }
          case "N_429":
            return { json: { message: "Too Many Requests" }, status: 429 }
          default:
            return { json: { message: "Resource not accessible" }, status: 403 }
        }
      })
      const flip = (id: string) => Effect.flip(resolver.node(id))
      const before = Date.now()
      const near = (error: ResolverError, seconds: number) =>
        error.retryAt !== undefined && error.retryAt >= before + seconds * 1000 && error.retryAt <= Date.now() + seconds * 1000
      const ok200 = yield* flip("N_200")
      assert.deepStrictEqual([ok200.reason, ok200.detail, ok200.retryAt], ["unavailable", "GitHub's rate limit for the vaulted token is spent", 1795709301000])
      const ok200Retry = yield* flip("N_200_RETRY_AFTER")
      assert.isTrue(ok200Retry.detail === "GitHub's rate limit for the vaulted token is spent" && near(ok200Retry, 25), ok200Retry.message)
      const ok200Bare = yield* flip("N_200_NO_HEADER")
      assert.deepStrictEqual([ok200Bare.reason, ok200Bare.detail, ok200Bare.retryAt], ["unavailable", "GitHub's rate limit for the vaulted token is spent", undefined])
      const s403 = yield* flip("N_403")
      assert.deepStrictEqual([s403.reason, s403.detail, s403.retryAt], ["unavailable", "GitHub's rate limit for the vaulted token is spent", 1795709301000])
      const s403Retry = yield* flip("N_403_RETRY")
      assert.isTrue(s403Retry.detail === "GitHub's rate limit for the vaulted token is spent" && near(s403Retry, 30), s403Retry.message)
      assert.isTrue(near(yield* flip("N_429"), 60))
      const forbidden = yield* flip("N_FORBIDDEN")
      assert.deepStrictEqual([forbidden.reason, forbidden.detail, forbidden.retryAt], ["unavailable", "GitHub answered 403", undefined])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("marks a proxy 403 refusal as non-retryable", () =>
    Effect.gen(function* () {
      const { resolver } = yield* overBroker(() => ({ brokerStatus: 403, error: "forbidden" }))
      const error = yield* Effect.flip(resolver.defaultBranch("o/r"))
      assert.deepStrictEqual([error.reason, error.detail, error.retryable], ["unavailable", "proxy process answered 403: forbidden", false])
    }).pipe(Effect.provide(TestConsole.layer)),
  )
})

describe("brokerResolver: the workflow scan's repos (spar-07 H9)", () => {
  it.live("lists an owner's repos the token can push to, page by page, and fails for a missing owner", () =>
    Effect.gen(function* () {
      const page = (nodes: ReadonlyArray<readonly [string, string | null]>, endCursor: string | null) => ({
        repositoryOwner: {
          repositories: {
            pageInfo: { hasNextPage: endCursor !== null, endCursor },
            nodes: nodes.map(([nameWithOwner, viewerPermission]) => ({ nameWithOwner, viewerPermission })),
          },
        },
      })
      const { broker, resolver } = yield* overBroker(
        github({
          ScroOwnerRepos: (v) =>
            v["login"] !== "octo"
              ? { repositoryOwner: null }
              : v["after"] === undefined
                ? page([["Octo/Hello", "WRITE"], ["octo/docs", "READ"]], "Mg")
                : page([["octo/web", "ADMIN"], ["octo/old", null]], null),
        }),
      )
      assert.deepStrictEqual(yield* resolver.ownerRepos("octo"), ["octo/hello", "octo/web"])
      assert.deepStrictEqual(
        broker.forwarded.map((call) => call.variables),
        [{ login: "octo" }, { login: "octo", after: "Mg" }],
      )
      assert.strictEqual((yield* failure(resolver.ownerRepos("nobody"))).reason, "not-found")
    }).pipe(Effect.provide(TestConsole.layer)),
  )
})

describe("brokerResolver: what the approval page shows", () => {
  const filesPage = (
    paths: ReadonlyArray<string>,
    next: string | null,
    options: { readonly headRefOid?: string; readonly changeType?: string } = {},
  ) => ({
    repository: {
      pullRequest: {
        headRefOid: options.headRefOid ?? head,
        changedFiles: 3,
        additions: 30,
        deletions: 4,
        files: {
          pageInfo: { hasNextPage: next !== null, endCursor: next },
          nodes: paths.map((path) => ({ path, changeType: options.changeType ?? "MODIFIED" })),
        },
      },
    },
  })

  /** The head commit, with `.gitmodules` holding `text`, or with none. */
  const gitmodulesAt = (text?: string, blob: object = {}) => () => ({
    repository: {
      object: {
        __typename: "Commit",
        file: text === undefined ? null : { object: { __typename: "Blob", text, isTruncated: false, ...blob } },
      },
    },
  })

  it.live("reads a PR's files page by page", () =>
    Effect.gen(function* () {
      const { broker, resolver } = yield* overBroker(
        github({
          ScroPullRequestFiles: (v) =>
            v["after"] === undefined
              ? filesPage(["src/a.ts", "bun.lock"], "Mg")
              : filesPage(["docs/new.md"], null, { changeType: "RENAMED" }),
          ScroGitmodules: gitmodulesAt(),
        }),
      )
      assert.deepStrictEqual(yield* resolver.pullRequestFiles("octo/repo", 12), {
        headSha: head,
        changedFiles: 3,
        additions: 30,
        deletions: 4,
        paths: ["src/a.ts", "bun.lock", "docs/new.md"],
        renamed: 1,
        submodules: [],
        complete: true,
      })
      assert.deepStrictEqual(
        broker.forwarded.map((call) => call.variables),
        [
          { owner: "octo", name: "repo", number: 12 },
          { owner: "octo", name: "repo", number: 12, after: "Mg" },
          { owner: "octo", name: "repo", oid: head },
        ],
      )
      assert.deepStrictEqual(broker.refused, [])
    }),
  )

  it.live("spar-08 §6: names the changed paths the head's .gitmodules lists as submodules, and fails when it cannot read it", () =>
    Effect.gen(function* () {
      const gitmodules = '[submodule "vendor"]\n\tpath = vendor/lib\n\turl = https://github.com/octo/lib\n'
      const files = (answer: () => unknown) =>
        overBroker(github({ ScroPullRequestFiles: () => filesPage(["vendor/lib", "src/a.ts"], null), ScroGitmodules: answer }))
      const bumped = yield* files(gitmodulesAt(gitmodules))
      assert.deepStrictEqual((yield* bumped.resolver.pullRequestFiles("o/r", 1)).submodules, ["vendor/lib"])
      const truncated = yield* files(gitmodulesAt(gitmodules, { isTruncated: true }))
      assert.strictEqual((yield* failure(truncated.resolver.pullRequestFiles("o/r", 1))).reason, "unavailable")
      const binary = yield* files(gitmodulesAt(gitmodules, { text: null }))
      assert.strictEqual((yield* failure(binary.resolver.pullRequestFiles("o/r", 1))).reason, "unavailable")
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live(`stops after ${maxPullRequestFilePages} pages, and fails when the head moves between pages`, () =>
    Effect.gen(function* () {
      const endless = yield* overBroker(
        github({
          ScroPullRequestFiles: (v) => filesPage([`f${String(v["after"] ?? "0")}`], `${String(v["after"] ?? "0")}x`),
          ScroGitmodules: gitmodulesAt(),
        }),
      )
      const files = yield* endless.resolver.pullRequestFiles("o/r", 1)
      assert.strictEqual(files.complete, false)
      assert.strictEqual(files.paths.length, maxPullRequestFilePages)
      assert.strictEqual(endless.broker.forwarded.length, maxPullRequestFilePages + 1)

      const moving = yield* overBroker(
        github({
          ScroPullRequestFiles: (v) =>
            v["after"] === undefined ? filesPage(["a"], "Mg") : filesPage(["b"], null, { headRefOid: "c".repeat(40) }),
        }),
      )
      assert.deepStrictEqual(yield* failure(moving.resolver.pullRequestFiles("o/r", 1)), {
        lookup: "pullRequestFiles",
        key: "o/r#1",
        reason: "unavailable",
      })
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("reads CI at a commit: the combined state and the non-zero counts", () =>
    Effect.gen(function* () {
      const counts = (pairs: ReadonlyArray<readonly [string, number]>) => pairs.map(([state, count]) => ({ state, count }))
      const objects: Record<string, unknown> = {
        [head]: {
          __typename: "Commit",
          statusCheckRollup: {
            state: "FAILURE",
            contexts: {
              checkRunCountsByState: counts([["SUCCESS", 9], ["FAILURE", 1], ["IN_PROGRESS", 0], ["SKIPPED", 2]]),
              statusContextCountsByState: counts([["SUCCESS", 1], ["PENDING", 0]]),
            },
          },
        },
        ["b".repeat(40)]: { __typename: "Commit", statusCheckRollup: null },
        ["c".repeat(40)]: { __typename: "Tree" },
      }
      const { resolver } = yield* overBroker(
        github({ ScroCommitChecks: (v) => ({ repository: { object: objects[String(v["oid"])] ?? null } }) }),
      )
      assert.deepStrictEqual(yield* resolver.commitChecks("o/r", head), {
        state: "failure",
        counts: [
          { state: "success", count: 10 },
          { state: "failure", count: 1 },
          { state: "skipped", count: 2 },
        ],
      })
      assert.deepStrictEqual(yield* resolver.commitChecks("o/r", "b".repeat(40)), { state: "none", counts: [] })
      assert.strictEqual((yield* failure(resolver.commitChecks("o/r", "c".repeat(40)))).reason, "not-found")
      assert.strictEqual((yield* failure(resolver.commitChecks("o/r", "d".repeat(40)))).reason, "not-found")
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  type Entry = readonly [name: string, type: "blob" | "tree" | "commit", oid: string]
  const blob = (name: string, oid: string): Entry => [name, "blob", oid]
  const tree = (name: string, id: string): Entry => [name, "tree", id]

  /** GitHub answering the compare and tree queries over `trees`, tree id → entries (a tree's oid is its id). */
  const repoWithTrees = (trees: Readonly<Record<string, ReadonlyArray<Entry>>>, compare: Record<string, unknown> = {}) =>
    github({
      ScroCompare: (v) => ({
        repository: {
          ref: {
            compare: {
              status: "DIVERGED",
              aheadBy: 2,
              behindBy: 1,
              baseTarget: { oid: "c".repeat(40), tree: { id: "B0" } },
              headTarget: { oid: v["head"], tree: { id: "H0" } },
              commits: { nodes: [{ oid: head, messageHeadline: "Bump deps" }] },
              ...compare,
            },
          },
        },
      }),
      ScroTrees: (v) => ({
        nodes: (Array.isArray(v["ids"]) ? v["ids"] : []).map((id: unknown) => {
          const entries = trees[String(id)]
          return entries === undefined
            ? null
            : {
                id,
                entries: entries.map(([name, type, oid]) => ({ name, type, oid, object: type === "tree" ? { id: oid } : {} })),
              }
        }),
      }),
    })

  it.live("compares a branch with a commit, walking only the trees that differ", () =>
    Effect.gen(function* () {
      const { broker, resolver } = yield* overBroker(
        repoWithTrees({
          B0: [blob("README.md", "r1"), tree("src", "S1"), tree(".github", "G1"), blob("old.txt", "o1")],
          H0: [blob("README.md", "r1"), tree("src", "S2"), tree(".github", "G1"), blob("package.json", "p1")],
          S1: [blob("a.ts", "a1"), blob("b.ts", "b1")],
          S2: [blob("a.ts", "a2"), blob("b.ts", "b1"), tree("new", "N1"), ["vendor", "commit", "v1"]],
          N1: [blob("c.ts", "c1")],
        }),
      )
      assert.deepStrictEqual(yield* resolver.compareBranch("octo/repo", "main", head), {
        baseSha: "c".repeat(40),
        status: "diverged",
        aheadBy: 2,
        behindBy: 1,
        commits: [{ sha: head, headline: "Bump deps" }],
        paths: ["old.txt", "package.json", "src/a.ts", "src/vendor", "src/new/c.ts"],
        submodules: ["src/vendor"],
        complete: true,
      })
      assert.deepStrictEqual(broker.forwarded, [
        { operation: "ScroCompare", variables: { owner: "octo", name: "repo", branch: "refs/heads/main", head } },
        { operation: "ScroTrees", variables: { ids: ["B0", "H0"] } },
        { operation: "ScroTrees", variables: { ids: ["S1", "S2"] } },
        { operation: "ScroTrees", variables: { ids: ["N1"] } },
      ])
      assert.deepStrictEqual(broker.refused, [])
    }),
  )

  it.live(`stops walking after ${maxTreeFetches} tree fetches`, () =>
    Effect.gen(function* () {
      const trees: Record<string, ReadonlyArray<Entry>> = {}
      for (let depth = 0; depth <= maxTreeFetches; depth++) {
        trees[`B${depth}`] = [tree("d", `B${depth + 1}`), blob(`f${depth}`, "x")]
        trees[`H${depth}`] = [tree("d", `H${depth + 1}`), blob(`f${depth}`, depth === 0 ? "y" : "x")]
      }
      const { broker, resolver } = yield* overBroker(repoWithTrees(trees))
      const comparison = yield* resolver.compareBranch("o/r", "main", head)
      assert.deepStrictEqual([comparison.paths, comparison.complete], [["f0"], false])
      assert.strictEqual(broker.forwarded.filter((call) => call.operation === "ScroTrees").length, maxTreeFetches)
    }),
  )

  it.live("fails a comparison with another commit, or with a tree that does not come back", () =>
    Effect.gen(function* () {
      const other = yield* overBroker(repoWithTrees({}, { headTarget: { oid: "d".repeat(40), tree: { id: "H0" } } }))
      assert.strictEqual((yield* failure(other.resolver.compareBranch("o/r", "main", head))).reason, "unavailable")
      const missing = yield* overBroker(repoWithTrees({ B0: [] }))
      assert.strictEqual((yield* failure(missing.resolver.compareBranch("o/r", "main", head))).reason, "unavailable")
      const branchless = yield* overBroker(github({ ScroCompare: () => ({ repository: { ref: null } }) }))
      assert.strictEqual((yield* failure(branchless.resolver.compareBranch("o/r", "main", head))).reason, "not-found")
    }).pipe(Effect.provide(TestConsole.layer)),
  )
})

const brokerEnv = (url: string) => ({
  SCRO_GATE_PROXY_FETCH_URL: url,
  SCRO_GATE_SEAM_SECRET: brokerSecret,
  SCRO_GATE_PROXY_CREDENTIAL_ID: credentialId,
})

/** `held` is what the credential read answers, `None` for a read that fails. */
const readThroughFrom = (
  env: Record<string, string>,
  policy = defaultPolicy([]),
  held: Option.Option<ReadonlyArray<ProxyCredential>> = Option.some([]),
) =>
  Layer.merge(
    ReadThrough.layer.pipe(
      Layer.provide(ProxyCredentials.layerFixed(() => held)),
      Layer.provide(WebConfig.layer),
      Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env }))),
    ),
    PolicySource.layerFixed(policy),
  )

describe("ReadThrough", () => {
  it.live("gives each withFreshResolver call a memo of its own", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(github({ "GET /repos/o/r": () => ({ full_name: "o/r", default_branch: "main" }) }))
      const twice = Effect.gen(function* () {
        const resolver = yield* Resolver
        yield* resolver.defaultBranch("o/r")
        return yield* resolver.defaultBranch("o/r")
      })
      yield* withFreshResolver(twice).pipe(Effect.provide(readThroughFrom(brokerEnv(url))))
      yield* withFreshResolver(twice).pipe(Effect.provide(readThroughFrom(brokerEnv(url))))
      assert.strictEqual(broker.forwarded.length, 2)
    }),
  )

  it.effect("without a broker URL, fails every lookup and warns once", () =>
    Effect.gen(function* () {
      const lookups = withFreshResolver(
        Effect.gen(function* () {
          const resolver = yield* Resolver
          return yield* Effect.all(
            [
              failure(resolver.node("N_1")),
              failure(resolver.pullRequest("o/r", 1)),
              failure(resolver.issueLabels("o/r", 1)),
              failure(resolver.defaultBranch("o/r")),
              failure(resolver.labelNames(["LA_1"])),
              failure(resolver.release("o/r", 1)),
              failure(resolver.refCommit("o/r", "refs/heads/main")),
              failure(resolver.commitExists("o/r", head)),
              failure(resolver.viewer()),
              failure(resolver.pullRequestFiles("o/r", 1)),
              failure(resolver.commitChecks("o/r", head)),
              failure(resolver.compareBranch("o/r", "main", head)),
            ],
          )
        }),
      )
      const errors = yield* lookups.pipe(Effect.provide(readThroughFrom({ SCRO_GATE_SEAM_SECRET: brokerSecret })))
      for (const error of errors) assert.strictEqual(error.reason, "unavailable")
      const warnings = (yield* TestConsole.logLines).map(String).filter((line) => line.includes("SCRO_GATE_PROXY_FETCH_URL"))
      assert.strictEqual(warnings.length, 1)
    }),
  )

  it.effect("refuses a broker URL without the secret, or with a short secret; takes one without a credential id (C149)", () =>
    Effect.gen(function* () {
      const built = (env: Record<string, string>) =>
        Effect.exit(Layer.build(readThroughFrom({ SCRO_GATE_PROXY_FETCH_URL: "http://proxy:8082", ...env })))
      for (const env of [
        { SCRO_GATE_PROXY_CREDENTIAL_ID: credentialId },
        { SCRO_GATE_SEAM_SECRET: "short", SCRO_GATE_PROXY_CREDENTIAL_ID: credentialId },
      ]) {
        const exit = yield* built(env)
        assert.isTrue(Exit.isFailure(exit) && Cause.squash(exit.cause) instanceof InvalidWebConfig, JSON.stringify(env))
      }
      for (const env of [{ SCRO_GATE_SEAM_SECRET: brokerSecret }, { SCRO_GATE_SEAM_SECRET: brokerSecret, SCRO_GATE_PROXY_CREDENTIAL_ID: "" }]) {
        assert.isTrue(Exit.isSuccess(yield* built(env)), JSON.stringify(env))
      }
    }).pipe(Effect.scoped),
  )

  // C149: the proxy process assigns ids, so a fresh deployment's first GitHub
  // credential is not github-main. With no id configured, lookups read with
  // the one credential with the GitHub gate the credential read names.
  it.live("with no credential configured or mapped, reads with the proxy process's one GitHub credential, and with none of several", () =>
    Effect.gen(function* () {
      const assigned = "github-k3n9x2ab"
      const { broker, url } = yield* fakeBroker(
        github({ "GET /repos/o/r": () => ({ full_name: "o/r", default_branch: "main" }) }),
        [assigned, "github-p7q4m1zz"],
      )
      const env = { SCRO_GATE_PROXY_FETCH_URL: url, SCRO_GATE_SEAM_SECRET: brokerSecret }
      const credential = (id: string, gate = "github"): ProxyCredential => ({ id, gate, group: gate, label: "" })
      const lookup = (held: Option.Option<ReadonlyArray<ProxyCredential>>, policy = defaultPolicy([])) =>
        withFreshResolver(
          Effect.gen(function* () {
            return yield* (yield* Resolver).defaultBranch("o/r")
          }),
        ).pipe(Effect.provide(readThroughFrom(env, policy, held)), Effect.result)
      // One GitHub credential, beside credentials of other gates: it reads with that one.
      const one = yield* lookup(Option.some([credential("aws-p7q4m1zz", "aws"), credential(assigned)]))
      assert.isTrue(Result.isSuccess(one))
      assert.deepStrictEqual(broker.readWith, [assigned])
      // None, several, or a read that fails: no credential, so the lookup fails and nothing is fetched.
      for (const held of [Option.some([]), Option.some([credential(assigned), credential("github-p7q4m1zz")]), Option.none()]) {
        const failed = yield* lookup(held)
        assert.isTrue(Result.isFailure(failed) && failed.failure instanceof ResolverError && failed.failure.reason === "unavailable", JSON.stringify(held))
      }
      assert.deepStrictEqual(broker.readWith, [assigned])
      // A policy that maps a credential reads with the map, and never reads the list for it.
      yield* lookup(Option.none(), { ...defaultPolicy(["o"]), credentials: [{ credential: "github-p7q4m1zz", owner: "o" }] })
      assert.deepStrictEqual(broker.readWith, [assigned, "github-p7q4m1zz"])
      // A configured id wins over the list, as on a deployment that names github-main.
      yield* withFreshResolver(
        Effect.gen(function* () {
          return yield* Effect.result((yield* Resolver).defaultBranch("o/r"))
        }),
      ).pipe(
        Effect.provide(readThroughFrom({ ...env, SCRO_GATE_PROXY_CREDENTIAL_ID: assigned }, defaultPolicy([]), Option.some([credential("github-other")]))),
      )
      assert.deepStrictEqual(broker.readWith, [assigned, "github-p7q4m1zz", assigned])
    }).pipe(Effect.provide(TestConsole.layer)),
  )
})

describe("makeBrokerFetchConfig", () => {
  const make = (url: string, secret = brokerSecret, id = credentialId) =>
    makeBrokerFetchConfig({ url, secret: Redacted.make(secret), credentialId: id })

  it.effect.each([
    { url: "http://proxy:8082", fetch: "http://proxy:8082/v1/fetch" },
    { url: "http://localhost:8082/", fetch: "http://localhost:8082/v1/fetch" },
    { url: "http://10.0.3.4:8082", fetch: "http://10.0.3.4:8082/v1/fetch" },
    { url: "http://[::1]:8082", fetch: "http://[::1]:8082/v1/fetch" },
    { url: "http://proxy.railway.internal:8082", fetch: "http://proxy.railway.internal:8082/v1/fetch" },
    { url: "https://vault.example.com/fetch/", fetch: "https://vault.example.com/fetch/v1/fetch" },
  ])("accepts $url", ({ url, fetch }) =>
    Effect.gen(function* () {
      const { target } = yield* make(url)
      assert.strictEqual(target._tag, "Tcp")
      if (target._tag === "Tcp") assert.strictEqual(target.url.href, fetch)
    }),
  )

  it.effect.each([
    { reason: "plain http to a public host", url: "http://vault.example.com:8082" },
    { reason: "plain http to a public address", url: "http://8.8.8.8:8082" },
    { reason: "plain http to a public host with an internal label", url: "http://proxy.internal.example.com:8082" },
    { reason: "another scheme", url: "ftp://proxy" },
    { reason: "user info", url: "https://user:pass@vault.example.com" },
    { reason: "a query", url: "https://vault.example.com/?x=1" },
    { reason: "no URL", url: "proxy:8082" },
  ])("refuses $reason", ({ url }) =>
    Effect.gen(function* () {
      assert.strictEqual((yield* Effect.flip(make(url)))._tag, "InvalidWebConfig")
    }),
  )

  it.effect("refuses an empty credential id", () =>
    Effect.gen(function* () {
      yield* Effect.flip(make("http://proxy:8082", brokerSecret, ""))
    }),
  )
})

describe("brokerResolver: the credential each lookup reads with (D185)", () => {
  const credentials = ["github-acme", "github-alice", "github-main"]
  const map = {
    credentials: [
      { credential: "github-acme", owner: "acme" },
      { credential: "github-alice", owner: "alice" },
    ],
  }
  /** GitHub as fine-grained tokens see it: a token sees only its owner's repos and nodes. */
  const perOwner = (call: GithubCall, credential: string): FakeReply => {
    const sees = (login: string | undefined) => login !== undefined && credential === `github-${login}`
    const [, owner, name] = /^GET \/repos\/([^/]+)\/([^/]+)$/.exec(call.operation) ?? []
    if (owner !== undefined) {
      return sees(owner)
        ? { json: { full_name: `${owner}/${name ?? ""}`, default_branch: `main-${owner}` } }
        : { json: { message: "Not Found" }, status: 404 }
    }
    if (call.operation === "ScroNode" && sees("alice")) {
      return { json: { data: { node: { __typename: "PullRequest", repository: { nameWithOwner: "alice/x" }, number: 3 } } } }
    }
    return { json: { data: null, errors: [{ type: "NOT_FOUND", message: "Could not resolve" }] } }
  }

  const resolverFor = (url: string, lookups: ReturnType<typeof lookupCredentials>) =>
    Effect.map(
      makeBrokerFetchConfig({ url, secret: Redacted.make(brokerSecret), credentialId }),
      (config) => brokerResolver(memoize(brokerGraphql(config)), memoizeRest(brokerRest(config)), lookups),
    )

  it.live("spar-05 §3: reads a release with the credential mapped to its repo's owner", () =>
    Effect.gen(function* () {
      const release = { id: 7, tag_name: "v1", target_commitish: "main", draft: true, assets: [] }
      const { broker, url } = yield* fakeBroker(
        (call, credential) =>
          call.operation === "GET /repos/alice/x/releases/7" && credential === "github-alice"
            ? { json: release }
            : { json: { message: "Not Found" }, status: 404 },
        credentials,
      )
      const resolver = yield* resolverFor(url, lookupCredentials(map, credentialId))
      assert.strictEqual((yield* resolver.release("alice/x", 7)).tag, "v1")
      assert.deepStrictEqual(broker.readWith, ["github-alice"])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("reads a repo with the credential mapped to its owner, and nothing for an owner the map lacks", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(perOwner, credentials)
      const resolver = yield* resolverFor(url, lookupCredentials(map, credentialId))
      assert.strictEqual(yield* resolver.defaultBranch("acme/web"), "main-acme")
      assert.strictEqual(yield* resolver.defaultBranch("alice/x"), "main-alice")
      assert.deepStrictEqual(yield* failure(resolver.defaultBranch("bob/x")), {
        lookup: "defaultBranch",
        key: "bob/x",
        reason: "unavailable",
      })
      assert.deepStrictEqual(broker.readWith, ["github-acme", "github-alice"])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("reads an owner the map lacks with the read credential", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(perOwner, credentials)
      const resolver = yield* resolverFor(url, lookupCredentials({ ...map, readCredential: "github-main" }, credentialId))
      assert.strictEqual((yield* failure(resolver.defaultBranch("bob/x"))).reason, "not-found")
      assert.deepStrictEqual(broker.readWith, ["github-main"])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("routes viewer(repo) to the credential mapped to the repo's owner and unrouted viewer() to the read credential", () =>
    Effect.gen(function* () {
      const logins: Record<string, string> = {
        "github-acme": "acme-bot",
        "github-alice": "alice-user",
        "github-main": "main-reader",
      }
      const { broker, url } = yield* fakeBroker(
        (call, credential) =>
          call.operation === "ScroViewer"
            ? { json: { data: { viewer: { login: logins[credential] ?? "unknown" } } } }
            : { json: { data: null, errors: [{ type: "NOT_FOUND", message: "Could not resolve" }] } },
        credentials,
      )
      const resolver = yield* resolverFor(url, lookupCredentials({ ...map, readCredential: "github-main" }, credentialId))
      assert.strictEqual(yield* resolver.viewer("acme/web"), "acme-bot")
      assert.strictEqual(yield* resolver.viewer("alice/x"), "alice-user")
      assert.strictEqual(yield* resolver.viewer(), "main-reader")
      assert.deepStrictEqual(broker.readWith, ["github-acme", "github-alice", "github-main"])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("looks a node up with each mapped credential until one sees it", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(perOwner, credentials)
      const resolver = yield* resolverFor(url, lookupCredentials(map, credentialId))
      assert.deepStrictEqual(yield* resolver.node("PR_alice"), { type: "PullRequest", repo: "alice/x", number: 3 })
      assert.deepStrictEqual(broker.readWith, ["github-acme", "github-alice"])
      const nobody = yield* fakeBroker(() => ({ json: { data: { node: null } } }), credentials)
      const unseen = yield* resolverFor(nobody.url, lookupCredentials(map, credentialId))
      assert.strictEqual((yield* failure(unseen.node("PR_gone"))).reason, "not-found")
      assert.deepStrictEqual(nobody.broker.readWith, ["github-acme", "github-alice"])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("withFreshResolver reads with the map of the policy in force, else the configured credential", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(perOwner, credentials)
      const lookup = withFreshResolver(
        Effect.gen(function* () {
          const resolver = yield* Resolver
          return yield* Effect.option(resolver.defaultBranch("alice/x"))
        }),
      )
      yield* lookup.pipe(Effect.provide(readThroughFrom(brokerEnv(url), { ...defaultPolicy(["alice"]), ...map })))
      yield* lookup.pipe(Effect.provide(readThroughFrom(brokerEnv(url))))
      assert.deepStrictEqual(broker.readWith, ["github-alice", "github-main"])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("flags a policy credential missing from the vault on a proxy 403 refusal", () =>
    Effect.gen(function* () {
      const { url } = yield* fakeBroker(perOwner, ["github-live"])
      const check = (policy: ReturnType<typeof defaultPolicy>, held: Option.Option<ReadonlyArray<ProxyCredential>>, repo: string) =>
        withFreshResolver(Effect.flip(Effect.flatMap(Resolver, (r) => r.defaultBranch(repo)))).pipe(
          Effect.provide(readThroughFrom(brokerEnv(url), policy, held)),
        )
      const live: ReadonlyArray<ProxyCredential> = [{ id: "github-live", gate: "github", group: "github", label: "" }]
      // Read credential missing from the vault: names it and points to the policy page.
      const missingRead = yield* check({ ...defaultPolicy(["alice"]), readCredential: "github-gone" }, Option.some(live), "alice/x")
      assert.deepStrictEqual(
        [missingRead.detail, missingRead.retryable],
        ["the policy's read credential github-gone is not in the vault; the person changes it on the policy page (GitHub tokens)", false],
      )
      // Mapped owner credential missing from the vault: names it and the owner.
      const missingMapped = yield* check(
        { ...defaultPolicy(["alice"]), credentials: [{ credential: "github-gone", owner: "alice" }] },
        Option.some(live),
        "alice/x",
      )
      assert.deepStrictEqual(
        [missingMapped.detail, missingMapped.retryable],
        ["the policy's credential github-gone for alice is not in the vault; the person changes it on the policy page (GitHub tokens)", false],
      )
      // When the credential read fails (e.g. vault locked), falls back to the proxy 403 and still marks non-retryable.
      const locked = yield* check({ ...defaultPolicy(["alice"]), readCredential: "github-gone" }, Option.none(), "alice/x")
      assert.deepStrictEqual([locked.detail, locked.retryable], ["proxy process answered 403: forbidden", false])
    }).pipe(Effect.provide(TestConsole.layer)),
  )

  it.live("carries structured lookup fields, per-credential attempts, and code-driven next steps", () =>
    Effect.gen(function* () {
      const { url } = yield* fakeBroker((_call, cred): FakeReply => {
        if (cred === "github-retired") return { brokerStatus: 403, error: "forbidden", code: "credential_retired" }
        if (cred === "github-locked") return { brokerStatus: 503, error: "vault locked", code: "vault_locked" }
        return { brokerStatus: 403, error: "forbidden", code: "credential_without_gate" }
      }, ["github-retired", "github-locked", "github-nogate"])

      const policy = {
        ...defaultPolicy(["alice"]),
        readCredential: "github-retired",
        credentials: [{ credential: "github-nogate", owner: "alice" }],
      }
      // REST lookup via readCredential returning credential_retired (even when ProxyCredentials.list is unavailable).
      const restErr = yield* withFreshResolver(Effect.flip(Effect.flatMap(Resolver, (r) => r.defaultBranch("bob/repo")))).pipe(
        Effect.provide(readThroughFrom(brokerEnv(url), policy, Option.none())),
      )
      assert.strictEqual(restErr.credential, "github-retired")
      assert.strictEqual(restErr.from, "read")
      assert.strictEqual(restErr.method, "GET")
      assert.strictEqual(restErr.path, "/repos/bob/repo")
      assert.strictEqual(restErr.proxyStatus, 403)
      assert.strictEqual(restErr.proxyCode, "credential_retired")
      assert.strictEqual(restErr.retryable, false)
      assert.strictEqual(restErr.attempts?.length, 1)
      assert.strictEqual(
        lookupFailure(restErr, 0).next,
        "Tell the person; the read credential is set on the policy page (GitHub tokens).",
      )

      // Multi-credential GraphQL lookup keeps one attempt per credential tried, using persisted query name (never document/variables).
      const nodeErr = yield* withFreshResolver(Effect.flip(Effect.flatMap(Resolver, (r) => r.node("PR_kwDO123")))).pipe(
        Effect.provide(readThroughFrom(brokerEnv(url), policy, Option.none())),
      )
      assert.strictEqual(nodeErr.attempts?.length, 2)
      assert.deepStrictEqual(
        nodeErr.attempts?.map((a) => [a.credential, a.from, a.method, a.path, a.proxyStatus, a.proxyCode]),
        [
          ["github-retired", "read", "POST", "node", 403, "credential_retired"],
          ["github-nogate", "map", "POST", "node", 403, "credential_without_gate"],
        ],
      )

      // vault_locked produces unlock guidance instead of blind retry.
      const lockedErr = yield* withFreshResolver(Effect.flip(Effect.flatMap(Resolver, (r) => r.defaultBranch("alice/repo")))).pipe(
        Effect.provide(readThroughFrom(brokerEnv(url), { ...defaultPolicy(["alice"]), readCredential: "github-locked" }, Option.none())),
      )
      assert.strictEqual(lockedErr.proxyStatus, 503)
      assert.strictEqual(lockedErr.proxyCode, "vault_locked")
      assert.strictEqual(lookupFailure(lockedErr, 0).next, "Tell the person to unlock the vault, then send the same request again.")
    }).pipe(Effect.provide(TestConsole.layer)),
  )
})
