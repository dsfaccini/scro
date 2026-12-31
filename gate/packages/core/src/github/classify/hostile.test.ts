/**
 * The hostile-request corpus (spar-01 1.8, D22): requests scro and GitHub
 * could read differently, or that scro cannot read confidently. Each must
 * fail with the `ClassifyError` code of the rule that catches it.
 */
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { utf8 } from "../../digest"
import { classify } from "./index"
import { jsonContentTypeMessage } from "./rest"
import { headSha, newSha, request, type RequestOptions, resolverLayer } from "./test-request"

const api = "https://api.github.com"
const r = `${api}/repos/acme/web`
const json = { "content-type": "application/json" }

interface Hostile {
  readonly name: string
  readonly method: string
  readonly url: string
  readonly options?: RequestOptions
  readonly code: string
  /** The refusal, when the test pins it. */
  readonly message?: string
}

const corpus: ReadonlyArray<Hostile> = [
  // URL and host.
  { name: "plain http", method: "GET", url: "http://api.github.com/repos/acme/web", code: "bad-url" },
  { name: "lookalike host", method: "GET", url: "https://api.github.com.evil.example/repos/acme/web", code: "unknown-host" },
  { name: "userinfo", method: "GET", url: "https://x@api.github.com/repos/acme/web", code: "unknown-host" },
  { name: "other port", method: "GET", url: "https://api.github.com:8443/repos/acme/web", code: "unknown-host" },
  { name: "fragment", method: "GET", url: `${r}#x`, code: "bad-url" },
  { name: "no path", method: "GET", url: "https://api.github.com", code: "bad-url" },

  // Assignees and reviewers a bot could hide in (spar-07 H5).
  {
    name: "assignees that are not logins",
    method: "POST",
    url: `${r}/issues/3/assignees`,
    options: { body: { assignees: [{ login: "Copilot" }] } },
    code: "bad-field",
  },
  {
    name: "reviewers spelled in a case GitHub may read",
    method: "POST",
    url: `${r}/pulls/12/requested_reviewers`,
    options: { body: { Reviewers: ["coderabbitai[bot]"] } },
    code: "field-case",
  },

  // Path.
  { name: "double slash", method: "GET", url: `${api}/repos/acme//web`, code: "empty-path-segment" },
  { name: "trailing slash", method: "PUT", url: `${r}/pulls/12/merge/`, code: "empty-path-segment" },
  { name: "dot segment", method: "GET", url: `${r}/./pulls`, code: "dot-segment" },
  { name: "dot-dot segment", method: "PUT", url: `${api}/repos/acme/x/../web/pulls/12/merge`, code: "dot-segment" },
  { name: "encoded dot-dot", method: "PUT", url: `${api}/repos/acme/x/%2E%2E/web/pulls/12/merge`, code: "needless-percent-escape" },
  { name: "needless escape", method: "GET", url: `${api}/repos/%61cme/web`, code: "needless-percent-escape" },
  {
    name: "encoded slash in the owner",
    method: "GET",
    url: `${api}/repos/acme%2Fweb/x/pulls`,
    code: "encoded-slash",
  },
  {
    name: "encoded slash across literal segments",
    method: "PUT",
    url: `${r}/pulls%2F12%2Fmerge`,
    options: { body: { sha: headSha } },
    code: "encoded-slash",
  },
  {
    name: "encoded slash in a one-segment parameter",
    method: "DELETE",
    url: `${r}/actions/variables/kind%2Fbug`,
    code: "encoded-slash",
  },
  {
    name: "encoded slash leaving a dot piece in a label name",
    method: "DELETE",
    url: `${r}/labels/kind%2F..`,
    code: "encoded-slash",
  },
  {
    name: "an unencoded slash in a label name",
    method: "DELETE",
    url: `${r}/labels/kind/bug`,
    code: "unknown-route",
  },
  {
    name: "a gh file attachment (--attach)",
    method: "POST",
    url: "https://uploads.github.com/user-attachments/assets?name=a.png&content_type=image%2Fpng&repository_id=1296269",
    options: { body: new Uint8Array([0x89, 0x50, 0x4e, 0x47]), headers: { "content-type": "application/octet-stream" } },
    code: "attachment-upload",
  },
  {
    name: "a large gh file attachment",
    method: "POST",
    url: "https://uploads.github.com/user-attachments/assets?name=a.mp4&content_type=video%2Fmp4&repository_id=1296269",
    options: {
      body: new Uint8Array(64 * 1024),
      headers: { "content-type": "application/octet-stream" },
      truncated: true,
      bodySha256: "0".repeat(64),
    },
    code: "attachment-upload",
  },
  {
    name: "encoded slash hiding dot segments in a file path",
    method: "PUT",
    url: `${r}/contents/docs%2F..%2F..%2Fpulls`,
    options: { body: { message: "m", content: "aGk=" } },
    code: "encoded-slash",
  },
  { name: "encoded backslash", method: "GET", url: `${r}/contents/a%5Cb`, code: "encoded-backslash" },
  { name: "raw backslash", method: "GET", url: `${r}/contents/a\\b`, code: "bad-path-character" },
  { name: "semicolon path parameter", method: "GET", url: `${api}/repos/acme/web;x/pulls`, code: "bad-path-character" },
  { name: "raw space", method: "GET", url: `${r}/labels/safe to test`, code: "bad-path-character" },
  { name: "encoded NUL", method: "GET", url: `${r}/labels/a%00`, code: "encoded-control" },
  { name: "malformed escape", method: "GET", url: `${r}/labels/a%zz`, code: "bad-percent-escape" },
  { name: "invalid UTF-8 escape", method: "GET", url: `${r}/labels/%ff`, code: "bad-utf8" },

  // Query.
  { name: "_method on a read", method: "GET", url: `${r}/pulls?_method=DELETE`, code: "method-override" },
  { name: "_method on a write", method: "POST", url: `${r}/issues?_METHOD=DELETE`, code: "method-override" },
  { name: "empty query pair", method: "GET", url: `${r}/pulls?a=1&&b=2`, code: "empty-query-pair" },
  {
    name: "spar-05 §7: `;` as a separator on a write",
    method: "DELETE",
    url: `${r}/actions/caches?key=a;ref=refs/heads/main`,
    code: "query-semicolon",
  },
  {
    name: "spar-05 §7: `;` in a GraphQL query string",
    method: "POST",
    url: `${api}/graphql?a;b`,
    options: { body: { query: "{ viewer { login } }" } },
    code: "query-semicolon",
  },
  {
    name: "body field smuggled through the query (spar 1.8)",
    method: "POST",
    url: `${r}/pulls/12/reviews?event=APPROVE`,
    code: "undeclared-query",
  },
  {
    name: "a declared query parameter sent twice",
    method: "DELETE",
    url: `${r}/actions/caches?key=a&key=b`,
    code: "duplicate-query",
  },

  // Method and headers.
  { name: "OPTIONS", method: "OPTIONS", url: r, code: "bad-method" },
  { name: "lower-case method", method: "get", url: r, code: "bad-method" },
  // spar-03 §6: the classifier keys on the exact upper-case method.
  { name: "spar-03 §6: lower-case write method", method: "put", url: `${r}/pulls/12/merge`, options: { body: { sha: headSha } }, code: "bad-method" },
  { name: "spar-03 §6: mixed-case write method", method: "Post", url: `${r}/issues/3/comments`, options: { body: { body: "hi" } }, code: "bad-method" },
  { name: "spar-03 §6: mixed-case GraphQL method", method: "pOST", url: `${api}/graphql`, options: { body: { query: "{ viewer { login } }" } }, code: "bad-method" },
  { name: "spar-03 §6: method with a space", method: "POST ", url: `${r}/issues/3/comments`, options: { body: { body: "hi" } }, code: "bad-method" },
  { name: "spar-03 §6: lower-case git RPC method", method: "post", url: "https://github.com/acme/web.git/git-receive-pack", code: "bad-method" },
  {
    name: "X-HTTP-Method-Override",
    method: "POST",
    url: `${r}/issues/3/comments`,
    options: { body: { body: "hi" }, headers: { "X-HTTP-Method-Override": "DELETE" } },
    code: "method-override",
  },
  {
    name: "X-HTTP-Method",
    method: "GET",
    url: r,
    options: { headers: { "x-http-method": "DELETE" } },
    code: "method-override",
  },
  {
    name: "one header in two cases",
    method: "POST",
    url: `${r}/issues/3/comments`,
    options: { body: "{}", headers: { "Content-Type": "application/json", "content-type": "text/plain" } },
    code: "duplicate-header",
  },

  // Encoding and body.
  {
    name: "gzip on a REST route",
    method: "POST",
    url: `${r}/issues/3/comments`,
    options: { body: { body: "hi" }, headers: { "content-encoding": "gzip" } },
    code: "content-encoding",
  },
  {
    name: "brotli",
    method: "POST",
    url: `${r}/issues/3/comments`,
    options: { body: { body: "hi" }, headers: { "content-encoding": "br" } },
    code: "content-encoding",
  },
  {
    name: "body that does not match the proxy process's hash",
    method: "POST",
    url: `${r}/issues/3/comments`,
    options: { body: { body: "hi" }, bodySha256: "0".repeat(64) },
    code: "body-hash-mismatch",
  },
  {
    name: "truncated REST write",
    method: "PATCH",
    url: `${r}/issues/3`,
    options: { body: { title: "x" }, truncated: true },
    code: "truncated-body",
  },
  {
    name: "truncated GraphQL request",
    method: "POST",
    url: `${api}/graphql`,
    options: { body: { query: "mutation{x}" }, truncated: true },
    code: "truncated-body",
  },
  { name: "read with a body", method: "GET", url: r, options: { body: { a: 1 } }, code: "read-with-body" },

  // Strict JSON.
  {
    name: "duplicate keys (spar 1.8)",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    options: { body: '{"event":"COMMENT","event":"APPROVE"}', headers: json },
    code: "strict-json",
  },
  {
    name: "keys equal ignoring case",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    options: { body: '{"event":"COMMENT","Event":"APPROVE"}', headers: json },
    code: "strict-json",
  },
  {
    name: "a checked field in another case",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    options: { body: '{"EVENT":"APPROVE"}', headers: json },
    code: "field-case",
  },
  {
    name: "byte order mark",
    method: "POST",
    url: `${r}/issues/3/comments`,
    options: { body: '\uFEFF{"body":"hi"}', headers: json },
    code: "strict-json",
  },
  {
    name: "trailing data",
    method: "POST",
    url: `${r}/issues/3/comments`,
    options: { body: '{"body":"hi"} {"body":"/deploy"}', headers: json },
    code: "strict-json",
  },
  {
    name: "invalid UTF-8 body",
    method: "POST",
    url: `${r}/issues/3/comments`,
    options: { body: new Uint8Array([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]), headers: json },
    code: "strict-json",
  },
  {
    name: "integer JavaScript would round",
    method: "POST",
    url: `${r}/issues/3/comments`,
    options: { body: '{"body":"x","n":9007199254740993}', headers: json },
    code: "strict-json",
  },
  {
    name: "JSON body sent as text/plain",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    options: { body: '{"event":"APPROVE"}', headers: { "content-type": "text/plain" } },
    code: "content-type",
  },
  {
    name: "JSON body sent as a form",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    options: { body: "event=APPROVE", headers: { "content-type": "application/x-www-form-urlencoded" } },
    code: "content-type",
  },
  {
    name: "JSON body with another charset",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    options: { body: '{"event":"APPROVE"}', headers: { "content-type": "application/json; charset=latin1" } },
    code: "content-type",
  },
  {
    // C183: the deny says what to change; scro does not add the header.
    name: "JSON body without a content type",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    options: { body: utf8('{"event":"APPROVE"}') },
    code: "content-type",
    message: jsonContentTypeMessage,
  },
  {
    name: "a body on a route that takes none",
    method: "POST",
    url: `${r}/actions/runs/1/cancel`,
    options: { body: { event: "APPROVE" } },
    code: "unexpected-body",
  },
  {
    name: "a non-object body where fields are read",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    options: { body: ["APPROVE"] },
    code: "bad-body",
  },

  // Routes.
  {
    name: "a write through /repositories/{id} (D22)",
    method: "PUT",
    url: `${api}/repositories/123/pulls/12/merge`,
    options: { body: { sha: headSha } },
    code: "id-path-write",
  },
  {
    name: "gh variable set --env through /repositories/{id}",
    method: "POST",
    url: `${api}/repositories/123/environments/prod/variables`,
    options: { body: { name: "FOO", value: "bar" } },
    code: "id-path-write",
  },
  {
    name: "gh pr-artifact publish --attach through /repositories/{id}",
    method: "POST",
    url: `${api}/repositories/123/pulls/12/artifacts/attachment-uploads`,
    options: { body: { name: "a.png", size: 4 } },
    code: "id-path-write",
  },
  {
    name: "an artifact attachment upload through the named repo, which GitHub does not publish",
    method: "POST",
    url: `${r}/pulls/12/artifacts/attachment-uploads`,
    options: { body: { name: "a.png", size: 4 } },
    code: "unknown-route",
  },
  {
    name: "an artifact write through /repositories/{id}",
    method: "PUT",
    url: `${api}/repositories/123/pulls/12/artifacts/report`,
    options: { body: { body: "Report" } },
    code: "id-path-write",
  },
  {
    name: "an issue artifact named by something other than its number",
    method: "DELETE",
    url: `${r}/issues/3/artifacts/report`,
    code: "unknown-route",
  },
  {
    name: "Agent Merge without its allowed actions",
    method: "PUT",
    url: `${api}/agents/repos/acme/web/pulls/12/agent-merge`,
    code: "bad-field",
  },
  {
    name: "Agent Merge with an allowed action that is no name",
    method: "PUT",
    url: `${api}/agents/repos/acme/web/pulls/12/agent-merge`,
    options: { body: { allowed_actions: ["fix_ci", { name: "merge" }] } },
    code: "bad-field",
  },
  {
    name: "Agent Merge's allowed actions spelled in a case GitHub may read",
    method: "PUT",
    url: `${api}/agents/repos/acme/web/pulls/12/agent-merge`,
    options: { body: { Allowed_Actions: ["fix_ci"] } },
    code: "field-case",
  },
  {
    name: "an automation context that is not text",
    method: "POST",
    url: `${api}/agents/repos/acme/web/automations/7/tasks`,
    options: { body: { event: "manual", context: ["push to main"] } },
    code: "bad-field",
  },
  {
    name: "an agent assignment that is not an object",
    method: "PATCH",
    url: `${r}/dependabot/alerts/4`,
    options: { body: { assignees: ["copilot-swe-agent[bot]"], agent_assignment: "Pin it" } },
    code: "bad-field",
  },
  {
    name: "a Copilot task whose branch is spelled with an owner",
    method: "POST",
    url: `${api}/agents/repos/acme/web/tasks`,
    options: { body: { prompt: "Fix it", head_ref: "acme:feature" } },
    code: "bad-ref",
  },
  { name: "unknown REST route", method: "GET", url: `${r}/secret-stuff`, code: "unknown-route" },
  { name: "unknown REST write", method: "POST", url: `${r}/pulls/12/approve`, code: "unknown-route" },
  {
    name: "git LFS batch sent as plain JSON",
    method: "POST",
    url: "https://github.com/acme/web.git/info/lfs/objects/batch",
    options: { body: { operation: "upload" } },
    code: "content-type",
  },
  { name: "a github.com web page", method: "GET", url: "https://github.com/acme/web/settings", code: "unknown-route" },
  {
    name: "uploads host off the asset route",
    method: "POST",
    url: "https://uploads.github.com/user-attachments/files",
    code: "unknown-route",
  },
  {
    name: "undeclared query on an asset upload",
    method: "POST",
    url: "https://uploads.github.com/repos/acme/web/releases/7/assets?name=a&state=uploaded",
    code: "undeclared-query",
  },
  { name: "GraphQL over GET (spar 1.8)", method: "GET", url: `${api}/graphql?query=x`, code: "graphql-method" },
  {
    name: "GraphQL batch (spar 1.8)",
    method: "POST",
    url: `${api}/graphql`,
    options: { body: [{ query: "query{viewer{login}}" }] },
    code: "graphql-batch",
  },
  {
    name: "GraphQL body with an unknown field",
    method: "POST",
    url: `${api}/graphql`,
    options: { body: { query: "query{viewer{login}}", extensions: {} } },
    code: "graphql-body",
  },
  {
    name: "GraphQL with a query string",
    method: "POST",
    url: `${api}/graphql?query=x`,
    options: { body: { query: "query{viewer{login}}" } },
    code: "undeclared-query",
  },

  // Body fields (D18, D21).
  {
    name: "unpinned merge (D18)",
    method: "PUT",
    url: `${r}/pulls/12/merge`,
    options: { body: { merge_method: "squash" } },
    code: "unpinned-merge",
  },
  {
    name: "merge pinned to an abbreviated SHA",
    method: "PUT",
    url: `${r}/pulls/12/merge`,
    options: { body: { sha: "abc1234" } },
    code: "unpinned-merge",
  },
  {
    name: "unknown review event",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    options: { body: { event: "approve" } },
    code: "bad-field",
  },
  {
    name: "a review event naming an Object.prototype key",
    method: "POST",
    url: `${r}/pulls/12/reviews`,
    options: { body: { event: "constructor" } },
    code: "bad-field",
  },
  {
    name: "submit a review without an event",
    method: "POST",
    url: `${r}/pulls/12/reviews/5/events`,
    options: { body: { body: "x" } },
    code: "missing-field",
  },
  {
    name: "retarget onto a tag",
    method: "PATCH",
    url: `${r}/pulls/12`,
    options: { body: { base: "refs/tags/v1" } },
    code: "ref-namespace",
  },
  {
    name: "create a ref outside heads and tags",
    method: "POST",
    url: `${r}/git/refs`,
    options: { body: { ref: "refs/pull/1/head", sha: headSha } },
    code: "ref-namespace",
  },
  {
    name: "create an invalid ref name",
    method: "POST",
    url: `${r}/git/refs`,
    options: { body: { ref: "refs/heads/a..b", sha: headSha } },
    code: "bad-ref",
  },
  // spar-03 §3, spar-05 §1: a branch or tag name git or GitHub may read as another ref.
  ...[
    ["contents branch", "PUT", `${r}/contents/README.md`, { message: "x", content: "eA==", branch: "HEAD" }],
    ["merges base", "POST", `${r}/merges`, { base: "HEAD", head: "feature" }],
    ["merge-upstream branch", "POST", `${r}/merge-upstream`, { branch: "-x" }],
    ["pull create base", "POST", `${r}/pulls`, { title: "x", head: "feature", base: "HEAD" }],
    ["pull update base", "PATCH", `${r}/pulls/12`, { base: "@" }],
    ["branch rename new_name", "POST", `${r}/branches/feature/rename`, { new_name: "HEAD" }],
    ["branch rename path", "POST", `${r}/branches/HEAD/rename`, { new_name: "feature" }],
    ["autofix target_ref", "POST", `${r}/code-scanning/alerts/1/autofix/commits`, { target_ref: "refs/heads/HEAD" }],
    ["refs API create", "POST", `${r}/git/refs`, { ref: "refs/heads/refs/heads/main", sha: headSha }],
    ["refs API create tag", "POST", `${r}/git/refs`, { ref: "refs/tags/-v1", sha: headSha }],
    ["refs API update path", "PATCH", `${r}/git/refs/heads/HEAD`, { sha: headSha }],
    ["refs API delete path", "DELETE", `${r}/git/refs/heads%2F@`, undefined],
    ["workflow dispatch ref", "POST", `${r}/actions/workflows/deploy.yml/dispatches`, { ref: "HEAD" }],
    ["branch protection path", "DELETE", `${r}/branches/HEAD/protection`, undefined],
  ].map(([field, method, url, body]): Hostile => ({
    name: `reserved ref name in ${String(field)}`,
    method: String(method),
    url: String(url),
    ...(body === undefined ? {} : { options: { body } }),
    code: "bad-ref",
  })),
  ...[
    ["create", "POST", `${r}/actions/variables`, { name: "DEPLOY HOST", value: "x" }],
    ["create, leading digit", "POST", `${r}/actions/variables`, { name: "1HOST", value: "x" }],
    ["rename", "PATCH", `${r}/actions/variables/HOST`, { name: "HOST-2" }],
    ["path", "DELETE", `${r}/actions/variables/HOST.X`, undefined],
  ].map(([where, method, url, body]): Hostile => ({
    name: `invalid variable name in a ${String(where)} (D178)`,
    method: String(method),
    url: String(url),
    ...(body === undefined ? {} : { options: { body } }),
    code: "bad-variable",
  })),
  {
    name: "update a ref to an abbreviated SHA",
    method: "PATCH",
    url: `${r}/git/refs/heads/main`,
    options: { body: { sha: "abc1234", force: true } },
    code: "bad-sha",
  },
  {
    name: "spar-05 §3: a release tag_name git would not accept",
    method: "POST",
    url: `${r}/releases`,
    options: { body: { tag_name: "-v1" } },
    code: "bad-ref",
  },
  {
    name: "spar-05 §3: a release target that is neither a SHA nor a branch name",
    method: "PATCH",
    url: `${r}/releases/7`,
    options: { body: { draft: false, target_commitish: "refs/tags/v1" } },
    code: "ref-namespace",
  },
  {
    name: "spar-05 §5: a merge that pins a head the PR no longer has",
    method: "PUT",
    url: `${r}/pulls/12/merge`,
    options: { body: { sha: newSha } },
    code: "head-moved",
  },
  {
    name: "spar-05 §5: a GraphQL merge that pins a head the PR no longer has",
    method: "POST",
    url: `${api}/graphql`,
    options: {
      body: {
        query: "mutation($id: ID!, $head: GitObjectID) { mergePullRequest(input: {pullRequestId: $id, expectedHeadOid: $head}) { clientMutationId } }",
        variables: { id: "PR_12", head: newSha },
      },
    },
    code: "graphql-head-moved",
  },
  {
    name: "a label given only by id",
    method: "PATCH",
    url: `${r}/issues/3`,
    options: { body: { labels: [{ id: 1 }] } },
    code: "bad-labels",
  },
  {
    name: "a wrongly typed security field",
    method: "PATCH",
    url: r,
    options: { body: { private: "false" } },
    code: "bad-field",
  },
]

describe("hostile request corpus", () => {
  for (const h of corpus) {
    it.effect(`${h.name} → ${h.code}`, () =>
      Effect.gen(function* () {
        const req = yield* request(h.method, h.url, h.options)
        const error = yield* Effect.flip(classify(req))
        assert.strictEqual(error._tag, "ClassifyError")
        assert.strictEqual(error.code, h.code, error.message)
        if (h.message !== undefined) assert.strictEqual(error.message, h.message)
      }).pipe(Effect.provide(resolverLayer)),
    )
  }

  it.effect("accepts `;` in a read's query", () =>
    Effect.gen(function* () {
      const actions = yield* classify(yield* request("GET", `${r}/pulls?state=open;x`))
      assert.deepStrictEqual(actions, [{ action: "read", targets: { repo: "acme/web" }, unresolved: [] }])
    }).pipe(Effect.provide(resolverLayer)),
  )

  it.effect("accepts an upper-case host with :443", () =>
    Effect.gen(function* () {
      const actions = yield* classify(yield* request("GET", "https://API.GITHUB.COM:443/repos/acme/web"))
      assert.deepStrictEqual(actions, [{ action: "read", targets: { repo: "acme/web" }, unresolved: [] }])
    }).pipe(Effect.provide(resolverLayer)),
  )
})
