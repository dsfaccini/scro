import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { authorizeRequestFingerprint, callFingerprint } from "../../approval"
import type { AuthorizeRequest } from "../../authorize-request"
import { utf8 } from "../../digest"
import type { JsonObject } from "./json"
import { restOperations } from "./rest-routes.gen"
import { githubRetryRequest } from "./retry"
import { request } from "./test-request"

const api = "https://api.github.com"
const key = utf8("retry key")
const fingerprint = (call: AuthorizeRequest) => callFingerprint(call, "github-main", githubRetryRequest(call), key)

const set = (path: string, body: JsonObject = {}, options: { readonly headers?: Record<string, string>; readonly truncated?: boolean } = {}) =>
  request("PUT", `${api}${path}`, { body: { encrypted_value: "c2VhbGVkIG9uZQ==", key_id: "1", ...body }, ...options })
const resealed = { encrypted_value: "c2VhbGVkIHR3bw==" }

/** Every route of GitHub's API that sets one secret, with its path parameters filled in. */
const routes = restOperations
  .filter(({ method, path }) => method === "PUT" && path.endsWith("/secrets/{secret_name}"))
  .map(({ path }) =>
    path
      .replace("{owner}", "acme")
      .replace("{repo}", "web")
      .replace("{org}", "acme")
      .replace("{environment_name}", "prod%2Fus")
      .replace("{secret_name}", "TOKEN"),
  )

describe("the retry digest of a secret write (C-secret-write-retry)", () => {
  it("covers the repo, environment, org and user routes of each secret store", () => {
    assert.sameMembers(routes, [
      ...["actions", "agents", "codespaces", "dependabot"].flatMap((store) => [
        `/repos/acme/web/${store}/secrets/TOKEN`,
        `/orgs/acme/${store}/secrets/TOKEN`,
      ]),
      "/repos/acme/web/environments/prod%2Fus/secrets/TOKEN",
      "/user/codespaces/secrets/TOKEN",
    ])
  })

  for (const route of routes) {
    it.effect(`is one for the same write to ${route} sealed again, and another for another secret, key or reach`, () =>
      Effect.gen(function* () {
        const org = { visibility: "selected", selected_repository_ids: [1, 2] }
        const first = yield* set(route, org)
        const again = yield* set(route, { ...org, ...resealed })
        assert.notStrictEqual(yield* authorizeRequestFingerprint(first, "github-main", key), yield* authorizeRequestFingerprint(again, "github-main", key))
        const base = yield* fingerprint(first)
        assert.strictEqual(yield* fingerprint(again), base)
        for (const other of [
          yield* set(route.replace("TOKEN", "OTHER"), org),
          yield* set(route, { ...org, key_id: "2" }),
          yield* set(route, { ...org, visibility: "all" }),
          yield* set(route, { ...org, selected_repository_ids: [1, 3] }),
          yield* set(route, { visibility: "selected" }),
          yield* set(route, { ...org, unknown_member: true }),
        ]) {
          assert.notStrictEqual(yield* fingerprint(other), base)
        }
      }),
    )
  }

  it.effect("differs between any two routes, and for another repo, environment, org, credential or machine", () =>
    Effect.gen(function* () {
      const paths = [
        ...routes,
        "/repos/acme/api/actions/secrets/TOKEN",
        "/repos/acme/web/environments/staging/secrets/TOKEN",
        "/orgs/other/actions/secrets/TOKEN",
      ]
      const all = yield* Effect.forEach(paths, (path) => Effect.flatMap(set(path), fingerprint))
      assert.strictEqual(new Set(all).size, paths.length)
      const call = yield* set("/repos/acme/web/actions/secrets/TOKEN")
      const base = yield* fingerprint(call)
      assert.notStrictEqual(yield* callFingerprint(call, "github-other", githubRetryRequest(call), key), base)
      assert.notStrictEqual(yield* fingerprint({ ...call, agent_id: "ci" }), base)
    }),
  )

  it.effect("keeps the request hash for a body scro cannot read whole and for every other request", () =>
    Effect.gen(function* () {
      const path = "/repos/acme/web/actions/secrets/TOKEN"
      for (const call of [
        yield* set(path, {}, { truncated: true }),
        yield* set(path, {}, { headers: { "content-encoding": "gzip" } }),
        yield* set(path, { encrypted_value: "" }),
        yield* set(path, { encrypted_value: ["c2VhbGVk"] }),
        yield* request("PUT", `${api}${path}`, { body: { key_id: "1" } }),
        yield* request("PUT", `${api}${path}`, { body: [{ encrypted_value: "c2VhbGVk", key_id: "1" }] }),
        yield* request("PUT", `${api}${path}`, { body: '{"encrypted_value":"a","encrypted_value":"b"}' }),
        yield* set(`${path}?x=1`),
        yield* set("/orgs/acme/actions/secrets/TOKEN/repositories"),
        yield* set("/repos/acme/web/actions/variables/TOKEN"),
        yield* request("DELETE", `${api}${path}`),
      ]) {
        assert.isUndefined(githubRetryRequest(call), `${call.method} ${call.url}`)
      }
    }),
  )
})
