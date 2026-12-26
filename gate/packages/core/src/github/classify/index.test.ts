import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { classifyRequest } from "./index"
import { request, resolverLayer } from "./test-request"

describe("classifyRequest", () => {
  it.effect("returns the canonical URL with owner and repo lower-cased", () =>
    Effect.gen(function* () {
      const result = yield* classifyRequest(
        yield* request("DELETE", "https://api.github.com/repos/Acme/Web/git/refs/heads%2FFeature"),
      )
      assert.strictEqual(result.url, "https://api.github.com/repos/acme/web/git/refs/heads%2FFeature")
      assert.strictEqual(result.actions[0]?.targets.branch, "Feature")
    }).pipe(Effect.provide(resolverLayer)),
  )

  it.effect("routes POST /graphql to the GraphQL classifier", () =>
    Effect.gen(function* () {
      const req = yield* request("POST", "https://api.github.com/graphql", {
        body: { query: "query { viewer { login } }", variables: null, operationName: null },
      })
      assert.deepStrictEqual((yield* classifyRequest(req)).actions, [
        { action: "read", targets: {}, unresolved: [] },
      ])
    }).pipe(Effect.provide(resolverLayer)),
  )

  it.effect("turns a GraphQL classify failure into a ClassifyError", () =>
    Effect.gen(function* () {
      const req = yield* request("POST", "https://api.github.com/graphql", {
        body: { query: "subscription { x }" },
      })
      const error = yield* Effect.flip(classifyRequest(req))
      assert.strictEqual(error._tag, "ClassifyError")
      assert.strictEqual(error.code, "graphql-subscription")
    }).pipe(Effect.provide(resolverLayer)),
  )

  it.effect("drops repeated identical actions", () =>
    Effect.gen(function* () {
      const req = yield* request("POST", "https://api.github.com/repos/acme/web/issues/3/labels", {
        body: ["bug", "bug"],
      })
      const result = yield* classifyRequest(req)
      assert.strictEqual(result.actions.length, 1)
    }).pipe(Effect.provide(resolverLayer)),
  )

  it.effect("still denies anonymous GitHub release asset routes on /v1/authorize so no vaulted token attaches", () =>
    Effect.gen(function* () {
      const download = yield* request("GET", "https://github.com/acme/tool/releases/download/v1.0.0/tool.tar.gz")
      const downloadErr = yield* Effect.flip(classifyRequest(download))
      assert.strictEqual(downloadErr.code, "unknown-route")

      const cdn = yield* request("GET", "https://release-assets.githubusercontent.com/github-production-release-asset/1?sig=x")
      const cdnErr = yield* Effect.flip(classifyRequest(cdn))
      assert.strictEqual(cdnErr.code, "unknown-host")
    }).pipe(Effect.provide(resolverLayer)),
  )
})
