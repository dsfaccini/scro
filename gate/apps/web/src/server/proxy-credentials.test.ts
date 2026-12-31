import { createServer } from "node:http"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Redacted } from "effect"
import { WebConfig } from "./config"
import { ProxyCredentials } from "./proxy-credentials"

const seamSecret = "seam-secret-0123456789abcdef0123456789"
const seamExample = `{"credentials":[{"id":"github-k3n9x2ab","gate":"github","group":"github","label":"acme org"},{"id":"aws-main","gate":"aws","group":"","label":"","sts_regions":["us-east-2","eu-west-1"],"stamp":"9f86d081884c7d659a2feaa0c55ad015","agents":["ci","laptop"]}]}`

/** A fetch listener on 127.0.0.1 that answers every request with `reply`, and records each request's method, path and bearer. */
const fakeListener = (reply: { status: number; body: string }) =>
  Effect.acquireRelease(
    Effect.promise(
      () =>
        new Promise<{ readonly url: string; readonly requests: Array<string>; readonly close: () => void }>((resolve) => {
          const requests: Array<string> = []
          const server = createServer((request, response) => {
            requests.push(`${request.method} ${request.url} ${request.headers.authorization ?? ""}`)
            response.writeHead(reply.status, { "content-type": "application/json" }).end(reply.body)
          })
          server.listen(0, "127.0.0.1", () => {
            const address = server.address()
            const port = address !== null && typeof address === "object" ? address.port : 0
            resolve({
              url: `http://127.0.0.1:${port}`,
              requests,
              close: () => {
                server.closeAllConnections()
                server.close()
              },
            })
          })
        }),
    ),
    ({ close }) => Effect.sync(close),
  )

const list = (brokerFetchUrl: string | null) =>
  Effect.gen(function* () {
    return yield* (yield* ProxyCredentials).list
  }).pipe(
    Effect.provide(
      ProxyCredentials.layer.pipe(
        Layer.provide(
          Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: "https://scro.example.com",
              databasePath: ":memory:",
              seamSecret: Redacted.make(seamSecret),
              ...(brokerFetchUrl === null ? {} : { brokerFetchUrl }),
            }),
          ),
        ),
      ),
    ),
  )

describe("the credential read (C149)", () => {
  it.live("sends the seam secret to GET /v1/credentials and decodes the answer", () =>
    Effect.gen(function* () {
      const listener = yield* fakeListener({ status: 200, body: seamExample })
      assert.deepStrictEqual(yield* list(listener.url), [
        { id: "github-k3n9x2ab", gate: "github", group: "github", label: "acme org" },
        { id: "aws-main", gate: "aws", group: "", label: "", sts_regions: ["us-east-2", "eu-west-1"], stamp: "9f86d081884c7d659a2feaa0c55ad015", agents: ["ci", "laptop"] },
      ])
      assert.deepStrictEqual(listener.requests, [`GET /v1/credentials Bearer ${seamSecret}`])
    }).pipe(Effect.scoped),
  )

  it.live("fails on any status but 200, a body it cannot decode, other members, or no fetch listener", () =>
    Effect.gen(function* () {
      for (const reply of [
        { status: 401, body: `{"error":"unauthorized"}` },
        { status: 503, body: `{"error":"vault locked"}` },
        { status: 200, body: `{"credentials":[{"id":"GitHub Main","gate":"github","group":"","label":""}]}` },
        { status: 200, body: `{"credentials":[{"id":"github-a","gate":"github","group":"","label":"","placeholder":"scro-github-a"}]}` },
        { status: 200, body: `{"credentials":[{"id":"aws-a","gate":"aws","group":"","label":"","sts_regions":["not-a-region"]}]}` },
        { status: 200, body: `{"credentials":[{"id":"aws-a","gate":"aws","group":"","label":"","sts_regions":[]}]}` },
        { status: 200, body: `{"credentials":[{"id":"github-a","gate":"github","group":"","label":"","sts_regions":["us-east-1"]}]}` },
        { status: 200, body: `{"credentials":[{"id":"github-a","gate":"github","group":"","label":"","agents":["laptop"]}]}` },
        { status: 200, body: `{"credentials":[{"id":"aws-a","gate":"aws","group":"","label":"","stamp":"not-a-stamp"}]}` },
        { status: 200, body: `{"credentials":[{"id":"github-a","gate":"github","group":""}]}` },
        { status: 200, body: "not json" },
      ]) {
        const listener = yield* fakeListener(reply)
        const failure = yield* Effect.flip(list(listener.url))
        assert.strictEqual(failure._tag, "CredentialsUnavailable", JSON.stringify(reply))
      }
      assert.strictEqual((yield* Effect.flip(list(null)))._tag, "CredentialsUnavailable")
    }).pipe(Effect.scoped),
  )
})
