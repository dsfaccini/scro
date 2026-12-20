import { defaultPolicy } from "@scro/core/github"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Option } from "effect"
import { type FakeReply, fakeBroker, type GithubCall } from "../../test/fake-broker"
import { brokerCall, decode, setUpPhone, TestBrowser, TestWorld, worldLayer } from "../../test/harness"
import { CredentialCheck, KnownCredentials } from "../lib/api"
import { checkCredential, knownCredentials } from "./credentials"

const world = () => new TestWorld(defaultPolicy(["octo"]))

const check = (browser: TestBrowser, credential: string) =>
  browser.post(checkCredential, "/api/credentials/check", { credential })

const viewer = (call: GithubCall, credential: string): FakeReply =>
  call.operation === "ScroViewer"
    ? { json: { data: { viewer: { login: credential === "github-octo" ? "octo-bot" : "ada" } } } }
    : { json: { data: null, errors: [{ type: "NOT_FOUND", message: "Could not resolve" }] } }

describe("credential ids for onboarding", () => {
  it.effect("need a session", () =>
    Effect.gen(function* () {
      const browser = new TestBrowser()
      assert.strictEqual((yield* browser.get(knownCredentials, "/api/credentials")).status, 401)
      assert.strictEqual((yield* check(browser, "github-octo")).status, 401)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("lists the configured credential and every one an allow went out with", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const read = { method: "GET", url: "https://api.github.com/repos/octo/hello" }
      assert.strictEqual((yield* brokerCall({ ...read, candidates: ["github-octo"] })).decision, "allow")
      assert.strictEqual((yield* brokerCall(read)).decision, "allow")
      const reply = yield* browser.get(knownCredentials, "/api/credentials").pipe(Effect.flatMap(decode(KnownCredentials)))
      assert.deepStrictEqual(reply, { known: ["github-main", "github-octo"], labels: {}, held: null })
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  // C149: the vault page assigns ids, so onboarding offers the ones the proxy process holds, each with its label.
  it.effect("lists the GitHub credentials the proxy process holds, with their display labels", () => {
    const fresh = world()
    fresh.configuredCredential = undefined
    fresh.proxyCredentials = Option.some([
      { id: "github-k3n9x2ab", gate: "github", group: "github", label: "acme org" },
      { id: "github-p7q4m1zz", gate: "github", group: "github", label: "" },
      { id: "aws-x8k2m4pq", gate: "aws", group: "aws", label: "prod" },
    ])
    return Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      const reply = yield* browser.get(knownCredentials, "/api/credentials").pipe(Effect.flatMap(decode(KnownCredentials)))
      assert.deepStrictEqual(reply, {
        known: ["github-k3n9x2ab", "github-p7q4m1zz"],
        labels: { "github-k3n9x2ab": "acme org" },
        held: ["github-k3n9x2ab", "github-p7q4m1zz"],
      })
      // A locked vault serves no list: onboarding offers what scro saw, and nothing breaks.
      fresh.proxyCredentials = Option.none()
      const locked = yield* browser.get(knownCredentials, "/api/credentials").pipe(Effect.flatMap(decode(KnownCredentials)))
      assert.deepStrictEqual(locked, { known: [], labels: {}, held: null })
    }).pipe(Effect.provide(worldLayer(fresh)))
  })

  it.effect("says it cannot check an id when scro reads nothing through the proxy process", () =>
    Effect.gen(function* () {
      const { browser } = yield* setUpPhone
      assert.deepStrictEqual(yield* check(browser, "github-octo").pipe(Effect.flatMap(decode(CredentialCheck))), {
        status: "no-broker",
      })
      assert.strictEqual((yield* check(browser, "Not An Id")).status, 400)
    }).pipe(Effect.provide(worldLayer(world()))),
  )

  it.effect("checks an id by reading the token's GitHub user through the proxy process with it", () =>
    Effect.gen(function* () {
      const { broker, url } = yield* fakeBroker(viewer, ["github-main", "github-octo"])
      yield* Effect.gen(function* () {
        const { browser } = yield* setUpPhone
        const result = (credential: string) => check(browser, credential).pipe(Effect.flatMap(decode(CredentialCheck)))
        assert.deepStrictEqual(yield* result("github-octo"), { status: "ok", login: "octo-bot" })
        assert.deepStrictEqual(yield* result("github-typo"), { status: "unknown" })
        assert.deepStrictEqual(broker.readWith, ["github-octo"])
        assert.deepStrictEqual(
          broker.refused.map((r) => r.status),
          [403],
        )
      }).pipe(Effect.provide(worldLayer(world(), url)))
    }),
  )
})
