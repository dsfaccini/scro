import { createECDH, randomBytes } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Option, Schema } from "effect"
import { TestClock } from "effect/testing"
import { decode, newAuthenticator, setUp, signIn, TestBrowser, TestWorld, worldLayer } from "../../test/harness"
import { appLayer } from "./app-layer"
import { listApprovals } from "./approvals/handlers"
import { defaultSessionIdleMillis, sessionMaxMillis, WebConfig } from "./config"
import { pushSubscribe } from "./notify/handlers"
import { PushSubscriptions } from "./notify/push-subscriptions"
import { logoutEverywhere, sessionStatus } from "./session-routes"
import { currentSession, sessionCookie, Sessions } from "./sessions"

const secureLayer = appLayer(
  Layer.effect(
    WebConfig,
    WebConfig.make({ origin: "https://scro.example.com", databasePath: ":memory:" }),
  ),
)

describe("sessions outside localhost", () => {
  it.effect("use a Secure __Host- cookie", () =>
    Effect.gen(function* () {
      assert.strictEqual(
        yield* sessionCookie("token"),
        "__Host-scro-session=token; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800; Secure",
      )
    }).pipe(Effect.provide(secureLayer)),
  )

  it.effect("ignore a cookie without the __Host- prefix", () =>
    Effect.gen(function* () {
      const token = yield* (yield* Sessions).start("p")
      const request = (cookie: string) => new Request("https://scro.example.com/", { headers: { cookie } })
      assert.isTrue(Option.isSome(yield* currentSession(request(`__Host-scro-session=${token}`))))
      assert.isTrue(Option.isNone(yield* currentSession(request(`scro-session=${token}`))))
    }).pipe(Effect.provide(secureLayer)),
  )
})

const idleLayer = (sessionIdleMillis?: number) =>
  appLayer(
    Layer.effect(
      WebConfig,
      WebConfig.make({ origin: "https://scro.example.com", databasePath: ":memory:", ...(sessionIdleMillis === undefined ? {} : { sessionIdleMillis }) }),
    ),
  )

describe("a session's idle end (F3)", () => {
  it.effect("is 24 h after its last request by default, and each request moves it", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const token = yield* sessions.start("p")
      yield* TestClock.adjust(defaultSessionIdleMillis - 1)
      assert.isTrue(Option.isSome(yield* sessions.find(token)))
      yield* TestClock.adjust(defaultSessionIdleMillis - 1)
      assert.isTrue(Option.isSome(yield* sessions.find(token)))
      yield* TestClock.adjust(defaultSessionIdleMillis)
      assert.isTrue(Option.isNone(yield* sessions.find(token)))
    }).pipe(Effect.provide(idleLayer())),
  )

  it.effect("takes SCRO_GATE_SESSION_IDLE up to 7 days, and never outlives the 7-day end", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const token = yield* sessions.start("p")
      yield* TestClock.adjust(sessionMaxMillis - 1)
      assert.isTrue(Option.isSome(yield* sessions.find(token)))
      yield* TestClock.adjust(1)
      assert.isTrue(Option.isNone(yield* sessions.find(token)))
    }).pipe(Effect.provide(idleLayer(sessionMaxMillis))),
  )
})

describe("sign out everywhere", () => {
  const signedIn = (browser: TestBrowser) =>
    browser.get(sessionStatus, "/api/session").pipe(
      Effect.flatMap(decode(Schema.Struct({ signedIn: Schema.Boolean }))),
      Effect.map((status) => status.signedIn),
    )

  /** A browser's push subscription at `endpoint`, with keys of the shape a browser sends. */
  const subscription = (endpoint: string) => ({
    endpoint,
    keys: { p256dh: createECDH("prime256v1").generateKeys().toString("base64url"), auth: randomBytes(16).toString("base64url") },
  })

  it.effect("ends the session of every browser, not only the one that asked, and keeps every push subscription (C272)", () =>
    Effect.gen(function* () {
      const phone = newAuthenticator()
      const onPhone = new TestBrowser()
      assert.strictEqual((yield* setUp(onPhone, phone)).status, 200)
      const onLaptop = new TestBrowser()
      assert.strictEqual((yield* signIn(onLaptop, phone)).status, 200)
      for (const [browser, endpoint] of [
        [onPhone, "https://push.example/send/phone"],
        [onLaptop, "https://push.example/send/laptop"],
      ] as const) {
        assert.strictEqual((yield* browser.post(pushSubscribe, "/api/push/subscribe", subscription(endpoint))).status, 200)
      }
      assert.deepStrictEqual([yield* signedIn(onPhone), yield* signedIn(onLaptop)], [true, true])
      assert.strictEqual((yield* onLaptop.post(logoutEverywhere, "/api/logout-everywhere", {})).status, 200)
      assert.deepStrictEqual([yield* signedIn(onPhone), yield* signedIn(onLaptop)], [false, false])
      assert.strictEqual((yield* onPhone.get(listApprovals, "/api/approvals")).status, 401)
      // A session cannot silence another device: a phone thief signing out everywhere leaves the laptop's notifications.
      const kept = yield* (yield* PushSubscriptions).list
      assert.sameMembers(
        kept.flatMap((d) => (d._tag === "WebPush" ? [d.subscription.endpoint] : [])),
        ["https://push.example/send/phone", "https://push.example/send/laptop"],
      )
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )
})
