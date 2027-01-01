import { createECDH, randomBytes } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { decode, newAuthenticator, setUp, signIn, TestBrowser, TestWorld, worldLayer } from "../../test/harness"
import { appLayer } from "./app-layer"
import { listApprovals } from "./approvals/handlers"
import { RememberedPicks } from "./approvals/remembered-picks"
import { defaultSessionIdleMillis, sessionMaxMillis, WebConfig } from "./config"
import { pushSubscribe } from "./notify/handlers"
import { PushSubscriptions } from "./notify/push-subscriptions"
import { PersonSettings } from "./person-settings"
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

  it.effect("scopes endAll, person_settings, and remembered_picks by principal_id while endAllVaultWide revokes all", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const settings = yield* PersonSettings
      const picks = yield* RememberedPicks
      const sql = yield* SqlClient.SqlClient

      const alicePhone = yield* sessions.start("pk_alice_1", "alice")
      const aliceLaptop = yield* sessions.start("pk_alice_2", "alice")
      const bobLaptop = yield* sessions.start("pk_bob_1", "bob")

      // Separate settings per principal.
      yield* settings.forPrincipal("alice").setAfterDecision("list")
      yield* settings.forPrincipal("alice").setSkipApprovalDone(true)
      yield* settings.forPrincipal("bob").setAfterDecision("next")
      yield* settings.forPrincipal("bob").setSkipApprovalDone(false)

      // Separate remembered picks per principal for the same (gate, agent_id, kind).
      yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, created_at)
                 VALUES ('apr_pa', 'github', 'laptop', 'fp_a', 's', '{}', 'req_a', 'approved', '{}', 1),
                        ('apr_pb', 'github', 'laptop', 'fp_b', 's', '{}', 'req_b', 'approved', '{}', 1)`
      const scope = JSON.stringify({
        agentId: "laptop",
        action: "label.add",
        repo: "o/r",
        wholeRepo: true,
        targets: {},
        limit: { minutes: 30, uses: 5 },
      })
      yield* sql`INSERT INTO grants (id, gate, approval_id, agent_id, scope, created_at, expires_at, uses, used)
                 VALUES ('gr_pa', 'github', 'apr_pa', 'laptop', ${scope}, 10, 999999999, 5, 0),
                        ('gr_pb', 'github', 'apr_pb', 'laptop', ${scope}, 10, 999999999, 5, 0)`
      yield* picks.remember({ principalId: "alice", gate: "github", agentId: "laptop", kind: "k1", grantId: "gr_pa", signedAt: 100 })
      yield* picks.remember({ principalId: "bob", gate: "github", agentId: "laptop", kind: "k1", grantId: "gr_pb", signedAt: 100 })

      // Alice signs out everywhere: only Alice's sessions end and her epoch bumps.
      yield* sessions.endAll("alice")
      assert.isTrue(Option.isNone(yield* sessions.find(alicePhone)))
      assert.isTrue(Option.isNone(yield* sessions.find(aliceLaptop)))
      const bobFound = yield* sessions.find(bobLaptop)
      assert.strictEqual(Option.map(bobFound, (s) => s.principalId).pipe(Option.getOrUndefined), "bob")

      const epochs = yield* sql`SELECT principal_id, epoch FROM principal_signout_epochs ORDER BY principal_id`
      assert.deepStrictEqual(epochs, [{ principal_id: "alice", epoch: 1 }])

      // Bob's settings and remembered picks remain untouched.
      assert.strictEqual(yield* settings.forPrincipal("alice").afterDecision, "list")
      assert.strictEqual(yield* settings.forPrincipal("bob").afterDecision, "next")
      assert.strictEqual(yield* settings.forPrincipal("alice").skipApprovalDone, true)
      assert.strictEqual(yield* settings.forPrincipal("bob").skipApprovalDone, false)

      assert.deepStrictEqual((yield* picks.list(200, "alice")).map((r) => r.grant_id), ["gr_pa"])
      assert.deepStrictEqual((yield* picks.list(200, "bob")).map((r) => r.grant_id), ["gr_pb"])
      assert.isTrue(yield* picks.forget({ principalId: "alice", gate: "github", agentId: "laptop", kind: "k1" }))
      assert.lengthOf(yield* picks.list(200, "alice"), 0)
      assert.deepStrictEqual((yield* picks.list(200, "bob")).map((r) => r.grant_id), ["gr_pb"])

      // Explicit vault-wide revocation ends Bob's session too.
      yield* sessions.endAllVaultWide
      assert.isTrue(Option.isNone(yield* sessions.find(bobLaptop)))
    }).pipe(Effect.provide(idleLayer())),
  )
})
