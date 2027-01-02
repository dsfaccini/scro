import { createECDH, randomBytes } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { decode, newAuthenticator, setUp, signIn, TestBrowser, TestWorld, worldLayer } from "../../test/harness"
import { appLayer } from "./app-layer"
import { listApprovals } from "./approvals/handlers"
import { forgetRememberedPickRoute, RememberedPicks } from "./approvals/remembered-picks"
import { defaultSessionIdleMillis, sessionMaxMillis, WebConfig } from "./config"
import { pushSubscribe } from "./notify/handlers"
import { PushSubscriptions } from "./notify/push-subscriptions"
import { getSettings, PersonSettings, settingsRoute } from "./person-settings"
import { sha256Base64Url } from "./crypto"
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

  it.effect("enforces principal_signout_epochs, clears pending signins for principal, prevents cross-principal grantId forget, and gates org comms settings", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const settings = yield* PersonSettings
      const picks = yield* RememberedPicks
      const sql = yield* SqlClient.SqlClient

      // Seed verified signins for alice and bob.
      yield* sql`INSERT INTO signins (nonce_hash, cookie_hash, code_hash, passkey_id, principal_id, expires_at)
                 VALUES ('n_alice', 'c_alice', 'ch_alice', 'pk_a', 'alice', 999999999999),
                        ('n_bob', 'c_bob', 'ch_bob', 'pk_b', 'bob', 999999999999)`
      const aliceTok = yield* sessions.start("pk_a", "alice")
      const bobTok = yield* sessions.start("pk_b", "bob")
      const aliceHash = sha256Base64Url(aliceTok)
      assert.isTrue(yield* sessions.isPublishedActive(aliceHash))

      // Bumping principal_signout_epochs directly invalidates Alice's session even before row deletion.
      yield* sql`INSERT INTO principal_signout_epochs (principal_id, epoch) VALUES ('alice', 1)`
      assert.isFalse(yield* sessions.isPublishedActive(aliceHash))
      assert.isTrue(Option.isNone(yield* sessions.find(aliceTok)))
      assert.isTrue(Option.isSome(yield* sessions.find(bobTok)))

      // New session for Alice after epoch bump captures epoch 1 and works normally.
      const aliceFresh = yield* sessions.start("pk_a", "alice")
      assert.strictEqual(
        Option.map(yield* sessions.find(aliceFresh), (s) => s.principalSignoutEpoch).pipe(Option.getOrUndefined),
        1,
      )

      // Calling endAll("alice") clears Alice's verified signins without touching Bob's.
      yield* sessions.endAll("alice")
      assert.lengthOf(yield* sql`SELECT nonce_hash FROM signins WHERE principal_id = 'alice'`, 0)
      assert.lengthOf(yield* sql`SELECT nonce_hash FROM signins WHERE principal_id = 'bob'`, 1)
      assert.isTrue(Option.isSome(yield* sessions.find(bobTok)))

      // Calling endAll("owner") does NOT wipe an unverified pre-verify in-flight sign-in
      // (whose default principal_id column is 'owner' before a passkey identifies the principal).
      yield* sql`INSERT INTO signins (nonce_hash, cookie_hash, principal_id, expires_at)
                 VALUES ('n_unverified', 'c_unverified', 'owner', 999999999999)`
      yield* sessions.endAll("owner")
      assert.lengthOf(yield* sql`SELECT nonce_hash FROM signins WHERE nonce_hash = 'n_unverified'`, 1)

      // Snapshotting principal_signout_epoch at verifyWithWitness prevents a pre-endAll verification
      // from minting a live session afterward.
      const { SignIns, finishSignIn } = yield* Effect.promise(() => import("./signin"))
      const signIns = yield* SignIns
      const started = yield* signIns.start
      const verified = yield* signIns.verifyWithWitness(sha256Base64Url(started.nonce), "pk_carol", undefined, "carol")
      assert.isTrue(Option.isSome(verified))
      const [snapRow] = yield* sql`SELECT principal_signout_epoch FROM signins WHERE nonce_hash = ${sha256Base64Url(started.nonce)}`
      assert.strictEqual(Reflect.get(Object(snapRow), "principal_signout_epoch"), 0)
      // Simulate endAll("carol") bumping Carol's epoch from 0 -> 1 without deleting the row (race window).
      yield* sql`INSERT INTO principal_signout_epochs (principal_id, epoch) VALUES ('carol', 1)
                 ON CONFLICT (principal_id) DO UPDATE SET epoch = epoch + 1`
      const staleFinish = yield* finishSignIn(
        new Request("https://scro.example.com/api/signin/finish", {
          method: "POST",
          headers: {
            origin: "https://scro.example.com",
            "content-type": "application/json",
            cookie: `__Host-scro-signin=${started.cookie}`,
          },
          body: JSON.stringify({ code: Option.getOrThrow(verified).code }),
        }),
      )
      assert.strictEqual(staleFinish.status, 401)
      // Direct Sessions.start with the snapshotted pre-endAll epoch also fails validation immediately.
      const staleTok = yield* sessions.start("pk_carol", "carol", 0)
      assert.isTrue(Option.isNone(yield* sessions.find(staleTok)))

      // Cross-principal { grantId } forget IDOR protection: Alice cannot delete Bob's remembered pick.
      yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, created_at)
                 VALUES ('apr_idor', 'github', 'laptop', 'fp_i', 's', '{}', 'req_i', 'approved', '{}', 1)`
      const scope = JSON.stringify({
        agentId: "laptop",
        action: "label.add",
        repo: "o/r",
        wholeRepo: true,
        targets: {},
        limit: { minutes: 30, uses: 5 },
      })
      yield* sql`INSERT INTO grants (id, gate, approval_id, agent_id, scope, created_at, expires_at, uses, used)
                 VALUES ('gr_bob_only', 'github', 'apr_idor', 'laptop', ${scope}, 10, 999999999, 5, 0)`
      yield* picks.remember({ principalId: "bob", gate: "github", agentId: "laptop", kind: "k_idor", grantId: "gr_bob_only", signedAt: 100 })
      const aliceSession2 = yield* sessions.start("pk_a", "alice")
      const forgetRes = yield* forgetRememberedPickRoute(
        new Request("https://scro.example.com/api/remembered-picks/forget", {
          method: "POST",
          headers: {
            origin: "https://scro.example.com",
            "content-type": "application/json",
            cookie: `__Host-scro-session=${aliceSession2}`,
          },
          body: JSON.stringify({ grantId: "gr_bob_only" }),
        }),
      )
      assert.strictEqual(forgetRes.status, 200)
      assert.deepStrictEqual((yield* picks.list(200, "bob")).map((r) => r.grant_id), ["gr_bob_only"])

      // Non-owner cannot mutate org-wide comms limits (403) and reads them from 'owner'.
      yield* settings.forPrincipal("owner").setAgentNoteMaxChars(900)
      const aliceOrgAttempt = yield* settingsRoute(
        new Request("https://scro.example.com/api/settings", {
          method: "POST",
          headers: {
            origin: "https://scro.example.com",
            "content-type": "application/json",
            cookie: `__Host-scro-session=${aliceSession2}`,
          },
          body: JSON.stringify({ agentNoteMaxChars: 10 }),
        }),
      )
      assert.strictEqual(aliceOrgAttempt.status, 403)
      assert.strictEqual(yield* settings.forPrincipal("owner").agentNoteMaxChars, 900)

      const aliceRead = yield* getSettings(
        new Request("https://scro.example.com/api/settings", {
          method: "GET",
          headers: { cookie: `__Host-scro-session=${aliceSession2}` },
        }),
      )
      assert.strictEqual(aliceRead.status, 200)
      const aliceBody = yield* Effect.promise(() => aliceRead.json())
      assert.strictEqual(aliceBody.agentNoteMaxChars, 900)
    }).pipe(Effect.provide(idleLayer())),
  )
})
