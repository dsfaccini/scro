import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Cause, Clock, Effect, Fiber, Logger, Option, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import { PushDeviceList, type NoticeKind } from "../../lib/approval-api"
import { importKeyPair, newDeviceKey, openNotice } from "../../../test/hpke-keys"
import {
  brokerCall,
  decode,
  enroll,
  holding,
  newAuthenticator,
  pendingApprovals,
  relayUrl,
  RelaySend,
  runOutHold,
  setUp,
  signIn,
  TestBrowser,
  TestWorld,
  unlist,
  worldLayer,
} from "../../../test/harness"
import { sha256Base64Url } from "../crypto"
import type { SecurityChange } from "../proxy-vault-state"
import { logout, logoutEverywhere, sessionStatus } from "../session-routes"
import { requireSession, Sessions } from "../sessions"
import { pushIds } from "../waiting"
import { listPushDevices, pushApnsMute, pushApnsRegister, pushApnsUnregister, stopPushDevice } from "./handlers"
import { sealBaseFromFixedKey } from "./hpke"
import { lapseNoticeMillis, lapseNotices } from "./lapse-notices"
import { securityNotice } from "./lock-alerts"
import { type Notice, Notifier } from "./notifier"
import { noticeInfo, noticeJson, noticeSeal, relayOutcome, sealedNotice, sealedNoticeMaxBytes, sealNotice } from "./push-relay"
import { passkeyGoneAlertsMillis, PushSubscriptions, pushSubscriptionIdleMillis } from "./push-subscriptions"

const NoticeVector = Schema.Struct({
  notice_hpke: Schema.Struct({
    device_sk: Schema.String,
    device_key: Schema.String,
    ephemeral_sk: Schema.String,
    ephemeral_key: Schema.String,
    info: Schema.String,
    plaintext: Schema.String,
    sealed_notice: Schema.String,
  }),
})
const vector = Schema.decodeUnknownSync(Schema.fromJsonString(NoticeVector))(
  readFileSync(new URL("../../../../../../docs/testdata/notice_hpke.json", import.meta.url), "utf8"),
).notice_hpke

const bytes = (text: string) => new Uint8Array(Buffer.from(text, "base64url"))

/** A relay token of the shape `push-relay.md` §1 gives: base64url of 0x01, a nonce and a sealed JSON. */
const relayToken = (n: number) => `AQ${Buffer.from(`relay token ${n} `.repeat(12)).toString("base64url")}`
/** 2100-01-01, Unix seconds: a relay token no test outlives. */
const farExpiry = 4_102_444_800

const hour = 60 * 60 * 1000

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

/** A scro app on a phone: its device key pair and the device key it registers. */
const newApp = Effect.promise(newDeviceKey)

const register = (browser: TestBrowser, deviceKey: string, token = relayToken(0), expiresAt = farExpiry, headers: Record<string, string> = {}) =>
  browser.post(pushApnsRegister, "/api/push/apns", { relay_token: token, relay_expires_at: expiresAt, device_key: deviceKey }, headers)

const browserSession = (browser: TestBrowser) =>
  requireSession(new Request("http://localhost:3000/api/push/apns", { headers: { cookie: browser.cookie ?? "" } }))

/** The `/v1/send` bodies the gate posted to the relay. */
const relayed = (world: TestWorld) =>
  world.sent.filter((r) => r.url === `${relayUrl}/v1/send`).map((r) => Schema.decodeUnknownSync(Schema.fromJsonString(RelaySend))(r.body))

/** Whether a notice of `kind` reaches the relay token `token`. */
const reaches = (world: TestWorld, token: string, kind: NoticeKind = "approval") =>
  Effect.gen(function* () {
    const before = relayed(world).filter((s) => s.relay_token === token).length
    yield* (yield* Notifier).notify({ kind, title: "scro: approval needed", body: "A request waits.", url: "http://localhost:3000/approvals" })
    return relayed(world).filter((s) => s.relay_token === token).length > before
  })

/**
 * What `effect` gave, and what the logs said while it ran: each message, and
 * the cause logged with it pretty-printed, since Effect moves a `Cause`
 * argument of a log out of its message.
 */
const logsOf = <A, E, R>(effect: Effect.Effect<A, E, R>) => {
  const lines: Array<string> = []
  const capture = Logger.layer([Logger.make((options) => void lines.push(JSON.stringify(options.message), Cause.pretty(options.cause)))])
  return effect.pipe(
    Effect.provide(capture),
    Effect.map((value) => ({ value, logs: lines.join("\n") })),
  )
}

describe("the sealed notice (push-relay.md §3)", () => {
  it("seals docs/testdata/notice_hpke.json's plaintext to its device key, from its ephemeral key, byte for byte; the device key opens it, and a notice sealed from a fresh key", async () => {
    assert.strictEqual(vector.info, new TextDecoder().decode(noticeInfo))
    const ephemeral = await importKeyPair(bytes(vector.ephemeral_sk), bytes(vector.ephemeral_key))
    assert.strictEqual(sealedNotice(await sealBaseFromFixedKey(noticeSeal(vector.device_key, vector.plaintext), ephemeral)), vector.sealed_notice)
    const device = await importKeyPair(bytes(vector.device_sk), bytes(vector.device_key))
    assert.strictEqual(await openNotice(device, vector.sealed_notice), vector.plaintext)
    const fresh = await sealNotice(vector.device_key, vector.plaintext)
    assert.notStrictEqual(fresh, vector.sealed_notice)
    assert.strictEqual(await openNotice(device, fresh), vector.plaintext)
    // The vector's notice is a payload the gate sends, enc first.
    assert.strictEqual(noticeJson(JSON.parse(vector.plaintext)), vector.plaintext)
    assert.deepStrictEqual(bytes(vector.sealed_notice).subarray(0, 65), bytes(vector.ephemeral_key))
  })

  it(`drops the waiting list's ids and keeps its count when the notice would seal to more than ${sealedNoticeMaxBytes} bytes; refuses one too long even so`, () => {
    const all = Array.from({ length: 300 }, (_, i) => `unfreeze:${"o".repeat(39)}/${"r".repeat(60)}#${i}@1795753452631`)
    const payload = {
      title: "scro: approval needed",
      body: `git.push octo/${"r".repeat(100)} ${"b".repeat(255)}`,
      url: `https://scro.example.com/approvals/apr_${"x".repeat(16)}`,
      // An agent's notice at its window's end names each of its pending approvals.
      waits: Array.from({ length: 12 }, (_, i) => `approval:apr_${String(i).padStart(16, "x")}`),
      waiting: { count: all.length, ...pushIds(all), unread: [] },
    }
    // The Web Push payload with its ids is too long to seal.
    assert.isAbove(65 + Buffer.byteLength(JSON.stringify(payload)) + 16, sealedNoticeMaxBytes)
    const cut = noticeJson(payload) ?? ""
    assert.isAtMost(65 + Buffer.byteLength(cut) + 16, sealedNoticeMaxBytes)
    assert.deepStrictEqual(JSON.parse(cut), { ...payload, waiting: { count: 300, ids: [], partial: true, unread: [] } })
    const short = { ...payload, waiting: { count: 3, ...pushIds(all.slice(0, 3)), unread: [] } }
    assert.strictEqual(noticeJson(short), JSON.stringify(short))
    assert.isUndefined(noticeJson({ ...payload, body: "b".repeat(sealedNoticeMaxBytes) }))
  })
})

describe("APNs devices (push-relay.md §6)", () => {
  it.effect("a relay send succeeds only with HTTP 200 and the JSON sent acknowledgment", () =>
    Effect.gen(function* () {
      const sent = yield* logsOf(relayOutcome(Response.json({ status: "sent" })))
      assert.deepStrictEqual(sent, { value: "sent", logs: "" })

      for (const response of [
        new Response("<html>Relay configuration</html>", { headers: { "content-type": "text/html" } }),
        Response.json({ status: "ok" }),
        Response.json({ status: "sent" }, { status: 201 }),
      ]) {
        const failed = yield* logsOf(relayOutcome(response))
        assert.strictEqual(failed.value, "other")
        assert.include(failed.logs, `push relay answered ${response.status}`)
      }
    }),
  )

  it.effect("registering needs a session, the UI origin, a device key on the curve and a relay token of the relay's alphabet and length; it answers the device's id", () =>
    Effect.gen(function* () {
      const app = yield* newApp
      assert.strictEqual((yield* register(new TestBrowser(), app.deviceKey)).status, 401)
      const { browser } = yield* signedIn
      assert.strictEqual((yield* register(browser, app.deviceKey, relayToken(0), farExpiry, { origin: "https://evil.example" })).status, 403)
      const offCurve = bytes(app.deviceKey)
      offCurve[64] = (offCurve[64] ?? 0) ^ 1
      const compressed = new Uint8Array([2 + ((bytes(app.deviceKey)[64] ?? 0) & 1), ...bytes(app.deviceKey).subarray(1, 33)])
      for (const deviceKey of [Buffer.from(offCurve).toString("base64url"), Buffer.from(compressed).toString("base64url"), `${app.deviceKey}A`, ""]) {
        assert.strictEqual((yield* register(browser, deviceKey)).status, 400, deviceKey)
      }
      for (const token of [`${relayToken(0)}=`, relayToken(0).replace("A", "+"), "A".repeat(99), "A".repeat(1025)]) {
        assert.strictEqual((yield* register(browser, app.deviceKey, token)).status, 400, token)
      }
      for (const expiresAt of [0, 1.5, -1]) {
        assert.strictEqual((yield* register(browser, app.deviceKey, relayToken(0), expiresAt)).status, 400, String(expiresAt))
      }
      assert.deepStrictEqual((yield* register(browser, app.deviceKey)).body, { id: sha256Base64Url(app.deviceKey), muted: [] })
      assert.strictEqual((yield* register(browser, app.deviceKey, "A".repeat(1024))).status, 200)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("registering a relay token whose expiry is not in the future answers 400 with a message that says what to do", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const app = yield* newApp
      yield* TestClock.adjust(hour)
      const expired = yield* register(browser, app.deviceKey, relayToken(0), 3600)
      assert.deepStrictEqual([expired.status, expired.body], [
        400,
        { error: "This relay token has expired. Register with the push relay again, then send its new relay token." },
      ])
      assert.strictEqual((yield* register(browser, app.deviceKey, relayToken(0), 3601)).status, 200)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("with SCRO_GATE_PUSH_RELAY_URL off, registering answers a message that names it, and no notice goes to a relay", () => {
    const world = new TestWorld()
    world.pushRelay = undefined
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const app = yield* newApp
      const refused = yield* register(browser, app.deviceKey)
      assert.strictEqual(refused.status, 503)
      assert.include(JSON.stringify(refused.body), "SCRO_GATE_PUSH_RELAY_URL")
      // A device registered while a relay was set gets nothing once it is off.
      const session = yield* browserSession(browser)
      const stored = yield* (yield* PushSubscriptions).addApns(
        { relay_token: relayToken(0), relay_expires_at: farExpiry, device_key: app.deviceKey }, session, null,
      )
      assert.deepStrictEqual(stored, Option.some([]))
      yield* (yield* Notifier).notify({ kind: "lock", title: "The vault locked", body: "Locked.", url: "https://vault.example", everyDevice: true })
      assert.deepStrictEqual(world.sent.filter((r) => r.url.includes("/v1/send")), [])
      assert.strictEqual(world.notices.length, 1)
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a new approval reaches the app sealed to its device key, through the relay's /v1/send with redirects refused, active with a TTL of 3600, as C289 and immediate security notices and every other kind do", () => {
    const world = new TestWorld()
    world.setPullRequest({ repo: "octo/hello", number: 12, base: "main", headSha: "a".repeat(40), title: "t", labels: [] })
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const app = yield* newApp
      assert.strictEqual((yield* register(browser, app.deviceKey, relayToken(1))).status, 200)
      const held = yield* Effect.forkChild(
        brokerCall({ method: "PUT", url: "https://api.github.com/repos/octo/hello/pulls/12/merge", body: JSON.stringify({ sha: "a".repeat(40) }) }),
      )
      const [id = ""] = yield* pendingApprovals(browser)
      yield* holding(1)
      const [send] = relayed(world)
      assert.deepStrictEqual(world.sent.filter((r) => r.url === `${relayUrl}/v1/send`).map((r) => [r.method, r.headers["content-type"], r.redirect]), [
        ["POST", "application/json", "error"],
      ])
      assert.deepStrictEqual({ ...send, notice: "" }, { relay_token: relayToken(1), notice: "", level: "active", ttl: 3600 })
      assert.isAtMost(bytes(send?.notice ?? "").length, sealedNoticeMaxBytes)
      assert.deepStrictEqual(JSON.parse(yield* Effect.promise(() => openNotice(app.pair, send?.notice ?? ""))), {
        title: "scro: approval needed",
        body: `Merge a pull request: "pr.merge octo/hello#12 base main"`,
        url: `http://localhost:3000/approvals/${id}`,
        waits: [`approval:${id}`],
        waiting: { count: 1, ids: [`approval:${id}`], unread: ["vault", "keys", "tokens"], partial: false },
      })
      yield* runOutHold()
      yield* Fiber.join(held)

      const levelOf = (notice: Notice) =>
        Effect.gen(function* () {
          yield* (yield* Notifier).notify(notice)
          return relayed(world).at(-1)?.level
        })
      const vault = "https://vault.example"
      const change: SecurityChange = {
        id: "AAAAAAAAAAAAAAAAAAAAAA",
        kind: "passkey.remove",
        target_name: "YubiKey",
        signer_name: "iPhone",
        started_at: "1970-01-01T00:00:00.000Z",
        earliest_finish_at: "1970-01-02T00:00:00.000Z",
      }
      // The C289 notices of a pending passkey add or remove, at each stage: active and omitting `waiting`.
      for (const stage of ["started", "soon", "due", "ended"] satisfies ReadonlyArray<Parameters<typeof securityNotice>[1]>) {
        const alert = securityNotice(change, stage)
        assert.strictEqual(yield* levelOf({ ...alert, kind: "lock", url: vault }), "active", stage)
        assert.deepStrictEqual(
          JSON.parse(yield* Effect.promise(() => openNotice(app.pair, relayed(world).at(-1)?.notice ?? ""))),
          { title: alert.title, body: alert.body, url: vault, waits: [] },
        )
      }
      assert.strictEqual(yield* levelOf({ kind: "lock", title: "The vault locked", body: "Locked.", url: vault }), "active")
      for (const kind of ["proposal", "token", "key", "passkey_offer", "unfreeze", "scan"] satisfies ReadonlyArray<NoticeKind>) {
        assert.strictEqual(yield* levelOf({ kind, title: "t", body: "b", url: "http://localhost:3000" }), "active", kind)
      }

      // Immediate new-device security notices also send active with a minimal payload omitting `waiting`.
      const sendSecurity = (yield* Notifier).sendSecurityNotice
      assert.isDefined(sendSecurity)
      if (sendSecurity !== undefined) {
        const outcome = yield* sendSecurity(
          { _tag: "Apns", device: { deviceKey: app.deviceKey, relayToken: relayToken(1), relayExpiresAt: farExpiry } },
          {
            title: "New device sign-in waiting",
            body: "Started 2026-12-14 00:00 UTC. Open scro to review or stop it.",
            url: `${vault}/#device-review=YXR0ZW1wdC1icm93c2VyMQ`,
            tag: "scro-sec:ZXZ0LW9wZW5lZC0wMDAwMQ",
            waits: [],
          },
        )
        assert.strictEqual(outcome, "acked")
        const secSend = relayed(world).at(-1)
        assert.deepStrictEqual({ ...secSend, notice: "" }, { relay_token: relayToken(1), notice: "", level: "active", ttl: 3600 })
        assert.deepStrictEqual(JSON.parse(yield* Effect.promise(() => openNotice(app.pair, secSend?.notice ?? ""))), {
          title: "New device sign-in waiting",
          body: "Started 2026-12-14 00:00 UTC. Open scro to review or stop it.",
          url: `${vault}/#device-review=YXR0ZW1wdC1icm93c2VyMQ`,
          tag: "scro-sec:ZXZ0LW9wZW5lZC0wMDAwMQ",
          waits: [],
        })
      }
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("only the live owning session renews an APNs device, and a new pairing uses its own device key", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const app = yield* newApp
      const id = sha256Base64Url(app.deviceKey)
      yield* register(browser, app.deviceKey, relayToken(1))
      const mute = (as: TestBrowser, muted: ReadonlyArray<NoticeKind>) =>
        as.post(pushApnsMute, "/api/push/apns/muted", { device_key: app.deviceKey, muted })
      const sql = yield* SqlClient.SqlClient
      assert.deepStrictEqual((yield* mute(browser, ["proposal"])).body, { ok: true, muted: ["proposal"] })
      assert.isFalse(yield* reaches(world, relayToken(1), "proposal"))
      assert.isTrue(yield* reaches(world, relayToken(1), "approval"))

      const renewed = yield* register(browser, app.deviceKey, relayToken(2), farExpiry - 1)
      assert.deepStrictEqual([renewed.status, renewed.body], [200, { id, muted: ["proposal"] }])
      assert.isFalse(yield* reaches(world, relayToken(1)))
      assert.isFalse(yield* reaches(world, relayToken(2), "proposal"))

      const other = new TestBrowser()
      assert.strictEqual((yield* signIn(other, phone)).status, 200)
      yield* TestClock.adjust(hour)
      const stored = sql`SELECT * FROM push_subscriptions`
      const before = yield* stored
      assert.lengthOf(before, 1)
      const refused = yield* register(other, app.deviceKey, relayToken(3), farExpiry, { "user-agent": "scro-test" })
      assert.strictEqual(refused.status, 409)
      assert.include(JSON.stringify(refused.body), "Pair the scro app again")
      assert.strictEqual((yield* mute(other, [])).status, 404)
      assert.strictEqual((yield* other.post(pushApnsUnregister, "/api/push/apns/unregister", { device_key: app.deviceKey })).status, 200)
      assert.deepStrictEqual(yield* stored, before)
      assert.isTrue(yield* reaches(world, relayToken(2)))
      assert.isFalse(yield* reaches(world, relayToken(2), "proposal"))
      assert.isFalse(yield* reaches(world, relayToken(3)))

      // A security notice reaches it whatever it mutes (C289).
      yield* mute(browser, ["lock"])
      const sentBefore = relayed(world).length
      yield* (yield* Notifier).notify({ kind: "lock", title: "iPhone started removing passkey YubiKey", body: "…", url: "https://vault.example", everyDevice: true })
      assert.deepStrictEqual(relayed(world).slice(sentBefore).map((send) => send.relay_token), [relayToken(2)])

      const fresh = yield* newApp
      assert.deepStrictEqual((yield* register(other, fresh.deviceKey, relayToken(3))).body, { id: sha256Base64Url(fresh.deviceKey), muted: [] })
      assert.strictEqual((yield* browser.post(pushApnsUnregister, "/api/push/apns/unregister", { device_key: app.deviceKey })).status, 200)
      assert.isFalse(yield* reaches(world, relayToken(2)))
      assert.isTrue(yield* reaches(world, relayToken(3)))
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("an APNs registration cannot commit after its authenticated session ends", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const app = yield* newApp
      const session = yield* browserSession(browser)
      yield* register(browser, app.deviceKey, relayToken(1))
      yield* (yield* Sessions).endAllVaultWide
      const subscriptions = yield* PushSubscriptions
      const refresh = { device_key: app.deviceKey, relay_token: relayToken(2), relay_expires_at: farExpiry }
      assert.isTrue(Option.isNone(yield* subscriptions.addApns(refresh, session, null)))
      const fresh = yield* newApp
      assert.isTrue(Option.isNone(yield* subscriptions.addApns({ ...refresh, device_key: fresh.deviceKey }, session, null)))
      const sql = yield* SqlClient.SqlClient
      assert.deepStrictEqual(yield* sql`SELECT relay_token FROM push_subscriptions`, [{ relay_token: relayToken(1) }])
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("the relay's answers: 410 unregistered drops the device; 403 expired keeps it and logs a count; any other answer, a 410 without that body included, or none, is logged and keeps it; no log holds the relay token or the device key", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const app = yield* newApp
      yield* register(browser, app.deviceKey, relayToken(1))
      const stored = Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        return (yield* sql`SELECT device_key FROM push_subscriptions WHERE device_key IS NOT NULL`).length
      })
      const answered = (status: number | "unreachable", body?: unknown) =>
        Effect.gen(function* () {
          world.relayAnswer = status === "unreachable" ? status : { status, body }
          const { logs } = yield* logsOf(reaches(world, relayToken(1)))
          assert.notInclude(logs, relayToken(1))
          assert.notInclude(logs, app.deviceKey)
          return { logs, kept: (yield* stored) === 1 }
        })

      const expired = yield* answered(403, { error: "expired", message: "The relay token expired." })
      assert.isTrue(expired.kept)
      assert.include(expired.logs, "1 APNs device(s) hold an expired relay token")
      for (const [status, body, logged] of [
        [400, { error: "bad_request", message: "notice too long" }, "push relay answered 400 bad_request"],
        [429, { error: "rate_limited" }, "push relay answered 429 rate_limited"],
        [502, { error: "apns", reason: "TooManyRequests" }, "push relay answered 502 apns TooManyRequests"],
        [502, { error: "apns", reason: "apns_unreachable" }, "push relay answered 502 apns apns_unreachable"],
        [502, { error: "apns", reason: "apns_unreachable_extra" }, "push relay answered 502"],
        [502, { error: "apns", reason: "not a reason\nforged log line" }, "push relay answered 502"],
        [403, { error: "proof" }, "push relay answered 403 proof"],
        // A wrong SCRO_GATE_PUSH_RELAY_URL, or a front end that answers 410 Gone, drops no device.
        [410, "Gone", "push relay answered 410"],
        [410, { error: "gone" }, "push relay answered 410 gone"],
        [410, {}, "push relay answered 410"],
      ] satisfies ReadonlyArray<readonly [number, unknown, string]>) {
        const failed = yield* answered(status, body)
        assert.isTrue(failed.kept, String(status))
        assert.include(failed.logs, logged)
        assert.notInclude(failed.logs, "forged")
        assert.notInclude(failed.logs, "apns_unreachable_extra")
      }
      const unreachable = yield* answered("unreachable")
      assert.isTrue(unreachable.kept)
      assert.include(unreachable.logs, "did not answer, so this notice did not reach the scro app")
      const gone = yield* answered(410, { error: "unregistered" })
      assert.isFalse(gone.kept)
      assert.notInclude(gone.logs, "push relay answered")
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("the log check reads the cause a log carries, where Effect moves a Cause argument out of the message", () =>
    Effect.gen(function* () {
      const { logs } = yield* logsOf(Effect.logWarning("notification failed", Cause.fail(new Error(relayToken(1)))))
      assert.include(logs, relayToken(1))
    }),
  )

  it.effect("a 410 to a send with an old relay token keeps the device the app registered again meanwhile, with its new relay token and mutes; a 410 to its current one drops it", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const app = yield* newApp
      yield* register(browser, app.deviceKey, relayToken(1))
      assert.strictEqual((yield* browser.post(pushApnsMute, "/api/push/apns/muted", { device_key: app.deviceKey, muted: ["proposal"] })).status, 200)
      const sql = yield* SqlClient.SqlClient
      const stored = () => sql`SELECT relay_token, muted FROM push_subscriptions WHERE device_key = ${app.deviceKey}`
      // A notice in flight to relayToken(1) when the app registers relayToken(2); its answer, 410, comes after.
      yield* register(browser, app.deviceKey, relayToken(2))
      world.relayAnswer = { status: 410, body: { error: "unregistered" } }
      const inFlight = { deviceKey: app.deviceKey, relayToken: relayToken(1), relayExpiresAt: farExpiry }
      yield* (yield* Notifier).notifyDevice({ _tag: "Apns", device: inFlight }, { title: "t", body: "b", url: "http://localhost:3000/passkeys" })
      assert.strictEqual(relayed(world).at(-1)?.relay_token, relayToken(1))
      assert.deepStrictEqual(yield* stored(), [{ relay_token: relayToken(2), muted: '["proposal"]' }])
      assert.isTrue(yield* reaches(world, relayToken(2)))
      assert.deepStrictEqual(yield* stored(), [])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a relay token past its expiry is not sent; the device stays, counted, until the app registers a new one", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const app = yield* newApp
      yield* register(browser, app.deviceKey, relayToken(1), 3600)
      assert.isTrue(yield* reaches(world, relayToken(1)))
      yield* TestClock.adjust(hour)
      const expired = yield* logsOf(reaches(world, relayToken(1)))
      assert.isFalse(expired.value)
      assert.include(expired.logs, "1 APNs device(s) hold an expired relay token")
      yield* register(browser, app.deviceKey, relayToken(2), 3600 + 30 * 24 * 3600)
      assert.isTrue(yield* reaches(world, relayToken(2)))
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("an APNs device lives as a push subscription does (C272): visits renew it, it ends 30 days after the last, at its session's logout, and a day after its passkey left the list; signing out everywhere keeps it", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const app = yield* newApp
      yield* register(browser, app.deviceKey, relayToken(1))
      yield* TestClock.adjust(11 * hour)
      yield* browser.get(sessionStatus, "/api/session")
      yield* TestClock.adjust(pushSubscriptionIdleMillis - 1)
      assert.isTrue(yield* reaches(world, relayToken(1)))
      yield* TestClock.adjust(1)
      assert.isFalse(yield* reaches(world, relayToken(1), "lock"))

      assert.strictEqual((yield* signIn(browser, phone)).status, 200)
      const keptApp = yield* newApp
      assert.strictEqual((yield* register(browser, keptApp.deviceKey, relayToken(2))).status, 200)
      assert.strictEqual((yield* browser.post(logoutEverywhere, "/api/logout-everywhere", {})).status, 200)
      assert.isTrue(yield* reaches(world, relayToken(2)))
      assert.strictEqual((yield* signIn(browser, phone)).status, 200)
      assert.strictEqual((yield* register(browser, keptApp.deviceKey, relayToken(3))).status, 409)
      const newPairing = yield* newApp
      assert.strictEqual((yield* register(browser, newPairing.deviceKey, relayToken(3))).status, 200)
      assert.strictEqual((yield* browser.post(logout, "/api/logout", {})).status, 200)
      assert.isFalse(yield* reaches(world, relayToken(3), "lock"))
      assert.isTrue(yield* reaches(world, relayToken(2)))

      // A second phone's app, under a passkey the vault page then removes: lock alerts only, for a day.
      const other = newAuthenticator()
      yield* enroll(other, "approves only")
      const otherBrowser = new TestBrowser()
      assert.strictEqual((yield* signIn(otherBrowser, other)).status, 200)
      const otherApp = yield* newApp
      yield* register(otherBrowser, otherApp.deviceKey, relayToken(4))
      yield* unlist(other.credentialIds[0] ?? "")
      assert.strictEqual((yield* signIn(browser, phone)).status, 200)
      const goneAt = yield* Clock.currentTimeMillis
      assert.isFalse(yield* reaches(world, relayToken(4)))
      yield* TestClock.setTime(goneAt + passkeyGoneAlertsMillis - 1)
      assert.isTrue(yield* reaches(world, relayToken(4), "lock"))
      yield* TestClock.adjust(1)
      assert.isFalse(yield* reaches(world, relayToken(4), "lock"))
      const sql = yield* SqlClient.SqlClient
      assert.deepStrictEqual(yield* sql`SELECT device_key FROM push_subscriptions`, [{ device_key: keptApp.deviceKey }])
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("it gets its lapse notice through the relay, active, a week before it ends", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { browser } = yield* signedIn
      const app = yield* newApp
      yield* register(browser, app.deviceKey, relayToken(1))
      yield* TestClock.adjust(pushSubscriptionIdleMillis - lapseNoticeMillis)
      yield* lapseNotices
      yield* lapseNotices
      const sends = relayed(world)
      assert.deepStrictEqual(sends.map((s) => [s.relay_token, s.level]), [[relayToken(1), "active"]])
      const notice = Schema.decodeUnknownSync(Schema.Struct({ title: Schema.String, body: Schema.String, url: Schema.String }))(
        JSON.parse(yield* Effect.promise(() => openNotice(app.pair, sends[0]?.notice ?? ""))),
      )
      assert.deepStrictEqual(notice, {
        title: "scro notifications on this device end soon",
        body: "They end 1970-01-31 00:00 UTC. Open scro on this device before then to keep them.",
        url: "http://localhost:3000/passkeys",
      })
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("a device renewed while the poll sends another device's lapse notice keeps its new deadline", () =>
    Effect.gen(function* () {
      const { browser } = yield* signedIn
      const first = yield* newApp
      const second = yield* newApp
      yield* register(browser, first.deviceKey, relayToken(1))
      yield* register(browser, second.deviceKey, relayToken(2))
      yield* TestClock.adjust(pushSubscriptionIdleMillis - lapseNoticeMillis)

      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const sent: Array<string> = []
      const notifier = Notifier.of({
        notify: () => Effect.void,
        notifyDevice: (device) =>
          Effect.gen(function* () {
            if (device._tag === "Apns") sent.push(device.device.deviceKey)
            yield* sql`UPDATE push_subscriptions SET seen_at = ${now} WHERE lapse_noticed_at IS NULL`
          }).pipe(Effect.orDie),
      })
      yield* lapseNotices.pipe(Effect.provideService(Notifier, notifier))

      assert.lengthOf(sent, 1)
      assert.strictEqual((yield* sql`SELECT device_key FROM push_subscriptions WHERE lapse_noticed_at IS NULL`).length, 1)
    }).pipe(Effect.provide(worldLayer(new TestWorld()))),
  )

  it.effect("the passkeys page lists it as the scro app, never its device key; only the session holding it stops it", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      const { browser, phone } = yield* signedIn
      const app = yield* newApp
      yield* register(browser, app.deviceKey, relayToken(1), farExpiry, { "user-agent": "scro/1 CFNetwork/3826.500.111 Darwin/25.0.0" })
      const listed = (as: TestBrowser) =>
        as.get(listPushDevices, "/api/push/devices").pipe(Effect.flatMap(decode(PushDeviceList)), Effect.map((r) => r.devices))
      const [device] = yield* listed(browser)
      assert.deepStrictEqual([device?.id, device?.name, device?.thisBrowser], [sha256Base64Url(app.deviceKey), "scro app", true])
      assert.notInclude(JSON.stringify(yield* listed(browser)), app.deviceKey)

      const other = new TestBrowser()
      assert.strictEqual((yield* signIn(other, phone)).status, 200)
      const stop = (caller: TestBrowser) => caller.post(stopPushDevice, "/api/push/devices/stop", { id: device?.id })
      const sql = yield* SqlClient.SqlClient
      const audit = sql`SELECT data FROM audit WHERE kind = 'push.stop'`
      assert.strictEqual((yield* stop(other)).status, 403)
      // A matched lookup with no deletion must not record a retirement.
      yield* sql`CREATE TEMP TRIGGER skip_stop BEFORE DELETE ON push_subscriptions BEGIN SELECT RAISE(IGNORE); END`
      assert.strictEqual((yield* stop(browser)).status, 404)
      yield* sql`DROP TRIGGER skip_stop`
      assert.deepStrictEqual(yield* audit, [])
      assert.isTrue(yield* reaches(world, relayToken(1)))

      assert.strictEqual((yield* stop(browser)).status, 200)
      assert.strictEqual((yield* stop(browser)).status, 404)
      assert.isFalse(yield* reaches(world, relayToken(1), "lock"))
      assert.deepStrictEqual(yield* audit, [{ data: '{"device":"scro app"}' }])
    }).pipe(Effect.provide(worldLayer(world)))
  })
})
