import { createDecipheriv, createECDH, createHash, hkdfSync, randomBytes } from "node:crypto"
import { assert, describe, it } from "@effect/vitest"
import { Cause, Clock, Context, Deferred, Effect, Fiber, Layer, Logger, Option, Redacted, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { TestClock } from "effect/testing"
import {
  brokerSecret,
  newAuthenticator,
  ntfyUrl,
  RelaySend,
  relayUrl,
  setUp,
  TestBrowser,
  TestWorld,
  vaultOrigin,
  worldLayer,
} from "../../../test/harness"
import { newDeviceKey, openNotice } from "../../../test/hpke-keys"
import { appLayer } from "../app-layer"
import { WebConfig } from "../config"
import { sha256Base64Url } from "../crypto"
import { Gates } from "../gate-registry"
import { ProxyVaultState, type SecurityChange, type VaultState } from "../proxy-vault-state"
import { waitingSummary } from "../waiting"
import { pushApnsRegister, pushMute, pushSubscribe, stopPushDevice } from "./handlers"
import { lockAlertPoller } from "./lock-alerts"
import {
  type BoundOrdinaryRecipient,
  destinationSha256,
  type GuardedWebPushGoneTarget,
  NoticeSealer,
  Notifier,
  type OrdinaryDispatchAllowPayload,
  type OrdinaryNotifyAuthorityMode,
  type OrdinaryNotifyCheckRequest,
  OrdinaryNotifyLocalSeam,
  OrdinaryNotifyPolicy,
  OrdinaryNotifyProxySeam,
  OutboundFetch,
  readSecurityNoticeDevices,
  type SecurityNoticeDeviceRecipient,
  type SignedOrdinaryDispatchAllow,
  signOrdinaryDispatchAllow,
  verifyOrdinaryDispatchAllow,
} from "./notifier"
import { relayLevel, sealedNoticeMaxBytes, sealNotice } from "./push-relay"
import { passkeyGoneAlertsMillis, PushSubscriptions, pushSubscriptionIdleMillis } from "./push-subscriptions"
import {
  ensureSecurityNoticeTables,
  recoverStuckSecurityDeliveries,
  renderSecurityEventPayload,
  runSecurityEventsOnce,
  type SecurityEvent,
  type SecurityEventKind,
  SecurityEventsFeed,
  SecurityEventsPage,
  securityEventsPoller,
  securityEventsDestinations,
  SecurityEventWaker,
  securityNoticeRetryBackoffMillis,
  securityRecipientKey,
  wakeSecurityEvents,
} from "./security-events"
import { startNotices } from "./start-notices"

const farExpiry = 4_102_444_800
const hour = 60 * 60 * 1000
const day = 24 * hour
const relayToken = (n: number) => `AQ${Buffer.from(`security-relay-token-${n}-`.repeat(8)).toString("base64url")}`

const fixtureVaultId = "1fba3652b85f13ce1e7ff5eb1971ae6519afd809a0578cb3285daecd3e16b216"
const fixtureVaultOrigin = "https://vault.fixture.invalid"
const fixtureSeamSecret = "scro-fixture-seam-secret-do-not-use-in-prod-0001"

const at = <T>(items: ReadonlyArray<T>, index: number): T => {
  const item = items[index]
  if (item === undefined) throw new Error(`missing fixture element at index ${index}`)
  return item
}

const decodeRecord = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Unknown))

const sampleEvents: ReadonlyArray<SecurityEvent> = [
  {
    event_seq: "1",
    event_id: "ZXZ0LW9wZW5lZC0wMDAwMQ",
    vault_id: fixtureVaultId,
    enforcement_generation: "1",
    kind: "device.enrollment.opened",
    attempt_id: "YXR0ZW1wdC1icm93c2VyMQ",
    occurred_at: "2026-12-14T00:00:00Z",
    recovery_eligible_at: "2026-12-15T00:00:00Z",
    expires_at: "2026-12-22T00:00:00Z",
  },
  {
    event_seq: "2",
    event_id: "ZXZ0LXJlY292LTAwMDAwMg",
    vault_id: fixtureVaultId,
    enforcement_generation: "1",
    kind: "device.enrollment.recovery_ready",
    attempt_id: "YXR0ZW1wdC1yZWNvdjAwMQ",
    occurred_at: "2026-12-15T00:00:00Z",
    recovery_eligible_at: "2026-12-15T00:00:00Z",
    expires_at: "2026-12-22T00:00:00Z",
  },
  {
    event_seq: "3",
    event_id: "ZXZ0LWZpbmlzaC0wMDAwMw",
    vault_id: fixtureVaultId,
    enforcement_generation: "1",
    kind: "device.enrollment.finished",
    attempt_id: "YXR0ZW1wdC1icm93c2VyMQ",
    occurred_at: "2026-12-14T00:01:00Z",
    recovery_eligible_at: null,
    expires_at: null,
  },
  {
    event_seq: "4",
    event_id: "ZXZ0LWNhbmNlbC0wMDAwNA",
    vault_id: fixtureVaultId,
    enforcement_generation: "1",
    kind: "device.enrollment.cancelled",
    attempt_id: "YXR0ZW1wdC1icm93c2VyMQ",
    occurred_at: "2026-12-14T00:01:30Z",
    recovery_eligible_at: null,
    expires_at: null,
  },
  {
    event_seq: "5",
    event_id: "ZXZ0LW1leGhhdXN0MDAwNQ",
    vault_id: fixtureVaultId,
    enforcement_generation: "1",
    kind: "device.enrollment.match_exhausted",
    attempt_id: "YXR0ZW1wdC1icm93c2VyMQ",
    occurred_at: "2026-12-14T00:01:45Z",
    recovery_eligible_at: "2026-12-15T00:00:00Z",
    expires_at: "2026-12-22T00:00:00Z",
  },
  {
    event_seq: "6",
    event_id: "ZXZ0LWJsb2NrLTAwMDAwNg",
    vault_id: fixtureVaultId,
    enforcement_generation: "1",
    kind: "device.enrollment.blocked",
    attempt_id: "YXR0ZW1wdC1icm93c2VyMQ",
    occurred_at: "2026-12-14T00:02:00Z",
    recovery_eligible_at: null,
    expires_at: null,
  },
  {
    event_seq: "7",
    event_id: "ZXZ0LWV4cGlyZS0wMDAwNw",
    vault_id: fixtureVaultId,
    enforcement_generation: "1",
    kind: "device.enrollment.expired",
    attempt_id: "YXR0ZW1wdC1yZWNvdjAwMQ",
    occurred_at: "2026-12-22T00:00:00Z",
    recovery_eligible_at: null,
    expires_at: null,
  },
  {
    event_seq: "8",
    event_id: "ZXZ0LWZvcmdldC0wMDAwOA",
    vault_id: fixtureVaultId,
    enforcement_generation: "1",
    kind: "device.forgotten",
    attempt_id: null,
    occurred_at: "2026-12-14T00:03:00Z",
    recovery_eligible_at: null,
    expires_at: null,
  },
  {
    event_seq: "9",
    event_id: "ZXZ0LXBrcmVtLTAwMDAwOQ",
    vault_id: fixtureVaultId,
    enforcement_generation: "1",
    kind: "device.revoked_passkey_removed",
    attempt_id: null,
    occurred_at: "2026-12-14T00:04:00Z",
    recovery_eligible_at: null,
    expires_at: null,
  },
  {
    event_seq: "10",
    event_id: "ZXZ0LWVuZGFsbC0wMDAxMA",
    vault_id: fixtureVaultId,
    enforcement_generation: "1",
    kind: "session.end_all",
    attempt_id: null,
    occurred_at: "2026-12-14T00:05:00Z",
    recovery_eligible_at: null,
    expires_at: null,
  },
]

const webPushDevice = (endpoint = "https://push.invalid/v1/sec-device-1") => {
  const ecdh = createECDH("prime256v1")
  const publicKey = ecdh.generateKeys()
  const auth = randomBytes(16)
  const read = (body: string): Record<string, unknown> => {
    const data = Buffer.from(body, "base64")
    const salt = data.subarray(0, 16)
    const keyEnd = 21 + data.readUInt8(20)
    const serverKey = data.subarray(21, keyEnd)
    const sealed = data.subarray(keyEnd)
    const info = Buffer.concat([Buffer.from("WebPush: info\0"), publicKey, serverKey])
    const ikm = Buffer.from(hkdfSync("sha256", ecdh.computeSecret(serverKey), auth, info, 32))
    const key = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16))
    const nonce = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12))
    const decipher = createDecipheriv("aes-128-gcm", key, nonce)
    decipher.setAuthTag(sealed.subarray(sealed.length - 16))
    const padded = Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()])
    return decodeRecord(JSON.parse(padded.subarray(0, padded.lastIndexOf(2)).toString("utf8")))
  }
  return {
    subscription: {
      endpoint,
      keys: { p256dh: publicKey.toString("base64url"), auth: auth.toString("base64url") },
    },
    read,
  }
}

const signedIn = Effect.gen(function* () {
  const browser = new TestBrowser()
  const phone = newAuthenticator()
  assert.strictEqual((yield* setUp(browser, phone)).status, 200)
  return { browser, phone }
})

const captureLogs = <A, E, R>(effect: Effect.Effect<A, E, R>) => {
  const lines: Array<string> = []
  const capture = Logger.layer([Logger.make((options) => void lines.push(JSON.stringify(options.message), Cause.pretty(options.cause)))])
  return effect.pipe(
    Effect.provide(capture),
    Effect.map((value) => ({ value, logs: lines.join("\n") })),
  )
}

describe("security notices schema, copy, and iOS 1.0 Active presentation", () => {
  it("decodes all 10 event kinds strictly and rejects excess properties or malformed IDs", () => {
    const decode = Schema.decodeUnknownOption(Schema.fromJsonString(SecurityEventsPage), { onExcessProperty: "error" })
    const valid = decode(JSON.stringify({ vault_id: fixtureVaultId, enforcement_generation: "1", events: sampleEvents }))
    assert.isTrue(Option.isSome(valid))
    if (Option.isSome(valid)) assert.strictEqual(valid.value.events.length, 10)

    const withDeviceId = decode(
      JSON.stringify({
        vault_id: fixtureVaultId,
        enforcement_generation: "1",
        events: [{ ...at(sampleEvents, 0), device_id: "forbidden" }],
      }),
    )
    assert.isTrue(Option.isNone(withDeviceId))

    const withZeroSeq = decode(
      JSON.stringify({
        vault_id: fixtureVaultId,
        enforcement_generation: "1",
        events: [{ ...at(sampleEvents, 0), event_seq: "0" }],
      }),
    )
    assert.isTrue(Option.isNone(withZeroSeq))
  })

  it("matches the rendered_notice_example fixture byte-for-byte and covers all 10 event kinds", () => {
    const rendered = renderSecurityEventPayload(at(sampleEvents, 0), fixtureVaultOrigin)
    assert.deepStrictEqual(rendered, {
      title: "New device sign-in waiting",
      body: "Started 2026-12-14 00:00 UTC. Recovery eligible 2026-12-15 00:00 UTC. Open scro to review or stop it.",
      url: "https://vault.fixture.invalid/#device-review=YXR0ZW1wdC1icm93c2VyMQ",
      tag: "scro-sec:ZXZ0LW9wZW5lZC0wMDAwMQ",
      waits: [],
    })
    assert.isFalse("waiting" in rendered)

    const kinds = new Set<SecurityEventKind>()
    for (const event of sampleEvents) {
      kinds.add(event.kind)
      const payload = renderSecurityEventPayload(event, fixtureVaultOrigin)
      assert.strictEqual(payload.tag, `scro-sec:${event.event_id}`)
      assert.deepStrictEqual(payload.waits, [])
      assert.isFalse("waiting" in payload)
      assert.isTrue(payload.url.startsWith(`${fixtureVaultOrigin}/#`))
    }
    assert.strictEqual(kinds.size, 10)

    const recovery = renderSecurityEventPayload(at(sampleEvents, 1), fixtureVaultOrigin)
    assert.strictEqual(recovery.title, "New-device recovery wait ended")

    const exhausted = renderSecurityEventPayload(at(sampleEvents, 4), fixtureVaultOrigin)
    const blocked = renderSecurityEventPayload(at(sampleEvents, 5), fixtureVaultOrigin)
    assert.notStrictEqual(exhausted.title, blocked.title)
    assert.include(exhausted.body, "Recovery wait unchanged")
    assert.include(blocked.body, "blocked from enrolling")
  })

  it("always selects iOS 1.0 Active alert level for every notice kind", () => {
    assert.strictEqual(relayLevel(undefined), "active")
    assert.strictEqual(relayLevel({ kind: "approval" }), "active")
    assert.strictEqual(relayLevel({ kind: "lock", everyDevice: true }), "active")
    assert.strictEqual(relayLevel({ kind: "proposal" }), "active")
  })
})

describe("security notices delivery ledger, channel isolation, retries, and lifecycle", () => {
  it.effect("delivers immediately across Web Push, APNs (level active, baseline P-256 HPKE), and ntfy with zero waiting state and bypasses ordinary mutes", () => {
    const world = new TestWorld()
    const events: ReadonlyArray<SecurityEvent> = [at(sampleEvents, 0), at(sampleEvents, 1), at(sampleEvents, 4), at(sampleEvents, 5)]
    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) =>
          Effect.succeed(
            Option.some({
              vault_id: fixtureVaultId,
              enforcement_generation: "1",
              events: events.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
            }),
          ),
      }),
    )

    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const { browser } = yield* signedIn
      const wp = webPushDevice("https://push.invalid/v1/muted-browser")
      const app = yield* Effect.promise(newDeviceKey)
      assert.strictEqual((yield* browser.post(pushSubscribe, "/api/push/subscribe", wp.subscription)).status, 200)
      assert.strictEqual(
        (yield* browser.post(pushMute, "/api/push/muted", { endpoint: wp.subscription.endpoint, muted: ["approval", "proposal", "lock", "key"] })).status,
        200,
      )
      assert.strictEqual(
        (yield* browser.post(pushApnsRegister, "/api/push/apns", {
          relay_token: relayToken(1),
          relay_expires_at: farExpiry,
          device_key: app.deviceKey,
        })).status,
        200,
      )

      const { logs } = yield* captureLogs(runSecurityEventsOnce)
      const wpSent = world.sent.filter((r) => r.url === wp.subscription.endpoint)
      const apnsSent = world.sent.filter((r) => r.url === `${relayUrl}/v1/send`)
      const ntfySent = world.sent.filter((r) => r.url === ntfyUrl)
      assert.strictEqual(wpSent.length, 4)
      assert.strictEqual(apnsSent.length, 4)
      assert.strictEqual(ntfySent.length, 4)

      for (const req of wpSent) {
        const opened = wp.read(req.body)
        assert.isFalse("waiting" in opened)
        assert.deepStrictEqual(opened["waits"], [])
        const tag = opened["tag"]
        const url = opened["url"]
        assert.isTrue(typeof tag === "string" && tag.startsWith("scro-sec:"))
        assert.isTrue(typeof url === "string" && url.startsWith(`${vaultOrigin}/#`))
      }

      for (const req of apnsSent) {
        assert.strictEqual(req.redirect, "error")
        const decoded = Schema.decodeUnknownSync(Schema.fromJsonString(RelaySend))(req.body)
        assert.strictEqual(decoded.level, "active")
        assert.isAtMost(Buffer.from(decoded.notice, "base64url").length, sealedNoticeMaxBytes)
        const plaintext = decodeRecord(JSON.parse(yield* Effect.promise(() => openNotice(app.pair, decoded.notice))))
        assert.isFalse("waiting" in plaintext)
        assert.deepStrictEqual(plaintext["waits"], [])
        const tag = plaintext["tag"]
        assert.isTrue(typeof tag === "string" && tag.startsWith("scro-sec:"))
      }

      assert.notInclude(logs, wp.subscription.endpoint)
      assert.notInclude(logs, wp.subscription.keys.auth)
      assert.notInclude(logs, relayToken(1))
      assert.notInclude(logs, app.deviceKey)

      // Confirmed acked rows never re-emit on repeat poll.
      const beforeRepeat = world.sent.length
      yield* runSecurityEventsOnce
      assert.strictEqual(world.sent.length, beforeRepeat)

      const sql = yield* SqlClient.SqlClient
      const rows = yield* sql`SELECT state, attempts FROM security_notice_deliveries`
      assert.strictEqual(rows.length, 12)
      assert.isTrue(rows.every((r) => r.state === "acked" && r.attempts === 1))
    }).pipe(Effect.provide(Layer.merge(worldLayer(world), feed)))
  })

  it.effect("isolates per-channel failures, retries lost acks and APNs relay-token renewals, exhausts after 5 attempts, and stops on 410 permanent_gone", () => {
    const wp = webPushDevice("https://push.invalid/v1/flaky-browser")
    const wpGone = webPushDevice("https://push.invalid/v1/gone-browser")
    let apnsMode: "throw" | "expired" | "ok" = "throw"
    const sent: Array<{ readonly url: string; readonly body: string }> = []

    const customOutbound = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: async (url, init) => {
          const body = init.body instanceof Uint8Array ? Buffer.from(init.body).toString("base64") : String(init.body ?? "")
          sent.push({ url, body })
          if (url === ntfyUrl) return new Response(null, { status: 200 })
          if (url === wpGone.subscription.endpoint) return new Response(null, { status: 410 })
          if (url === wp.subscription.endpoint) return new Response(null, { status: 503 })
          if (url === `${relayUrl}/v1/send`) {
            if (apnsMode === "throw") throw new TypeError("lost ack")
            if (apnsMode === "expired") return Response.json({ error: "expired", message: "expired" }, { status: 403 })
            return Response.json({ status: "sent" }, { status: 200 })
          }
          return new Response(null, { status: 500 })
        },
      }),
    )

    const firstEvent = at(sampleEvents, 0)
    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) =>
          Effect.succeed(
            Option.some({
              vault_id: fixtureVaultId,
              enforcement_generation: "1",
              events: BigInt(firstEvent.event_seq) > BigInt(afterSeq) ? [firstEvent] : [],
            }),
          ),
      }),
    )

    const layer = Layer.merge(
      appLayer(
        Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: "http://localhost:3000",
            databasePath: ":memory:",
            seamSecret: Redacted.make(brokerSecret),
            ntfyUrl,
            vaultUrl: vaultOrigin,
            pushRelayUrl: relayUrl,
          }),
        ),
        { outbound: customOutbound, gates: Layer.succeed(Gates, []) },
      ),
      feed,
    )

    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const sessionHash = sha256Base64Url("sess-token-1")
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at)
                 VALUES (${sessionHash}, 'pk-1', ${now}, ${now + day})`

      const subs = yield* PushSubscriptions
      const app = yield* Effect.promise(newDeviceKey)
      yield* subs.add(wp.subscription, { tokenHash: sessionHash, passkeyId: "pk-1" }, null)
      yield* subs.add(wpGone.subscription, { tokenHash: sessionHash, passkeyId: "pk-1" }, null)
      yield* subs.addApns(
        { device_key: app.deviceKey, relay_token: relayToken(1), relay_expires_at: farExpiry },
        { tokenHash: sessionHash, passkeyId: "pk-1" },
        null,
      )

      // Attempt 1: ntfy acks immediately, wpGone -> permanent_gone, wp (503) & APNs (lost ack) -> retry_wait.
      yield* runSecurityEventsOnce
      const rowState = (key: string) =>
        sql`SELECT state, attempts FROM security_notice_deliveries WHERE event_id = ${firstEvent.event_id} AND recipient_key = ${key}`.pipe(
          Effect.map((rows) => rows[0]),
        )
      const wpKey = securityRecipientKey({ _tag: "WebPush", subscription: wp.subscription })
      const wpGoneKey = securityRecipientKey({ _tag: "WebPush", subscription: wpGone.subscription })
      const apnsKey = securityRecipientKey({
        _tag: "Apns",
        device: { deviceKey: app.deviceKey, relayToken: relayToken(1), relayExpiresAt: farExpiry },
      })

      assert.deepStrictEqual(yield* rowState("ntfy:default"), { state: "acked", attempts: 1 })
      assert.deepStrictEqual(yield* rowState(wpGoneKey), { state: "permanent_gone", attempts: 1 })
      assert.deepStrictEqual(yield* rowState(wpKey), { state: "retry_wait", attempts: 1 })
      assert.deepStrictEqual(yield* rowState(apnsKey), { state: "retry_wait", attempts: 1 })

      // Before backoff elapses, nothing retries.
      const beforeBackoff = sent.length
      yield* runSecurityEventsOnce
      assert.strictEqual(sent.length, beforeBackoff)

      // Attempt 2 after 15 s: APNs answers 403 expired, wp keeps 503.
      apnsMode = "expired"
      yield* TestClock.adjust(at(securityNoticeRetryBackoffMillis, 0))
      yield* runSecurityEventsOnce
      assert.deepStrictEqual(yield* rowState(apnsKey), { state: "retry_wait", attempts: 2 })
      assert.deepStrictEqual(yield* rowState(wpKey), { state: "retry_wait", attempts: 2 })

      // App renews APNs relay_token (same device_key -> same recipient_key); attempt 3 succeeds with new token!
      yield* subs.addApns(
        { device_key: app.deviceKey, relay_token: relayToken(2), relay_expires_at: farExpiry },
        { tokenHash: sessionHash, passkeyId: "pk-1" },
        null,
      )
      apnsMode = "ok"
      yield* TestClock.adjust(at(securityNoticeRetryBackoffMillis, 1))
      yield* runSecurityEventsOnce
      assert.deepStrictEqual(yield* rowState(apnsKey), { state: "acked", attempts: 3 })
      const lastApns = sent.filter((r) => r.url === `${relayUrl}/v1/send`).at(-1)
      assert.include(lastApns?.body ?? "", relayToken(2))

      // wp keeps returning 503 through attempts 4 and 5 -> settles to exhausted.
      yield* TestClock.adjust(at(securityNoticeRetryBackoffMillis, 2))
      yield* runSecurityEventsOnce
      assert.deepStrictEqual(yield* rowState(wpKey), { state: "retry_wait", attempts: 4 })
      yield* TestClock.adjust(at(securityNoticeRetryBackoffMillis, 3))
      yield* runSecurityEventsOnce
      assert.deepStrictEqual(yield* rowState(wpKey), { state: "exhausted", attempts: 5 })

      // Confirmed ntfy & permanent_gone never re-emitted.
      assert.strictEqual(sent.filter((r) => r.url === ntfyUrl).length, 1)
      assert.strictEqual(sent.filter((r) => r.url === wpGone.subscription.endpoint).length, 1)
    }).pipe(Effect.provide(layer))
  })

  it.effect("recovers stuck delivering rows on restart and resets cursor to 0 on enforcement_generation or vault_id change", () => {
    const world = new TestWorld()
    let currentGen = "1"
    let currentEvents: ReadonlyArray<SecurityEvent> = [at(sampleEvents, 0)]
    const requestedAfterSeqs: Array<string> = []
    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) => {
          requestedAfterSeqs.push(afterSeq)
          return Effect.succeed(
            Option.some({
              vault_id: fixtureVaultId,
              enforcement_generation: currentGen,
              events: currentEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
            }),
          )
        },
      }),
    )

    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const sql = yield* SqlClient.SqlClient
      yield* runSecurityEventsOnce
      assert.strictEqual(world.notices.length, 1)

      // Simulate a crash leaving a row stuck in `delivering`.
      yield* sql`INSERT INTO security_notice_deliveries
                 (event_id, recipient_key, channel, state, attempts, next_retry_at_ms, last_error_code, acked_at_ms, created_at_ms, payload_json)
                 VALUES ('ZXZ0LXN0dWNrLTAwMDAxMQ', 'ntfy:default', 'ntfy', 'delivering', 0, NULL, NULL, NULL, 1,
                   ${JSON.stringify(renderSecurityEventPayload(at(sampleEvents, 7), vaultOrigin))})`
      yield* recoverStuckSecurityDeliveries
      yield* runSecurityEventsOnce
      assert.strictEqual(world.notices.length, 2)
      const recovered = yield* sql`SELECT state FROM security_notice_deliveries WHERE event_id = 'ZXZ0LXN0dWNrLTAwMDAxMQ'`
      assert.deepStrictEqual(recovered, [{ state: "acked" }])

      // Restore reset bumps enforcement_generation -> cursor resets to "0" and re-polls from "0".
      currentGen = "2"
      currentEvents = [{ ...at(sampleEvents, 9), event_seq: "1", enforcement_generation: "2" }]
      yield* runSecurityEventsOnce
      assert.strictEqual(world.notices.length, 3)
      assert.isTrue(requestedAfterSeqs.includes("0"))
      const cursor = yield* sql`SELECT enforcement_generation, last_event_seq FROM security_notice_cursor WHERE id = 1`
      assert.deepStrictEqual(cursor, [{ enforcement_generation: "2", last_event_seq: "1" }])
    }).pipe(Effect.provide(Layer.merge(worldLayer(world), feed)))
  })

  it.effect("retains security notices through Forget until existing expiry, enforces C272 24h passkey-removal window, and stops immediately on Stop", () => {
    const world = new TestWorld()
    const feedEvents: Array<SecurityEvent> = [at(sampleEvents, 0)]
    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) =>
          Effect.succeed(
            Option.some({
              vault_id: fixtureVaultId,
              enforcement_generation: "1",
              events: feedEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
            }),
          ),
      }),
    )

    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const { browser } = yield* signedIn
      const forgottenWp = webPushDevice("https://push.invalid/v1/forgotten-sub")
      const passkeyRemovedWp = webPushDevice("https://push.invalid/v1/pk-removed-sub")
      const stoppedWp = webPushDevice("https://push.invalid/v1/stopped-sub")

      assert.strictEqual((yield* browser.post(pushSubscribe, "/api/push/subscribe", forgottenWp.subscription)).status, 200)
      assert.strictEqual((yield* browser.post(pushSubscribe, "/api/push/subscribe", passkeyRemovedWp.subscription)).status, 200)
      assert.strictEqual((yield* browser.post(pushSubscribe, "/api/push/subscribe", stoppedWp.subscription)).status, 200)

      // Stop retires stoppedWp immediately.
      const stoppedId = sha256Base64Url(stoppedWp.subscription.endpoint)
      assert.strictEqual((yield* browser.post(stopPushDevice, "/api/push/devices/stop", { id: stoppedId })).status, 200)

      // Simulate Forget on forgottenWp (session removed, subscription stays until existing 30d idle expiry)
      // and C272 passkey removal on passkeyRemovedWp (24h window).
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      yield* sql`UPDATE push_subscriptions SET passkey_gone_at = ${now} WHERE endpoint = ${passkeyRemovedWp.subscription.endpoint}`
      yield* sql`DELETE FROM sessions`

      // Within 24h: forgottenWp and passkeyRemovedWp both receive security notice without waiting; stoppedWp gets none.
      yield* runSecurityEventsOnce
      assert.strictEqual(world.sent.filter((r) => r.url === forgottenWp.subscription.endpoint).length, 1)
      assert.strictEqual(world.sent.filter((r) => r.url === passkeyRemovedWp.subscription.endpoint).length, 1)
      assert.strictEqual(world.sent.filter((r) => r.url === stoppedWp.subscription.endpoint).length, 0)

      // Past 24h (C272 window expired) but within 30d idle expiry: forgottenWp still gets security notice, passkeyRemovedWp ends.
      yield* TestClock.adjust(passkeyGoneAlertsMillis + 1_000)
      feedEvents.push({ ...at(sampleEvents, 7), event_seq: "2" })
      yield* runSecurityEventsOnce
      assert.strictEqual(world.sent.filter((r) => r.url === forgottenWp.subscription.endpoint).length, 2)
      assert.strictEqual(world.sent.filter((r) => r.url === passkeyRemovedWp.subscription.endpoint).length, 1)

      // Past 30d original idle expiry: forgottenWp expires and receives no further security notice.
      yield* TestClock.adjust(pushSubscriptionIdleMillis)
      feedEvents.push({ ...at(sampleEvents, 9), event_seq: "3" })
      yield* runSecurityEventsOnce
      assert.strictEqual(world.sent.filter((r) => r.url === forgottenWp.subscription.endpoint).length, 2)
    }).pipe(Effect.provide(Layer.merge(worldLayer(world), feed)))
  })
})

describe("POST /v1/internal/security-events/wake", () => {
  it.effect("authenticates Bearer seam_secret, validates strict empty {}, sets no-store headers, and wakes the poller", () => {
    const world = new TestWorld()
    let woken = 0
    const waker = Layer.succeed(
      SecurityEventWaker,
      SecurityEventWaker.of({ wake: Effect.sync(() => void (woken += 1)) }),
    )
    const makeReq = (body: string, auth?: string) =>
      new Request("http://localhost:3000/v1/internal/security-events/wake", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(auth === undefined ? {} : { authorization: auth }),
        },
        body,
      })

    return Effect.gen(function* () {
      assert.strictEqual((yield* wakeSecurityEvents(makeReq("{}"))).status, 401)
      assert.strictEqual((yield* wakeSecurityEvents(makeReq("{}", "Bearer wrong-secret"))).status, 401)
      assert.strictEqual((yield* wakeSecurityEvents(makeReq('{"event_seq":"1"}', `Bearer ${brokerSecret}`))).status, 400)
      assert.strictEqual((yield* wakeSecurityEvents(makeReq("not-json", `Bearer ${brokerSecret}`))).status, 400)

      const ok = yield* wakeSecurityEvents(makeReq("{}", `Bearer ${brokerSecret}`))
      assert.strictEqual(ok.status, 200)
      assert.strictEqual(ok.headers.get("cache-control"), "no-store")
      assert.strictEqual(ok.headers.get("pragma"), "no-cache")
      assert.strictEqual(ok.headers.get("x-content-type-options"), "nosniff")
      assert.deepStrictEqual(yield* Effect.promise(() => ok.json()), { ok: true })
      assert.strictEqual(woken, 1)
    }).pipe(Effect.provide(Layer.merge(worldLayer(world), waker)))
  })

  it.effect("wakes a running securityEventsPoller immediately without waiting the 5 s poll interval", () => {
    const world = new TestWorld()
    const feedEvents: Array<SecurityEvent> = []
    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) =>
          Effect.sync(() => {
            const batch = feedEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq))
            return Option.some({ vault_id: fixtureVaultId, enforcement_generation: "1", events: batch })
          }),
      }),
    )

    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      yield* Layer.build(securityEventsPoller)
      yield* TestClock.adjust(0)
      assert.strictEqual(world.notices.length, 0)

      feedEvents.push(at(sampleEvents, 0))
      const res = yield* wakeSecurityEvents(
        new Request("http://localhost:3000/v1/internal/security-events/wake", {
          method: "POST",
          headers: { authorization: `Bearer ${brokerSecret}`, "content-type": "application/json" },
          body: "{}",
        }),
      )
      assert.strictEqual(res.status, 200)
      yield* Effect.yieldNow
      yield* TestClock.adjust(0)
      for (let i = 0; i < 10 && world.notices.length === 0; i++) yield* Effect.yieldNow
      assert.strictEqual(world.notices.length, 1)
    }).pipe(Effect.provide(Layer.merge(worldLayer(world), feed)))
  })
})

describe("GET /v1/internal/security-events/destinations", () => {
  const makeReq = (auth?: string) =>
    new Request("http://localhost:3000/v1/internal/security-events/destinations", {
      method: "GET",
      ...(auth === undefined ? {} : { headers: { authorization: auth } }),
    })

  it.effect("authenticates Bearer seam_secret and reports false when neither push nor ntfy is configured", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const { ntfyUrl: _omitted, ...cfgWithoutNtfy } = yield* WebConfig
      const run = (req: Request) => securityEventsDestinations(req).pipe(Effect.provideService(WebConfig, cfgWithoutNtfy))
      assert.strictEqual((yield* run(makeReq())).status, 401)
      assert.strictEqual((yield* run(makeReq("Bearer wrong-secret"))).status, 401)

      const res = yield* run(makeReq(`Bearer ${brokerSecret}`))
      assert.strictEqual(res.status, 200)
      assert.strictEqual(res.headers.get("cache-control"), "no-store")
      assert.strictEqual(res.headers.get("pragma"), "no-cache")
      assert.strictEqual(res.headers.get("x-content-type-options"), "nosniff")
      assert.deepStrictEqual(yield* Effect.promise(() => res.json()), { has_security_destination: false })
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("reports true when ntfy is configured even with no push subscriptions", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const res = yield* securityEventsDestinations(makeReq(`Bearer ${brokerSecret}`))
      assert.strictEqual(res.status, 200)
      assert.deepStrictEqual(yield* Effect.promise(() => res.json()), { has_security_destination: true })
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("reports true when a retained non-staged Web Push subscription exists without ntfy", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const { ntfyUrl: _omitted, ...cfgWithoutNtfy } = yield* WebConfig
      const sql = yield* SqlClient.SqlClient
      const nowMs = yield* Clock.currentTimeMillis
      yield* sql`INSERT INTO push_subscriptions
                 (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at)
                 VALUES ('https://push.invalid/v1/dest-check', 'BEHhUiGcz5kso69pAFCFTJmnP9Bv-wBKg9Kfs31ygYdTECVhc8Yl2Cznl7PIfcNpx6YLIZSbZEG75OKA1yj3S9w', 'AAAAAAAAAAAAAAAAAAAAAA', 'hash1', 'pk1', ${nowMs}, ${nowMs})`
      const res = yield* securityEventsDestinations(makeReq(`Bearer ${brokerSecret}`)).pipe(
        Effect.provideService(WebConfig, cfgWithoutNtfy),
      )
      assert.strictEqual(res.status, 200)
      assert.deepStrictEqual(yield* Effect.promise(() => res.json()), { has_security_destination: true })
    }).pipe(Effect.provide(worldLayer(world)))
  })

  it.effect("counts a retained APNs row only when the push relay is configured", () => {
    const world = new TestWorld()
    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const { ntfyUrl: _omitted, pushRelayUrl: _noRelay, ...cfgNoRelay } = yield* WebConfig
      const cfgWithRelay = { ...cfgNoRelay, pushRelayUrl: relayUrl }
      const sql = yield* SqlClient.SqlClient
      const nowMs = yield* Clock.currentTimeMillis
      const app = yield* Effect.promise(newDeviceKey)
      yield* sql`INSERT INTO push_subscriptions
                 (device_key, relay_token, relay_expires_at, session_hash, passkey_id, created_at, seen_at)
                 VALUES (${app.deviceKey}, ${relayToken(1)}, ${farExpiry}, 'hash2', 'pk2', ${nowMs}, ${nowMs})`
      const withoutRelay = yield* securityEventsDestinations(makeReq(`Bearer ${brokerSecret}`)).pipe(
        Effect.provideService(WebConfig, cfgNoRelay),
      )
      assert.strictEqual(withoutRelay.status, 200)
      assert.deepStrictEqual(yield* Effect.promise(() => withoutRelay.json()), { has_security_destination: false })

      const withRelay = yield* securityEventsDestinations(makeReq(`Bearer ${brokerSecret}`)).pipe(
        Effect.provideService(WebConfig, cfgWithRelay),
      )
      assert.strictEqual(withRelay.status, 200)
      assert.deepStrictEqual(yield* Effect.promise(() => withRelay.json()), { has_security_destination: true })
    }).pipe(Effect.provide(worldLayer(world)))
  })
})

describe("ordinary-send dispatch guard in Notifier.notify", () => {
  it("matches Web Push and APNs destination_sha256 vectors", () => {
    const wpHash = destinationSha256({
      _tag: "WebPush",
      subscription: {
        endpoint: "https://push.invalid/v1/sub-browser-cur1-rev2",
        keys: {
          p256dh: "BEHhUiGcz5kso69pAFCFTJmnP9Bv-wBKg9Kfs31ygYdTECVhc8Yl2Cznl7PIfcNpx6YLIZSbZEG75OKA1yj3S9w",
          auth: "cXFxcXFxcXFxcXFxcXFxcQ",
        },
      },
    })
    assert.strictEqual(wpHash, "46b2068d63a33a9ced1489b23c0b43f0aa5e78a34b5dbc4a589adb3ea45a257e")

    const apnsHash = destinationSha256({
      _tag: "Apns",
      device: {
        deviceKey: "BFKGg48uh5l8IxomjKvTYyZZkVpQXIbGPFSqHDRSslmi5DiGWtl4B8ePx3h9EUPq_c3m3VnCyf1ayFmWubwfn4g",
        relayToken: "a".repeat(128),
        relayExpiresAt: 1799798400,
      },
    })
    assert.strictEqual(apnsHash, "f47908ef9591736f1a29482adb024c6328e280fad23c81ec306c96cbe69744d8")
  })

  it("matches OrdinaryDispatchAllow MAC vector and enforces the 15 s window", () => {
    const payload: OrdinaryDispatchAllowPayload = {
      authorized_recipients: [
        {
          destination_sha256: "46b2068d63a33a9ced1489b23c0b43f0aa5e78a34b5dbc4a589adb3ea45a257e",
          device_id: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
          device_revocation_version: "1",
          passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
          session_binding_id: "Z2JpbmQta25vd24tMDAwMQ",
          session_hash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
          subscription_id: "c3ViLWJyb3dzZXItY3VyMQ",
          subscription_revision: "2",
        },
      ],
      dispatch_batch_id: "ZGlzcC1iYXRjaC0wMDAwMQ",
      enforcement_generation: "1",
      expires_at_s: "1797206535",
      fence_seq: "10",
      global_signout_epoch: "1",
      issued_at_s: "1797206520",
      notification_id: "ntf_FixtureApproval1",
      payload_sha256: "e5ab5701c89b59088f6af3427c43ae15c95d28201e756bda97e6dd7fc519498d",
      purpose: "ordinary.notify.dispatch",
      rejected_recipients: [
        { reason: "signout_epoch_stale", subscription_id: "c3ViLWJyb3dzZXItb2xkMg" },
        { reason: "session_ended", subscription_id: "c3ViLWJyb3dzZXItcmVwMw" },
      ],
      v: 1,
      vault_id: fixtureVaultId,
    }
    const mac = signOrdinaryDispatchAllow(payload, fixtureSeamSecret)
    assert.strictEqual(mac, "yEXl76H_O7MbW0yFsEgeppFMPLDa5WsUbezxLkX5ZjU")

    const signed: SignedOrdinaryDispatchAllow = { ...payload, mac }
    const expected = {
      vaultId: fixtureVaultId,
      enforcementGeneration: "1",
      dispatchBatchId: payload.dispatch_batch_id,
      notificationId: payload.notification_id,
      payloadSha256: payload.payload_sha256,
    }
    assert.deepStrictEqual(verifyOrdinaryDispatchAllow(signed, expected, fixtureSeamSecret, 1_797_206_525_000), { ok: true })
    assert.deepStrictEqual(verifyOrdinaryDispatchAllow(signed, expected, fixtureSeamSecret, 1_797_206_535_000), {
      ok: false,
      reason: "dispatch_allow_expired",
    })
    assert.deepStrictEqual(
      verifyOrdinaryDispatchAllow(signed, { ...expected, payloadSha256: "0".repeat(64) }, fixtureSeamSecret, 1_797_206_525_000),
      { ok: false, reason: "binding_mismatch" },
    )
    assert.deepStrictEqual(
      verifyOrdinaryDispatchAllow({ ...signed, mac: "A".repeat(43) }, expected, fixtureSeamSecret, 1_797_206_525_000),
      { ok: false, reason: "invalid_mac" },
    )
  })

  it.effect("enforces pre-auth local reread, guarded stale deactivation, pre-transmit key/revision checks, 15 s expiry, and proxy fail-closed", () => {
    const world = new TestWorld()
    const activeWp = webPushDevice("https://push.invalid/v1/cur-active")
    const staleWp = webPushDevice("https://push.invalid/v1/stale-epoch")
    const rotatedWp = webPushDevice("https://push.invalid/v1/key-rotated")

    const makeRecipient = (id: string, rev: string, sub: typeof activeWp.subscription): BoundOrdinaryRecipient => ({
      subscriptionId: id,
      subscriptionRevision: rev,
      destinationSha256: destinationSha256({ _tag: "WebPush", subscription: sub }),
      deviceId: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
      passkeyId: "cGstcHJpbWFyeS0wMDAwMQ",
      sessionBindingId: "Z2JpbmQta25vd24tMDAwMQ",
      sessionHash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
      deviceRevocationVersion: "1",
      globalSignoutEpoch: "1",
      device: { _tag: "WebPush", subscription: sub },
    })

    let localCandidates: ReadonlyArray<BoundOrdinaryRecipient> = [
      makeRecipient("sub-active", "2", activeWp.subscription),
      makeRecipient("sub-stale", "2", staleWp.subscription),
      makeRecipient("sub-rotated", "2", rotatedWp.subscription),
    ]
    let recheckMode: Record<string, "ok" | "subscription_revision_stale" | "subscription_destination_mismatch"> = {
      "sub-active": "ok",
      "sub-rotated": "subscription_destination_mismatch",
    }
    const deactivated: Array<{ readonly subscriptionId: string; readonly sessionHash: string; readonly subscriptionRevision: string }> = []
    const goneRemoved: Array<string> = []
    let proxyCalls = 0
    let proxyUnavailable = false
    let expireBeforeTransmit = false

    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.succeed<OrdinaryNotifyAuthorityMode>({
          _tag: "Enforced",
          vaultId: fixtureVaultId,
          enforcementGeneration: "1",
        }),
        listEligibleOrdinary: () => Effect.sync(() => localCandidates),
        findEligibleOrdinaryByDevice: (device) =>
          Effect.sync(() => {
            const target = destinationSha256(device)
            const match = localCandidates.find((c) => c.destinationSha256 === target)
            return Option.fromNullishOr(match)
          }),
        recheckBeforeTransmit: (recipient) =>
          Effect.gen(function* () {
            if (expireBeforeTransmit) yield* TestClock.adjust(16_000)
            return recheckMode[recipient.subscriptionId] ?? "ok"
          }),
        deactivateStaleOrdinary: (target) => Effect.sync(() => void deactivated.push(target)),
        removeGoneGuarded: (recipient) => Effect.sync(() => void goneRemoved.push(recipient.subscriptionId)),
        listSecurityRecipients: () => Effect.succeed([]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )

    const proxySeam = Layer.succeed(
      OrdinaryNotifyProxySeam,
      OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (req: OrdinaryNotifyCheckRequest) =>
          Effect.gen(function* () {
            proxyCalls += 1
            if (proxyUnavailable) return Option.none<SignedOrdinaryDispatchAllow>()
            const nowS = Math.floor((yield* Clock.currentTimeMillis) / 1000)
            const authorized = req.recipients
              .filter((r) => r.subscription_id !== "sub-stale")
              .map((r) => ({
                destination_sha256: r.destination_sha256,
                device_id: r.device_id,
                device_revocation_version: r.device_revocation_version,
                passkey_id: r.passkey_id,
                session_binding_id: r.session_binding_id,
                session_hash: r.session_hash,
                subscription_id: r.subscription_id,
                subscription_revision: r.subscription_revision,
              }))
            const rejected = req.recipients
              .filter((r) => r.subscription_id === "sub-stale")
              .map((r) => ({ reason: "signout_epoch_stale", subscription_id: r.subscription_id }))
            const allowPayload: OrdinaryDispatchAllowPayload = {
              authorized_recipients: authorized,
              dispatch_batch_id: req.dispatch_batch_id,
              enforcement_generation: req.enforcement_generation,
              expires_at_s: String(nowS + 15),
              fence_seq: "10",
              global_signout_epoch: "1",
              issued_at_s: String(nowS),
              notification_id: req.notification_id,
              payload_sha256: req.payload_sha256,
              purpose: "ordinary.notify.dispatch",
              rejected_recipients: rejected,
              v: 1,
              vault_id: req.vault_id,
            }
            const mac = signOrdinaryDispatchAllow(allowPayload, brokerSecret)
            return Option.some<SignedOrdinaryDispatchAllow>({ ...allowPayload, mac })
          }),
      }),
    )

    const base = appLayer(
      Layer.effect(
        WebConfig,
        WebConfig.make({
          origin: "http://localhost:3000",
          databasePath: ":memory:",
          seamSecret: Redacted.make(brokerSecret),
          vaultUrl: vaultOrigin,
          pushRelayUrl: relayUrl,
        }),
      ),
      {
        outbound: Layer.succeed(
          OutboundFetch,
          OutboundFetch.of({
            fetch: async (url, init) => {
              const body = init.body instanceof Uint8Array ? Buffer.from(init.body).toString("base64") : String(init.body ?? "")
              world.sent.push({ url, method: init.method ?? "POST", headers: {}, body })
              return new Response(null, { status: world.pushStatus })
            },
          }),
        ),
        gates: Layer.succeed(Gates, []),
      },
    ).pipe(Layer.provide(Layer.merge(localSeam, proxySeam)))

    return Effect.gen(function* () {
      yield* TestClock.adjust(1_797_206_520_000)
      const notifier = yield* Notifier

      // Case 1: sub-active succeeds; sub-stale rejected & deactivated with exact guarded tuple; sub-rotated blocked by destination mismatch.
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Approval needed", url: "http://localhost:3000/approvals/apr_1" })
      assert.strictEqual(world.sent.filter((r) => r.url === activeWp.subscription.endpoint).length, 1)
      assert.strictEqual(world.sent.filter((r) => r.url === staleWp.subscription.endpoint).length, 0)
      assert.strictEqual(world.sent.filter((r) => r.url === rotatedWp.subscription.endpoint).length, 0)
      assert.deepStrictEqual(deactivated, [
        {
          subscriptionId: "sub-stale",
          sessionHash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
          subscriptionRevision: "2",
        },
      ])

      // Case 2: Web Push 410 Gone invokes guarded removeGoneGuarded.
      world.pushStatus = 410
      localCandidates = [makeRecipient("sub-active", "2", activeWp.subscription)]
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Gone check", url: "http://localhost:3000/approvals/apr_2" })
      assert.deepStrictEqual(goneRemoved, ["sub-active"])

      // Case 3: Pre-transmit revision bump blocks send before provider POST.
      world.pushStatus = 201
      recheckMode = { "sub-active": "subscription_revision_stale" }
      const beforeRevision = world.sent.length
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Stale rev", url: "http://localhost:3000/approvals/apr_3" })
      assert.strictEqual(world.sent.length, beforeRevision)

      // Case 4: Failed best-effort session-end dropped by pre-auth local reread (zero Proxy call, zero send).
      localCandidates = []
      const callsBefore = proxyCalls
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Logged out", url: "http://localhost:3000/approvals/apr_4" })
      assert.strictEqual(proxyCalls, callsBefore)
      assert.strictEqual(world.sent.length, beforeRevision)

      // Case 5: Expired OrdinaryDispatchAllow (>15 s before transmit) aborts without sending.
      localCandidates = [makeRecipient("sub-active", "2", activeWp.subscription)]
      recheckMode = { "sub-active": "ok" }
      expireBeforeTransmit = true
      const beforeExpiry = world.sent.length
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Expired allow", url: "http://localhost:3000/approvals/apr_5" })
      assert.strictEqual(world.sent.length, beforeExpiry)

      // Case 6: Proxy seam unavailable fails closed (zero ordinary send).
      expireBeforeTransmit = false
      proxyUnavailable = true
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Proxy down", url: "http://localhost:3000/approvals/apr_6" })
      assert.strictEqual(world.sent.length, beforeExpiry)
    }).pipe(Effect.provide(base))
  })

  it.effect("authorizes the exact trimmed APNs plaintext digest on over-budget waiting lists and skips unsealable APNs payloads before authorization", () => {
    const world = new TestWorld()
    const wp = webPushDevice("https://push.invalid/v1/overbudget-wp")
    const recordedChecks: Array<OrdinaryNotifyCheckRequest> = []
    let apnsCandidate: BoundOrdinaryRecipient | undefined
    let wpCandidate: BoundOrdinaryRecipient | undefined

    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.succeed<OrdinaryNotifyAuthorityMode>({
          _tag: "Enforced",
          vaultId: fixtureVaultId,
          enforcementGeneration: "1",
        }),
        listEligibleOrdinary: () =>
          Effect.sync(() => [wpCandidate, apnsCandidate].filter((c): c is BoundOrdinaryRecipient => c !== undefined)),
        findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
        recheckBeforeTransmit: () => Effect.succeed("ok"),
        deactivateStaleOrdinary: () => Effect.void,
        removeGoneGuarded: () => Effect.void,
        listSecurityRecipients: () => Effect.succeed([]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )

    const proxySeam = Layer.succeed(
      OrdinaryNotifyProxySeam,
      OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (req: OrdinaryNotifyCheckRequest) =>
          Effect.gen(function* () {
            recordedChecks.push(req)
            const nowS = Math.floor((yield* Clock.currentTimeMillis) / 1000)
            const allowPayload: OrdinaryDispatchAllowPayload = {
              authorized_recipients: req.recipients.map((r) => ({ ...r })),
              dispatch_batch_id: req.dispatch_batch_id,
              enforcement_generation: req.enforcement_generation,
              expires_at_s: String(nowS + 15),
              fence_seq: "10",
              global_signout_epoch: "1",
              issued_at_s: String(nowS),
              notification_id: req.notification_id,
              payload_sha256: req.payload_sha256,
              purpose: "ordinary.notify.dispatch",
              rejected_recipients: [],
              v: 1,
              vault_id: req.vault_id,
            }
            return Option.some<SignedOrdinaryDispatchAllow>({
              ...allowPayload,
              mac: signOrdinaryDispatchAllow(allowPayload, brokerSecret),
            })
          }),
      }),
    )

    const layer = appLayer(
      Layer.effect(
        WebConfig,
        WebConfig.make({
          origin: "http://localhost:3000",
          databasePath: ":memory:",
          seamSecret: Redacted.make(brokerSecret),
          vaultUrl: vaultOrigin,
          pushRelayUrl: relayUrl,
        }),
      ),
      {
        outbound: Layer.succeed(
          OutboundFetch,
          OutboundFetch.of({
            fetch: async (url, init) => {
              const body = init.body instanceof Uint8Array ? Buffer.from(init.body).toString("base64") : String(init.body ?? "")
              world.sent.push({ url, method: init.method ?? "POST", headers: {}, body })
              return url === `${relayUrl}/v1/send`
                ? Response.json({ status: "sent" }, { status: 200 })
                : new Response(null, { status: 201 })
            },
          }),
        ),
        gates: Layer.succeed(Gates, []),
      },
    ).pipe(Layer.provide(Layer.merge(localSeam, proxySeam)))

    return Effect.gen(function* () {
      yield* TestClock.adjust(1_797_206_520_000)
      const app = yield* Effect.promise(newDeviceKey)
      wpCandidate = {
        subscriptionId: "sub-wp-over",
        subscriptionRevision: "1",
        destinationSha256: destinationSha256({ _tag: "WebPush", subscription: wp.subscription }),
        deviceId: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
        passkeyId: "cGstcHJpbWFyeS0wMDAwMQ",
        sessionBindingId: "Z2JpbmQta25vd24tMDAwMQ",
        sessionHash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        device: { _tag: "WebPush", subscription: wp.subscription },
      }
      apnsCandidate = {
        subscriptionId: "sub-apns-over",
        subscriptionRevision: "1",
        destinationSha256: destinationSha256({
          _tag: "Apns",
          device: { deviceKey: app.deviceKey, relayToken: relayToken(7), relayExpiresAt: farExpiry },
        }),
        deviceId: "pyltgrZsVAx5gouZ3LnbGX8Gs5NpUQwsevhxYQWptnc",
        passkeyId: "cGstaW9zLWFwcC0wMDAwMw",
        sessionBindingId: "Z2JpbmQtaW9zLTAwMDAwMw",
        sessionHash: "HZk647qp_dDe4gQfqkY7tqLOyhubUJSCaBEC-kRjyZQ",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        device: {
          _tag: "Apns",
          device: { deviceKey: app.deviceKey, relayToken: relayToken(7), relayExpiresAt: farExpiry },
        },
      }

      // Insert 60 pending approvals so waitingSummary fills ~2 KB of ids; combined with a ~900 B body
      // the full payload exceeds APNs's 2,800 B sealed ceiling and trims waiting.ids -> partial: true.
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const pendingState = JSON.stringify({ _tag: "Pending", createdAt: now })
      for (let i = 0; i < 60; i++) {
        const id = `apr_${String(i).padStart(4, "0")}_${"x".repeat(28)}`
        yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
                   VALUES (${id}, 'github', 'agent-1', ${`fp_${i}`}, 'octo/hello', '{}', ${`req_${i}`}, 'pending', ${pendingState}, ${now + hour}, ${now})`
      }

      const notifier = yield* Notifier
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: `Merge request waiting: ${"m".repeat(900)}`,
        url: "http://localhost:3000/approvals/apr_0000",
      })

      // Separate permits issued for full Web Push plaintext vs trimmed APNs plaintext.
      assert.strictEqual(recordedChecks.length, 2)
      const apnsCheck = recordedChecks.find((c) => c.recipients.some((r) => r.subscription_id === "sub-apns-over"))
      const wpCheck = recordedChecks.find((c) => c.recipients.some((r) => r.subscription_id === "sub-wp-over"))
      assert.isDefined(apnsCheck)
      assert.isDefined(wpCheck)
      if (apnsCheck !== undefined && wpCheck !== undefined) {
        assert.notStrictEqual(apnsCheck.payload_sha256, wpCheck.payload_sha256)
      }

      const apnsReq = world.sent.find((r) => r.url === `${relayUrl}/v1/send`)
      assert.isDefined(apnsReq)
      if (apnsReq !== undefined && apnsCheck !== undefined) {
        const send = Schema.decodeUnknownSync(Schema.fromJsonString(RelaySend))(apnsReq.body)
        assert.strictEqual(send.level, "active")
        const openedJson = yield* Effect.promise(() => openNotice(app.pair, send.notice))
        const openedDigest = createHash("sha256").update(openedJson, "utf8").digest("hex")
        assert.strictEqual(openedDigest, apnsCheck.payload_sha256)
        const parsed = decodeRecord(JSON.parse(openedJson))
        const waiting = decodeRecord(parsed["waiting"])
        assert.strictEqual(waiting["partial"], true)
        assert.deepStrictEqual(waiting["ids"], [])
      }

      // Unsealable over-budget APNs payload (body alone > 2,800 B): skipped before authorization, zero /v1/send.
      const checksBefore = recordedChecks.length
      const apnsBefore = world.sent.filter((r) => r.url === `${relayUrl}/v1/send`).length
      const wpBefore = world.sent.filter((r) => r.url === wp.subscription.endpoint).length
      yield* notifier.notify({
        kind: "approval",
        title: "scro: huge",
        body: "b".repeat(3_000),
        url: "http://localhost:3000/approvals/apr_huge",
      })
      assert.strictEqual(recordedChecks.length, checksBefore + 1)
      assert.strictEqual(
        recordedChecks.at(-1)?.recipients.some((r) => r.subscription_id === "sub-apns-over"),
        false,
      )
      assert.strictEqual(world.sent.filter((r) => r.url === `${relayUrl}/v1/send`).length, apnsBefore)
      assert.strictEqual(world.sent.filter((r) => r.url === wp.subscription.endpoint).length, wpBefore + 1)
    }).pipe(Effect.provide(layer))
  })

  it.effect("runs final local read and 15 s expiry check AFTER held HPKE sealing, emitting zero provider calls on failure and preserving startNotices catch-up", () => {
    const world = new TestWorld()
    let sealStarted = Deferred.makeUnsafe<void>()
    let releaseSeal = Deferred.makeUnsafe<void>()
    let holdSeal = true
    let recheckResult: "ok" | "subscription_revision_stale" = "ok"
    let apnsCandidate: BoundOrdinaryRecipient | undefined

    const sealer = Layer.succeed(
      NoticeSealer,
      NoticeSealer.of({
        seal: (deviceKey, json) =>
          Effect.gen(function* () {
            const sealed = yield* Effect.tryPromise(() => sealNotice(deviceKey, json))
            if (holdSeal) {
              Deferred.doneUnsafe(sealStarted, Effect.void)
              yield* Deferred.await(releaseSeal)
            }
            return sealed
          }),
      }),
    )

    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.succeed<OrdinaryNotifyAuthorityMode>({
          _tag: "Enforced",
          vaultId: fixtureVaultId,
          enforcementGeneration: "1",
        }),
        listEligibleOrdinary: () => Effect.sync(() => (apnsCandidate === undefined ? [] : [apnsCandidate])),
        findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
        recheckBeforeTransmit: () => Effect.sync(() => recheckResult),
        deactivateStaleOrdinary: () => Effect.void,
        removeGoneGuarded: () => Effect.void,
        listSecurityRecipients: () => Effect.succeed([]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )

    const proxySeam = Layer.succeed(
      OrdinaryNotifyProxySeam,
      OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (req: OrdinaryNotifyCheckRequest) =>
          Effect.gen(function* () {
            const nowS = Math.floor((yield* Clock.currentTimeMillis) / 1000)
            const allowPayload: OrdinaryDispatchAllowPayload = {
              authorized_recipients: req.recipients.map((r) => ({ ...r })),
              dispatch_batch_id: req.dispatch_batch_id,
              enforcement_generation: req.enforcement_generation,
              expires_at_s: String(nowS + 15),
              fence_seq: "10",
              global_signout_epoch: "1",
              issued_at_s: String(nowS),
              notification_id: req.notification_id,
              payload_sha256: req.payload_sha256,
              purpose: "ordinary.notify.dispatch",
              rejected_recipients: [],
              v: 1,
              vault_id: req.vault_id,
            }
            return Option.some<SignedOrdinaryDispatchAllow>({
              ...allowPayload,
              mac: signOrdinaryDispatchAllow(allowPayload, brokerSecret),
            })
          }),
      }),
    )

    const layer = appLayer(
      Layer.effect(
        WebConfig,
        WebConfig.make({
          origin: "http://localhost:3000",
          databasePath: ":memory:",
          seamSecret: Redacted.make(brokerSecret),
          vaultUrl: vaultOrigin,
          pushRelayUrl: relayUrl,
        }),
      ),
      {
        outbound: Layer.succeed(
          OutboundFetch,
          OutboundFetch.of({
            fetch: async (url, init) => {
              const body = init.body instanceof Uint8Array ? Buffer.from(init.body).toString("base64") : String(init.body ?? "")
              world.sent.push({ url, method: init.method ?? "POST", headers: {}, body })
              return Response.json({ status: "sent" }, { status: 200 })
            },
          }),
        ),
        gates: Layer.succeed(Gates, []),
      },
    ).pipe(Layer.provide(Layer.mergeAll(localSeam, proxySeam, sealer)))

    return Effect.gen(function* () {
      yield* TestClock.adjust(1_797_206_520_000)
      const app = yield* Effect.promise(newDeviceKey)
      apnsCandidate = {
        subscriptionId: "sub-apns-held",
        subscriptionRevision: "1",
        destinationSha256: destinationSha256({
          _tag: "Apns",
          device: { deviceKey: app.deviceKey, relayToken: relayToken(8), relayExpiresAt: farExpiry },
        }),
        deviceId: "pyltgrZsVAx5gouZ3LnbGX8Gs5NpUQwsevhxYQWptnc",
        passkeyId: "cGstaW9zLWFwcC0wMDAwMw",
        sessionBindingId: "Z2JpbmQtaW9zLTAwMDAwMw",
        sessionHash: "HZk647qp_dDe4gQfqkY7tqLOyhubUJSCaBEC-kRjyZQ",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        device: {
          _tag: "Apns",
          device: { deviceKey: app.deviceKey, relayToken: relayToken(8), relayExpiresAt: farExpiry },
        },
      }

      const notifier = yield* Notifier
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const pendingState = JSON.stringify({ _tag: "Pending", createdAt: now })
      for (const id of ["apr_h1", "apr_h2", "apr_h3"]) {
        yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
                   VALUES (${id}, 'github', 'laptop', ${`fp_${id}`}, 'octo/hello', '{}', ${`req_${id}`}, 'pending', ${pendingState}, ${now + hour}, ${now})`
      }

      // Case A: Held HPKE seal crosses the 15 s permit expiry -> zero /v1/send call AND notified_at stays NULL.
      const fiberA = yield* Effect.forkChild(
        notifier.notify({
          kind: "approval",
          title: "scro",
          body: "Held expiry",
          url: "http://localhost:3000/approvals/apr_h1",
          waits: ["approval:apr_h1"],
        }),
      )
      yield* Deferred.await(sealStarted)
      yield* TestClock.adjust(16_000)
      Deferred.doneUnsafe(releaseSeal, Effect.void)
      yield* Fiber.join(fiberA)
      assert.strictEqual(world.sent.length, 0)
      assert.deepStrictEqual(yield* sql`SELECT notified_at FROM approvals WHERE id = 'apr_h1'`, [{ notified_at: null }])

      // Case B: Held HPKE seal finishes within 15 s, but local session/revision changed mid-seal -> zero /v1/send AND notified_at stays NULL.
      sealStarted = Deferred.makeUnsafe<void>()
      releaseSeal = Deferred.makeUnsafe<void>()
      recheckResult = "ok"
      const fiberB = yield* Effect.forkChild(
        notifier.notify({
          kind: "approval",
          title: "scro",
          body: "Held session change",
          url: "http://localhost:3000/approvals/apr_h2",
          waits: ["approval:apr_h2"],
        }),
      )
      yield* Deferred.await(sealStarted)
      recheckResult = "subscription_revision_stale"
      Deferred.doneUnsafe(releaseSeal, Effect.void)
      yield* Fiber.join(fiberB)
      assert.strictEqual(world.sent.length, 0)
      assert.deepStrictEqual(yield* sql`SELECT notified_at FROM approvals WHERE id = 'apr_h2'`, [{ notified_at: null }])

      // Case C: Terminal no-recipient batch remains distinct (marks apr_h3 notified without holding catch-up).
      const savedCandidate = apnsCandidate
      apnsCandidate = undefined
      yield* notifier.notify({
        kind: "approval",
        title: "scro",
        body: "No recipients",
        url: "http://localhost:3000/approvals/apr_h3",
        waits: ["approval:apr_h3"],
      })
      assert.strictEqual(world.sent.length, 0)
      const h3Marked = yield* sql<{ readonly notified_at: number | null }>`SELECT notified_at FROM approvals WHERE id = 'apr_h3'`
      assert.isNumber(h3Marked[0]?.notified_at)

      // Case D: Later fresh startNotices catch-up delivers unnotified apr_h1 & apr_h2 and sets notified_at.
      apnsCandidate = savedCandidate
      holdSeal = false
      recheckResult = "ok"
      yield* startNotices
      assert.strictEqual(world.sent.length, 1)
      const h1h2 = yield* sql<{ readonly id: string; readonly notified_at: number | null }>`
        SELECT id, notified_at FROM approvals WHERE id IN ('apr_h1', 'apr_h2') ORDER BY id`
      assert.isNumber(h1h2[0]?.notified_at)
      assert.isNumber(h1h2[1]?.notified_at)
    }).pipe(Effect.provide(layer))
  })

  it.effect("preserves a same-endpoint Web Push replacement (key rotation or new session) across a held in-flight 410 Gone security delivery", () => {
    const sharedEndpoint = "https://push.invalid/v1/same-endpoint-replace"
    const oldWp = webPushDevice(sharedEndpoint)
    const rotatedWp = webPushDevice(sharedEndpoint)
    const holdFirstGone = Deferred.makeUnsafe<void>()
    const releaseFirstGone = Deferred.makeUnsafe<void>()
    let postCount = 0

    const customOutbound = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: async (url) => {
          if (url === sharedEndpoint) {
            postCount += 1
            if (postCount === 1) {
              Deferred.doneUnsafe(holdFirstGone, Effect.void)
              await Effect.runPromise(Deferred.await(releaseFirstGone))
              return new Response(null, { status: 410 })
            }
            return new Response(null, { status: 201 })
          }
          return new Response(null, { status: 200 })
        },
      }),
    )

    const feedEvents: Array<SecurityEvent> = [at(sampleEvents, 0)]
    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) =>
          Effect.succeed(
            Option.some({
              vault_id: fixtureVaultId,
              enforcement_generation: "1",
              events: feedEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
            }),
          ),
      }),
    )

    const layer = Layer.merge(
      appLayer(
        Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: "http://localhost:3000",
            databasePath: ":memory:",
            seamSecret: Redacted.make(brokerSecret),
            vaultUrl: vaultOrigin,
            pushRelayUrl: relayUrl,
          }),
        ),
        { outbound: customOutbound, gates: Layer.succeed(Gates, []) },
      ),
      feed,
    )

    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const sql = yield* SqlClient.SqlClient
      const subs = yield* PushSubscriptions
      const now = yield* Clock.currentTimeMillis
      const session1 = sha256Base64Url("sess-old")
      const session2 = sha256Base64Url("sess-replacement")
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at)
                 VALUES (${session1}, 'pk-1', ${now}, ${now + day})`
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at)
                 VALUES (${session2}, 'pk-1', ${now}, ${now + day})`

      yield* subs.add(oldWp.subscription, { tokenHash: session1, passkeyId: "pk-1" }, null)

      // Start event 1 delivery; hold the Web Push 410 Gone in flight.
      const fiber = yield* Effect.forkChild(runSecurityEventsOnce)
      yield* Deferred.await(holdFirstGone)

      // While old 410 is in flight, replace the same endpoint with rotated keys + new session.
      yield* sql`UPDATE push_subscriptions
                 SET p256dh = ${rotatedWp.subscription.keys.p256dh},
                     auth = ${rotatedWp.subscription.keys.auth},
                     session_hash = ${session2}
                 WHERE endpoint = ${sharedEndpoint}`

      Deferred.doneUnsafe(releaseFirstGone, Effect.void)
      yield* Fiber.join(fiber)

      // Old delivery preserves terminal `permanent_gone`, while replacement row survives intact!
      const oldDelivery = yield* sql`SELECT state FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 0).event_id}`
      assert.deepStrictEqual(oldDelivery, [{ state: "permanent_gone" }])
      const remaining = yield* sql`SELECT p256dh, auth, session_hash FROM push_subscriptions WHERE endpoint = ${sharedEndpoint}`
      assert.deepStrictEqual(remaining, [
        {
          p256dh: rotatedWp.subscription.keys.p256dh,
          auth: rotatedWp.subscription.keys.auth,
          session_hash: session2,
        },
      ])

      // Next security event delivers to the surviving replacement row and acks cleanly!
      feedEvents.push({ ...at(sampleEvents, 7), event_seq: "2" })
      yield* runSecurityEventsOnce
      const nextDelivery = yield* sql`SELECT state FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 7).event_id}`
      assert.deepStrictEqual(nextDelivery, [{ state: "acked" }])
    }).pipe(
      Effect.provide(layer),
      Effect.andThen(
        Effect.gen(function* () {
          // Also verify same-endpoint, same-keys, new-session replacement via guarded local seam hook.
          const session1 = sha256Base64Url("sess-old")
          const guardedCalls: Array<GuardedWebPushGoneTarget> = []
          const seam = OrdinaryNotifyLocalSeam.of({
            authorityMode: Effect.succeed({ _tag: "Enforced", vaultId: fixtureVaultId, enforcementGeneration: "1" }),
            listEligibleOrdinary: () => Effect.succeed([]),
            findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
            recheckBeforeTransmit: () => Effect.succeed("ok"),
            deactivateStaleOrdinary: () => Effect.void,
            removeGoneGuarded: () => Effect.void,
            listSecurityRecipients: () => Effect.succeed([]),
            removeGoneSecurityWebPush: (target) => Effect.sync(() => void guardedCalls.push(target)),
          })
          const seamApp = appLayer(
            Layer.effect(
              WebConfig,
              WebConfig.make({
                origin: "http://localhost:3000",
                databasePath: ":memory:",
                seamSecret: Redacted.make(brokerSecret),
                vaultUrl: vaultOrigin,
                pushRelayUrl: relayUrl,
              }),
            ),
            {
              outbound: Layer.succeed(
                OutboundFetch,
                OutboundFetch.of({ fetch: async () => new Response(null, { status: 410 }) }),
              ),
              gates: Layer.succeed(Gates, []),
            },
          ).pipe(Layer.provide(Layer.succeed(OrdinaryNotifyLocalSeam, seam)))

          yield* Effect.gen(function* () {
            const sendSec = (yield* Notifier).sendSecurityNotice
            assert.isDefined(sendSec)
            if (sendSec !== undefined) {
              const outcome = yield* sendSec(
                { _tag: "WebPush", subscription: rotatedWp.subscription, sessionHash: session1, subscriptionRevision: "1" },
                renderSecurityEventPayload(at(sampleEvents, 0), vaultOrigin),
              )
              assert.strictEqual(outcome, "gone")
              assert.strictEqual(guardedCalls.length, 1)
              assert.strictEqual(guardedCalls[0]?.sessionHash, session1)
              assert.strictEqual(guardedCalls[0]?.subscriptionRevision, "1")
              assert.strictEqual(
                guardedCalls[0]?.destinationSha256,
                destinationSha256({ _tag: "WebPush", subscription: rotatedWp.subscription }),
              )
            }
          }).pipe(Effect.provide(seamApp))
        }),
      ),
    )
  })

  it.effect("fails closed with zero legacy fallback when authority is absent, fenced, or reset_pending, and closes the notifyDevice C272 lapse waiting bypass", () => {
    const wp = webPushDevice("https://push.invalid/v1/lapse-device")
    let sentUrls: Array<string> = []
    let mode: OrdinaryNotifyAuthorityMode = { _tag: "Fenced", reason: "fenced" }
    let activeDeviceCandidate: Option.Option<BoundOrdinaryRecipient> = Option.none()
    let proxyReject = false
    const deactivated: Array<{ readonly subscriptionId: string; readonly sessionHash: string; readonly subscriptionRevision: string }> = []

    const outbound = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: async (url) => {
          sentUrls.push(url)
          return new Response(null, { status: 201 })
        },
      }),
    )

    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.sync(() => mode),
        listEligibleOrdinary: () => Effect.sync(() => (Option.isSome(activeDeviceCandidate) ? [activeDeviceCandidate.value] : [])),
        findEligibleOrdinaryByDevice: () => Effect.sync(() => activeDeviceCandidate),
        recheckBeforeTransmit: () => Effect.succeed("ok"),
        deactivateStaleOrdinary: (t) => Effect.sync(() => void deactivated.push(t)),
        removeGoneGuarded: () => Effect.void,
        listSecurityRecipients: () => Effect.succeed([]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )

    const proxySeam = Layer.succeed(
      OrdinaryNotifyProxySeam,
      OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (req) =>
          Effect.gen(function* () {
            const nowS = Math.floor((yield* Clock.currentTimeMillis) / 1000)
            const allowPayload: OrdinaryDispatchAllowPayload = {
              authorized_recipients: proxyReject ? [] : req.recipients.map((r) => ({ ...r })),
              dispatch_batch_id: req.dispatch_batch_id,
              enforcement_generation: req.enforcement_generation,
              expires_at_s: String(nowS + 15),
              fence_seq: "10",
              global_signout_epoch: "1",
              issued_at_s: String(nowS),
              notification_id: req.notification_id,
              payload_sha256: req.payload_sha256,
              purpose: "ordinary.notify.dispatch",
              rejected_recipients: proxyReject
                ? req.recipients.map((r) => ({ reason: "session_ended", subscription_id: r.subscription_id }))
                : [],
              v: 1,
              vault_id: req.vault_id,
            }
            return Option.some<SignedOrdinaryDispatchAllow>({
              ...allowPayload,
              mac: signOrdinaryDispatchAllow(allowPayload, brokerSecret),
            })
          }),
      }),
    )

    const configLayer = Layer.effect(
      WebConfig,
      WebConfig.make({
        origin: "http://localhost:3000",
        databasePath: ":memory:",
        seamSecret: Redacted.make(brokerSecret),
        ntfyUrl,
        vaultUrl: vaultOrigin,
        pushRelayUrl: relayUrl,
      }),
    )

    return Effect.gen(function* () {
      yield* TestClock.adjust(1_797_206_520_000)

      // 1. `Notifier.enforcedLayer` (`OrdinaryNotifyPolicy.failClosed`) with MISSING `OrdinaryNotifyLocalSeam`:
      //    BOTH `notify` and `notifyDevice` fail closed (zero legacy fallback!), while `sendSecurityNotice` still delivers.
      const baseWithLocal = appLayer(configLayer, { outbound, gates: Layer.succeed(Gates, []) })
      yield* Effect.scoped(
        Effect.gen(function* () {
          const built = yield* Layer.build(baseWithLocal)
          const withoutLocal = Context.omit(OrdinaryNotifyLocalSeam)(Context.omit(Notifier)(built))
          const memoMap = yield* Layer.makeMemoMap
          const scope = yield* Effect.scope
          const notifierBuilt = yield* Layer.buildWithMemoMap(Notifier.enforcedLayer, memoMap, scope).pipe(
            Effect.provide(withoutLocal),
          )
          const missingSeamServices = Context.merge(withoutLocal, notifierBuilt)
          yield* Effect.gen(function* () {
            const sql = yield* SqlClient.SqlClient
            const now = yield* Clock.currentTimeMillis
            const sess = sha256Base64Url("s-missing")
            yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at)
                       VALUES (${sess}, 'pk-1', ${now}, ${now + day})`
            yield* (yield* PushSubscriptions).add(wp.subscription, { tokenHash: sess, passkeyId: "pk-1" }, null)

            const notifier = yield* Notifier
            yield* notifier.notify({ kind: "approval", title: "scro", body: "Blocked", url: "http://localhost:3000/approvals/apr_1" })
            yield* notifier.notifyDevice(
              { _tag: "WebPush", subscription: wp.subscription },
              { title: "lapse", body: "ends soon", url: "http://localhost:3000/passkeys" },
            )
            assert.deepStrictEqual(sentUrls, [])

            const sendSec = notifier.sendSecurityNotice
            assert.isDefined(sendSec)
            if (sendSec !== undefined) {
              assert.strictEqual(
                yield* sendSec(
                  { _tag: "WebPush", subscription: wp.subscription },
                  renderSecurityEventPayload(at(sampleEvents, 0), vaultOrigin),
                ),
                "acked",
              )
            }
            assert.deepStrictEqual(sentUrls, [wp.subscription.endpoint])
          }).pipe(Effect.provide(missingSeamServices))
        }),
      )

      // 2. Real production `appLayer` with `OrdinaryNotifyLocalSeam` in `fenced`, `reset_pending`, and `Enforced`:
      sentUrls = []
      const integratedApp = appLayer(configLayer, { outbound, gates: Layer.succeed(Gates, []) }).pipe(
        Layer.provide(Layer.mergeAll(OrdinaryNotifyPolicy.failClosed, localSeam, proxySeam)),
      )
      yield* Effect.gen(function* () {
        const notifier = yield* Notifier
        const fencedReasons: ReadonlyArray<"fenced" | "reset_pending" | "authority_unavailable"> = [
          "fenced",
          "reset_pending",
          "authority_unavailable",
        ]
        for (const reason of fencedReasons) {
          mode = { _tag: "Fenced", reason }
          yield* notifier.notify({ kind: "approval", title: "scro", body: "Blocked", url: "http://localhost:3000/approvals/apr_f" })
          yield* notifier.notifyDevice(
            { _tag: "WebPush", subscription: wp.subscription },
            { title: "lapse", body: "ends soon", url: "http://localhost:3000/passkeys" },
          )
        }
        assert.deepStrictEqual(sentUrls, [])

        // Enforced + paused/expired session (C272 lapse path): findEligibleOrdinaryByDevice returns None -> zero waiting sent.
        mode = { _tag: "Enforced", vaultId: fixtureVaultId, enforcementGeneration: "1" }
        activeDeviceCandidate = Option.none()
        yield* notifier.notifyDevice(
          { _tag: "WebPush", subscription: wp.subscription },
          { title: "scro notifications on this device end soon", body: "ends soon", url: "http://localhost:3000/passkeys" },
        )
        assert.deepStrictEqual(sentUrls, [])

        // Enforced + active session rejected by check-ordinary-notify (e.g. session ended while reclamation paused): zero send + guarded deactivation.
        const bound: BoundOrdinaryRecipient = {
          subscriptionId: "sub-lapse-1",
          subscriptionRevision: "3",
          destinationSha256: destinationSha256({ _tag: "WebPush", subscription: wp.subscription }),
          deviceId: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
          passkeyId: "cGstcHJpbWFyeS0wMDAwMQ",
          sessionBindingId: "Z2JpbmQta25vd24tMDAwMQ",
          sessionHash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
          deviceRevocationVersion: "1",
          globalSignoutEpoch: "1",
          device: { _tag: "WebPush", subscription: wp.subscription },
        }
        activeDeviceCandidate = Option.some(bound)
        proxyReject = true
        yield* notifier.notifyDevice(
          { _tag: "WebPush", subscription: wp.subscription },
          { title: "scro notifications on this device end soon", body: "ends soon", url: "http://localhost:3000/passkeys" },
        )
        assert.deepStrictEqual(sentUrls, [])
        assert.deepStrictEqual(deactivated, [
          {
            subscriptionId: "sub-lapse-1",
            sessionHash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
            subscriptionRevision: "3",
          },
        ])

        // Enforced + active authorized session: notifyDevice delivers cleanly.
        proxyReject = false
        yield* notifier.notifyDevice(
          { _tag: "WebPush", subscription: wp.subscription },
          { title: "scro notifications on this device end soon", body: "ends soon", url: "http://localhost:3000/passkeys" },
        )
        assert.deepStrictEqual(sentUrls, [wp.subscription.endpoint])
      }).pipe(Effect.provide(integratedApp))
    })
  })

  it.effect("captures Web Push subscriptionRevision from the same row in the real poller and preserves a same-session, same-destination renewal across a held 410", () => {
    const sharedEndpoint = "https://push.invalid/v1/same-session-rev-bump"
    const wp = webPushDevice(sharedEndpoint)
    const wpDestHash = destinationSha256({ _tag: "WebPush", subscription: wp.subscription })
    const session1 = sha256Base64Url("sess-same-renewal")

    const runWithSeam = Effect.gen(function* () {
      const holdFirst = Deferred.makeUnsafe<void>()
      const releaseFirst = Deferred.makeUnsafe<void>()
      const secondDelivered = Deferred.makeUnsafe<void>()
      const guardedCalls: Array<GuardedWebPushGoneTarget> = []
      const deliveredBodies: Array<string> = []
      let postCount = 0
      let dbSql: SqlClient.SqlClient | undefined

      const feedEvents: Array<SecurityEvent> = [at(sampleEvents, 0)]
      const feed = Layer.succeed(
        SecurityEventsFeed,
        SecurityEventsFeed.of({
          read: (afterSeq) =>
            Effect.sync(() =>
              Option.some({
                vault_id: fixtureVaultId,
                enforcement_generation: "1",
                events: feedEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
              }),
            ),
        }),
      )

      const outbound = Layer.succeed(
        OutboundFetch,
        OutboundFetch.of({
          fetch: async (url, init) => {
            if (url === sharedEndpoint) {
              postCount += 1
              const body = init.body instanceof Uint8Array ? Buffer.from(init.body).toString("base64") : String(init.body ?? "")
              if (postCount === 1) {
                Deferred.doneUnsafe(holdFirst, Effect.void)
                await Effect.runPromise(Deferred.await(releaseFirst))
                return new Response(null, { status: 410 })
              }
              if (postCount === 2) {
                deliveredBodies.push(body)
                Deferred.doneUnsafe(secondDelivered, Effect.void)
                return new Response(null, { status: 201 })
              }
              return new Response(null, { status: 410 })
            }
            return new Response(null, { status: 200 })
          },
        }),
      )

      const localSeam = Layer.succeed(
        OrdinaryNotifyLocalSeam,
        OrdinaryNotifyLocalSeam.of({
          authorityMode: Effect.succeed({ _tag: "Enforced", vaultId: fixtureVaultId, enforcementGeneration: "1" }),
          listEligibleOrdinary: () => Effect.succeed([]),
          findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
          recheckBeforeTransmit: () => Effect.succeed("ok"),
          deactivateStaleOrdinary: () => Effect.void,
          removeGoneGuarded: () => Effect.void,
          listSecurityRecipients: (nowMs) => {
            const sql = dbSql
            if (sql === undefined) return Effect.succeed([])
            return readSecurityNoticeDevices(sql, nowMs, Option.none()).pipe(
              Effect.map((list) =>
                list.flatMap((item): ReadonlyArray<SecurityNoticeDeviceRecipient> =>
                  item._tag === "WebPush" && item.sessionHash !== undefined && item.subscriptionRevision !== undefined
                    ? [
                        {
                          _tag: "WebPush",
                          subscription: item.subscription,
                          destinationSha256: item.destinationSha256 ?? destinationSha256({ _tag: "WebPush", subscription: item.subscription }),
                          sessionHash: item.sessionHash,
                          subscriptionRevision: item.subscriptionRevision,
                        },
                      ]
                    : item._tag === "Apns"
                      ? [item]
                      : [],
                ),
              ),
            )
          },
          removeGoneSecurityWebPush: (target) =>
            Effect.gen(function* () {
              guardedCalls.push(target)
              const sql = dbSql
              if (sql === undefined) return
              yield* sql`DELETE FROM push_subscriptions
                         WHERE endpoint = ${target.subscription.endpoint}
                           AND p256dh = ${target.subscription.keys.p256dh}
                           AND auth = ${target.subscription.keys.auth}
                           AND session_hash = ${target.sessionHash}
                           AND CAST(subscription_revision AS TEXT) = ${target.subscriptionRevision}
                           AND destination_sha256 = ${target.destinationSha256}`
            }).pipe(Effect.asVoid, Effect.orDie),
        }),
      )

      const layer = appLayer(
        Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: "http://localhost:3000",
            databasePath: ":memory:",
            seamSecret: Redacted.make(brokerSecret),
            vaultUrl: vaultOrigin,
            pushRelayUrl: relayUrl,
          }),
        ),
        { outbound, gates: Layer.succeed(Gates, []) },
      ).pipe(Layer.provideMerge(Layer.mergeAll(OrdinaryNotifyPolicy.failClosed, localSeam, feed)))

      yield* Effect.gen(function* () {
        yield* TestClock.setTime(1_797_206_520_000)
        const sql = yield* SqlClient.SqlClient
        dbSql = sql
        yield* ensureSecurityNoticeTables
        const colRows = yield* sql<{ readonly name: string }>`PRAGMA table_info(push_subscriptions)`
        const existingCols = new Set(colRows.map((c) => c.name))
        if (!existingCols.has("subscription_revision")) {
          yield* sql`ALTER TABLE push_subscriptions ADD COLUMN subscription_revision TEXT NOT NULL DEFAULT '1'`
        }
        if (!existingCols.has("destination_sha256")) {
          yield* sql`ALTER TABLE push_subscriptions ADD COLUMN destination_sha256 TEXT`
        }
        const now = yield* Clock.currentTimeMillis
        yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at)
                   VALUES (${session1}, 'pk-1', ${now}, ${now + day})`
        yield* sql`INSERT INTO push_subscriptions
                     (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, subscription_revision, destination_sha256)
                   VALUES (${sharedEndpoint}, ${wp.subscription.keys.p256dh}, ${wp.subscription.keys.auth}, ${session1}, 'pk-1', ${now}, ${now}, 1, ${wpDestHash})`

        yield* Layer.build(securityEventsPoller)
        yield* TestClock.adjust(0)
        yield* Deferred.await(holdFirst)

        // Same session renews the exact same endpoint and keys, bumping subscription_revision 1 -> 2.
        yield* sql`UPDATE push_subscriptions
                   SET subscription_revision = 2, seen_at = ${now + 1_000}
                   WHERE endpoint = ${sharedEndpoint} AND session_hash = ${session1}`

        Deferred.doneUnsafe(releaseFirst, Effect.void)
        for (let i = 0; i < 40; i++) {
          yield* Effect.yieldNow
          const rows = yield* sql<{ readonly state: string }>`SELECT state FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 0).event_id}`
          if (rows[0]?.state === "permanent_gone") break
        }

        // Guarded seam received the exact captured revision "1" (never undefined), event 1 settled terminal permanent_gone,
        // and the renewed revision "2" row survived intact.
        assert.deepStrictEqual(guardedCalls, [
          {
            subscription: wp.subscription,
            destinationSha256: wpDestHash,
            sessionHash: session1,
            subscriptionRevision: "1",
          },
        ])
        assert.deepStrictEqual(
          yield* sql`SELECT state, attempts, next_retry_at_ms FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 0).event_id}`,
          [{ state: "permanent_gone", attempts: 1, next_retry_at_ms: null }],
        )
        assert.deepStrictEqual(
          yield* sql`SELECT CAST(subscription_revision AS TEXT) AS subscription_revision, session_hash FROM push_subscriptions WHERE endpoint = ${sharedEndpoint}`,
          [{ subscription_revision: "2", session_hash: session1 }],
        )

        // Later notice arrives and wakes the real poller: delivered to surviving revision "2" and acked.
        feedEvents.push({ ...at(sampleEvents, 7), event_seq: "2" })
        const wakeRes = yield* wakeSecurityEvents(
          new Request("http://localhost:3000/v1/internal/security-events/wake", {
            method: "POST",
            headers: { authorization: `Bearer ${brokerSecret}`, "content-type": "application/json" },
            body: "{}",
          }),
        )
        assert.strictEqual(wakeRes.status, 200)
        yield* Deferred.await(secondDelivered)
        for (let i = 0; i < 40; i++) {
          yield* Effect.yieldNow
          const rows = yield* sql<{ readonly state: string }>`SELECT state FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 7).event_id}`
          if (rows[0]?.state === "acked") break
        }
        assert.deepStrictEqual(
          yield* sql`SELECT state, attempts FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 7).event_id}`,
          [{ state: "acked", attempts: 1 }],
        )
        assert.deepStrictEqual(
          yield* sql`SELECT state, attempts FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 0).event_id}`,
          [{ state: "permanent_gone", attempts: 1 }],
        )
        const secondPayload = decodeRecord(wp.read(deliveredBodies[0] ?? ""))
        assert.strictEqual(secondPayload["title"], "A known device was forgotten")
        assert.isFalse("waiting" in secondPayload)

        // Incomplete tuple (missing subscriptionRevision) never invokes guarded cleanup while still returning "gone".
        const sendSec = (yield* Notifier).sendSecurityNotice
        assert.isDefined(sendSec)
        if (sendSec !== undefined) {
          const incompleteOutcome = yield* sendSec(
            { _tag: "WebPush", subscription: wp.subscription, sessionHash: session1 },
            renderSecurityEventPayload(at(sampleEvents, 7), vaultOrigin),
          )
          assert.strictEqual(incompleteOutcome, "gone")
          assert.strictEqual(guardedCalls.length, 1)
          assert.deepStrictEqual(
            yield* sql`SELECT CAST(subscription_revision AS TEXT) AS subscription_revision FROM push_subscriptions WHERE endpoint = ${sharedEndpoint}`,
            [{ subscription_revision: "2" }],
          )
        }
      }).pipe(Effect.provide(layer))
    })

    const runStandaloneVersionedSql = Effect.gen(function* () {
      const holdFirst = Deferred.makeUnsafe<void>()
      const releaseFirst = Deferred.makeUnsafe<void>()
      let postCount = 0
      const feedEvents: Array<SecurityEvent> = [at(sampleEvents, 0)]
      const feed = Layer.succeed(
        SecurityEventsFeed,
        SecurityEventsFeed.of({
          read: (afterSeq) =>
            Effect.sync(() =>
              Option.some({
                vault_id: fixtureVaultId,
                enforcement_generation: "1",
                events: feedEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
              }),
            ),
        }),
      )
      const outbound = Layer.succeed(
        OutboundFetch,
        OutboundFetch.of({
          fetch: async (url) => {
            if (url === sharedEndpoint) {
              postCount += 1
              if (postCount === 1) {
                Deferred.doneUnsafe(holdFirst, Effect.void)
                await Effect.runPromise(Deferred.await(releaseFirst))
                return new Response(null, { status: 410 })
              }
              if (postCount === 2) return new Response(null, { status: 201 })
              return new Response(null, { status: 410 })
            }
            return new Response(null, { status: 200 })
          },
        }),
      )
      const layer = Layer.merge(
        appLayer(
          Layer.effect(
            WebConfig,
            WebConfig.make({
              origin: "http://localhost:3000",
              databasePath: ":memory:",
              seamSecret: Redacted.make(brokerSecret),
              vaultUrl: vaultOrigin,
              pushRelayUrl: relayUrl,
            }),
          ),
          { outbound, gates: Layer.succeed(Gates, []) },
        ),
        feed,
      )

      yield* Effect.gen(function* () {
        yield* TestClock.setTime(1_797_206_520_000)
        const sql = yield* SqlClient.SqlClient
        yield* ensureSecurityNoticeTables
        const colRows2 = yield* sql<{ readonly name: string }>`PRAGMA table_info(push_subscriptions)`
        if (!colRows2.some((c) => c.name === "subscription_revision")) {
          yield* sql`ALTER TABLE push_subscriptions ADD COLUMN subscription_revision TEXT NOT NULL DEFAULT '1'`
        }
        const now = yield* Clock.currentTimeMillis
        yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at)
                   VALUES (${session1}, 'pk-1', ${now}, ${now + day})`
        yield* sql`INSERT INTO push_subscriptions
                     (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, subscription_revision)
                   VALUES (${sharedEndpoint}, ${wp.subscription.keys.p256dh}, ${wp.subscription.keys.auth}, ${session1}, 'pk-1', ${now}, ${now}, 1)`

        const firstCycle = yield* Effect.forkChild(runSecurityEventsOnce)
        yield* Deferred.await(holdFirst)
        yield* sql`UPDATE push_subscriptions SET subscription_revision = 2 WHERE endpoint = ${sharedEndpoint}`
        Deferred.doneUnsafe(releaseFirst, Effect.void)
        yield* Fiber.join(firstCycle)

        assert.deepStrictEqual(
          yield* sql`SELECT state FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 0).event_id}`,
          [{ state: "permanent_gone" }],
        )
        assert.deepStrictEqual(
          yield* sql`SELECT CAST(subscription_revision AS TEXT) AS subscription_revision FROM push_subscriptions WHERE endpoint = ${sharedEndpoint}`,
          [{ subscription_revision: "2" }],
        )

        feedEvents.push({ ...at(sampleEvents, 7), event_seq: "2" })
        yield* runSecurityEventsOnce
        assert.deepStrictEqual(
          yield* sql`SELECT state FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 7).event_id}`,
          [{ state: "acked" }],
        )

        // Incomplete tuple on a versioned table refuses to delete; matching revision "2" deletes cleanly.
        const sendSec = (yield* Notifier).sendSecurityNotice
        assert.isDefined(sendSec)
        if (sendSec !== undefined) {
          assert.strictEqual(
            yield* sendSec(
              { _tag: "WebPush", subscription: wp.subscription, sessionHash: session1 },
              renderSecurityEventPayload(at(sampleEvents, 7), vaultOrigin),
            ),
            "gone",
          )
          assert.deepStrictEqual(
            yield* sql`SELECT CAST(subscription_revision AS TEXT) AS subscription_revision FROM push_subscriptions WHERE endpoint = ${sharedEndpoint}`,
            [{ subscription_revision: "2" }],
          )
        }
        feedEvents.push({ ...at(sampleEvents, 8), event_seq: "3" })
        yield* runSecurityEventsOnce
        assert.deepStrictEqual(
          yield* sql`SELECT state FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 8).event_id}`,
          [{ state: "permanent_gone" }],
        )
        assert.deepStrictEqual(yield* sql`SELECT endpoint FROM push_subscriptions WHERE endpoint = ${sharedEndpoint}`, [])
      }).pipe(Effect.provide(layer))
    })

    return runWithSeam.pipe(Effect.andThen(runStandaloneVersionedSql))
  })

  it.effect("delivers C272 everyDevice lock/passkey alerts through lockAlertPoller without waiting or sweep state when the waiting queue is nonempty and ordinary dispatch is fenced", () => {
    const retainedWp = webPushDevice("https://push.invalid/v1/c272-retained-wp")
    const expiredWp = webPushDevice("https://push.invalid/v1/c272-expired-wp")
    const sent: Array<{ readonly url: string; readonly headers: Record<string, string>; readonly body: string }> = []
    const guardedC289Calls: Array<GuardedWebPushGoneTarget> = []
    let wpStatus = 201
    const expectedDelivered = Deferred.makeUnsafe<void>()
    let dbSql: SqlClient.SqlClient | undefined

    const nowMs = Date.parse("2026-12-14T12:00:00Z")
    const change: SecurityChange = {
      id: "AAAAAAAAAAAAAAAAAAAAAA",
      kind: "passkey.remove",
      target_name: "YubiKey",
      signer_name: "iPhone",
      started_at: "2026-12-14T12:00:00Z",
      earliest_finish_at: "2026-12-15T12:00:00Z",
    }
    const vaultSnapshot: VaultState = {
      vault: "unlocked",
      since: "2026-12-14T10:00:00Z",
      window_ends_at: "2026-12-15T10:00:00Z",
      locked_by: null,
      security_changes: [change],
    }

    const outbound = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: async (url, init) => {
          const headers: Record<string, string> = {}
          new Headers(init.headers).forEach((value, key) => {
            headers[key] = value
          })
          const body = init.body instanceof Uint8Array ? Buffer.from(init.body).toString("base64") : String(init.body ?? "")
          sent.push({ url, headers, body })
          if (sent.length >= 3) Deferred.doneUnsafe(expectedDelivered, Effect.void)
          if (url === `${relayUrl}/v1/send`) return Response.json({ status: "sent" }, { status: 200 })
          return new Response(null, { status: url === retainedWp.subscription.endpoint ? wpStatus : 201 })
        },
      }),
    )

    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.succeed<OrdinaryNotifyAuthorityMode>({ _tag: "Fenced", reason: "fenced" }),
        listEligibleOrdinary: () => Effect.succeed([]),
        findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
        recheckBeforeTransmit: () => Effect.succeed("ok"),
        deactivateStaleOrdinary: () => Effect.void,
        removeGoneGuarded: () => Effect.void,
        listSecurityRecipients: (atMs) => {
          const sql = dbSql
          if (sql === undefined) return Effect.succeed([])
          return readSecurityNoticeDevices(sql, atMs, Option.none()).pipe(
            Effect.map((list) =>
              list.flatMap((item): ReadonlyArray<SecurityNoticeDeviceRecipient> =>
                item._tag === "WebPush" && item.sessionHash !== undefined
                  ? [
                      {
                        _tag: "WebPush",
                        subscription: item.subscription,
                        destinationSha256: item.destinationSha256 ?? destinationSha256({ _tag: "WebPush", subscription: item.subscription }),
                        sessionHash: item.sessionHash,
                        subscriptionRevision: item.subscriptionRevision ?? "1",
                      },
                    ]
                  : item._tag === "Apns"
                    ? [item]
                    : [],
              ),
            ),
          )
        },
        removeGoneSecurityWebPush: (target) => Effect.sync(() => void guardedC289Calls.push(target)),
      }),
    )

    const layer = appLayer(
      Layer.effect(
        WebConfig,
        WebConfig.make({
          origin: "http://localhost:3000",
          databasePath: ":memory:",
          seamSecret: Redacted.make(brokerSecret),
          ntfyUrl,
          vaultUrl: vaultOrigin,
          pushRelayUrl: relayUrl,
        }),
      ),
      {
        outbound,
        vaultState: ProxyVaultState.layerFixed(() => Option.some(vaultSnapshot)),
        gates: Layer.succeed(Gates, []),
      },
    ).pipe(Layer.provideMerge(Layer.mergeAll(OrdinaryNotifyPolicy.failClosed, localSeam)))

    return Effect.gen(function* () {
      yield* TestClock.setTime(nowMs)
      const sql = yield* SqlClient.SqlClient
      dbSql = sql
      const app = yield* Effect.promise(newDeviceKey)

      // Seed a nonempty waiting queue so any accidental payloadOf/waitingSummary leak is immediately visible.
      const secretApprovalId = "apr_secret_wait_0001"
      const pendingState = JSON.stringify({ _tag: "Pending", createdAt: nowMs })
      yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
                 VALUES (${secretApprovalId}, 'github', 'agent-1', 'fp_secret', 'octo/hello', '{}', 'req_secret', 'pending', ${pendingState}, ${nowMs + hour}, ${nowMs})`
      const waiting = yield* waitingSummary
      assert.strictEqual(waiting.count, 1)
      assert.deepStrictEqual(waiting.ids, [`approval:${secretApprovalId}`])

      // Seed two C272-retained devices whose passkey was removed within 24 h (even with lock muted)
      // plus one expired device past passkeyGoneAlertsMillis.
      const colRows3 = yield* sql<{ readonly name: string }>`PRAGMA table_info(push_subscriptions)`
      if (!colRows3.some((c) => c.name === "subscription_revision")) {
        yield* sql`ALTER TABLE push_subscriptions ADD COLUMN subscription_revision TEXT NOT NULL DEFAULT '1'`
      }
      const sessRetained = sha256Base64Url("sess-c272-retained")
      const sessExpired = sha256Base64Url("sess-c272-expired")
      yield* sql`INSERT INTO push_subscriptions
                   (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, muted, passkey_gone_at, subscription_revision)
                 VALUES (${retainedWp.subscription.endpoint}, ${retainedWp.subscription.keys.p256dh}, ${retainedWp.subscription.keys.auth},
                         ${sessRetained}, 'pk-removed', ${nowMs - day}, ${nowMs - hour}, '["lock"]', ${nowMs - hour}, 4)`
      yield* sql`INSERT INTO push_subscriptions
                   (device_key, relay_token, relay_expires_at, session_hash, passkey_id, created_at, seen_at, muted, passkey_gone_at)
                 VALUES (${app.deviceKey}, ${relayToken(9)}, ${farExpiry},
                         ${sessRetained}, 'pk-removed', ${nowMs - day}, ${nowMs - hour}, '["lock"]', ${nowMs - hour})`
      yield* sql`INSERT INTO push_subscriptions
                   (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, muted, passkey_gone_at)
                 VALUES (${expiredWp.subscription.endpoint}, ${expiredWp.subscription.keys.p256dh}, ${expiredWp.subscription.keys.auth},
                         ${sessExpired}, 'pk-removed', ${nowMs - 2 * day}, ${nowMs - hour}, '[]', ${nowMs - passkeyGoneAlertsMillis - 1})`

      // Run the real existing lockAlertPoller caller.
      yield* Layer.build(lockAlertPoller)
      yield* TestClock.adjust(0)
      yield* Deferred.await(expectedDelivered)
      yield* Effect.yieldNow

      const wpPushes = sent.filter((r) => r.url === retainedWp.subscription.endpoint)
      const expiredPushes = sent.filter((r) => r.url === expiredWp.subscription.endpoint)
      const apnsPushes = sent.filter((r) => r.url === `${relayUrl}/v1/send`)
      const ntfyPushes = sent.filter((r) => r.url === ntfyUrl)

      assert.strictEqual(wpPushes.length, 1)
      assert.strictEqual(apnsPushes.length, 1)
      assert.strictEqual(expiredPushes.length, 0)
      assert.deepStrictEqual(
        yield* sql`SELECT endpoint FROM push_subscriptions WHERE endpoint = ${expiredWp.subscription.endpoint}`,
        [],
      )
      assert.strictEqual(ntfyPushes.length, 1)

      const expectedUrl = new URL(vaultOrigin).origin
      const expectedPayload = {
        title: "iPhone started removing passkey YubiKey",
        body: "It can finish after 2026-12-15 12:00 UTC. Not you? Cancel it on the vault page.",
        url: expectedUrl,
        waits: [],
      }

      const wpDecoded = decodeRecord(retainedWp.read(wpPushes[0]?.body ?? ""))
      assert.deepStrictEqual(wpDecoded, expectedPayload)
      assert.isFalse("waiting" in wpDecoded)
      assert.notInclude(JSON.stringify(wpDecoded), secretApprovalId)

      const apnsSend = Schema.decodeUnknownSync(Schema.fromJsonString(RelaySend))(apnsPushes[0]?.body ?? "")
      assert.strictEqual(apnsSend.level, "active")
      const apnsDecoded = decodeRecord(JSON.parse(yield* Effect.promise(() => openNotice(app.pair, apnsSend.notice))))
      assert.deepStrictEqual(apnsDecoded, expectedPayload)
      assert.isFalse("waiting" in apnsDecoded)
      assert.notInclude(JSON.stringify(apnsDecoded), secretApprovalId)

      assert.strictEqual(ntfyPushes[0]?.headers["title"], "A security change is waiting on your vault")
      assert.notInclude(ntfyPushes[0]?.body ?? "", "YubiKey")
      assert.notInclude(ntfyPushes[0]?.body ?? "", "iPhone")
      assert.notInclude(ntfyPushes[0]?.body ?? "", secretApprovalId)

      // Ordinary notices and non-everyDevice lock alerts remain blocked while fenced.
      const countBefore = sent.length
      const notifier = yield* Notifier
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Approval waiting", url: "http://localhost:3000/approvals/apr_1" })
      yield* notifier.notify({ kind: "lock", title: "The vault locked", body: "Locked.", url: expectedUrl, waits: ["vault:locked@x"] })
      assert.strictEqual(sent.length, countBefore)

      // C289 everyDevice Web Push 410 routes through guarded removeGoneSecurityWebPush with the exact captured revision.
      wpStatus = 410
      yield* notifier.notify({ kind: "lock", title: "A passkey change ended", body: "Ended.", url: expectedUrl, everyDevice: true })
      assert.deepStrictEqual(guardedC289Calls, [
        {
          subscription: retainedWp.subscription,
          destinationSha256: destinationSha256({ _tag: "WebPush", subscription: retainedWp.subscription }),
          sessionHash: sessRetained,
          subscriptionRevision: "4",
        },
      ])
    }).pipe(Effect.provide(layer))
  })

  it.effect("persists each security notice recipient outcome immediately while sibling sends remain held, and retries unpersisted outcomes after restart", () => {
    const wpA = webPushDevice("https://push.invalid/v1/per-recipient-a")
    const wpB = webPushDevice("https://push.invalid/v1/per-recipient-b")
    const wpC = webPushDevice("https://push.invalid/v1/per-recipient-c")
    const keyA = securityRecipientKey({ _tag: "WebPush", subscription: wpA.subscription })
    const keyB = securityRecipientKey({ _tag: "WebPush", subscription: wpB.subscription })
    const keyC = securityRecipientKey({ _tag: "WebPush", subscription: wpC.subscription })

    const bStarted = Deferred.makeUnsafe<void>()
    const bRelease = Deferred.makeUnsafe<void>()
    let holdB = true
    const counts = { a: 0, b: 0, c: 0 }

    const outbound = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: async (url) => {
          if (url === wpA.subscription.endpoint) {
            counts.a += 1
            return new Response(null, { status: 201 })
          }
          if (url === wpB.subscription.endpoint) {
            counts.b += 1
            if (holdB) {
              Deferred.doneUnsafe(bStarted, Effect.void)
              await Effect.runPromise(Deferred.await(bRelease))
            }
            return new Response(null, { status: 201 })
          }
          if (url === wpC.subscription.endpoint) {
            counts.c += 1
            return new Response(null, { status: 201 })
          }
          return new Response(null, { status: 200 })
        },
      }),
    )

    const feedEvents: Array<SecurityEvent> = [at(sampleEvents, 0)]
    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) =>
          Effect.sync(() =>
            Option.some({
              vault_id: fixtureVaultId,
              enforcement_generation: "1",
              events: feedEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
            }),
          ),
      }),
    )

    const layer = Layer.merge(
      appLayer(
        Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: "http://localhost:3000",
            databasePath: ":memory:",
            seamSecret: Redacted.make(brokerSecret),
            vaultUrl: vaultOrigin,
            pushRelayUrl: relayUrl,
          }),
        ),
        { outbound, gates: Layer.succeed(Gates, []) },
      ),
      feed,
    )

    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const sess = sha256Base64Url("sess-per-recipient")
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at)
                 VALUES (${sess}, 'pk-1', ${now}, ${now + day})`
      for (const dev of [wpA, wpB, wpC]) {
        yield* sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at)
                   VALUES (${dev.subscription.endpoint}, ${dev.subscription.keys.p256dh}, ${dev.subscription.keys.auth}, ${sess}, 'pk-1', ${now}, ${now})`
      }

      // Simulate a write failure specifically when persisting recipient C's outcome so C stays `delivering`
      // without binding parameters inside CREATE TRIGGER (SQLite forbids variables in triggers).
      yield* sql`CREATE TABLE test_fail_persist (recipient_key TEXT PRIMARY KEY) STRICT`
      yield* sql`INSERT INTO test_fail_persist (recipient_key) VALUES (${keyC})`
      yield* sql`CREATE TRIGGER fail_c_persist BEFORE UPDATE ON security_notice_deliveries
                 WHEN NEW.state = 'acked' AND EXISTS (SELECT 1 FROM test_fail_persist WHERE recipient_key = NEW.recipient_key)
                 BEGIN SELECT RAISE(ABORT, 'simulated persistence failure'); END`

      const cycleFiber = yield* Effect.forkChild(runSecurityEventsOnce)
      yield* Deferred.await(bStarted)

      // Poll briefly for A's independent write to commit and C's failed persistence attempt to queue while B is STILL held in flight.
      for (let i = 0; i < 40; i++) {
        yield* Effect.yieldNow
        const rows = yield* sql<{ readonly state: string }>`SELECT state FROM security_notice_deliveries
                                                            WHERE event_id = ${at(sampleEvents, 0).event_id} AND recipient_key = ${keyA}`
        if (rows[0]?.state === "acked" && counts.c === 1) break
      }

      const midStates = yield* sql<{ readonly recipient_key: string; readonly state: string }>`
        SELECT recipient_key, state FROM security_notice_deliveries
        WHERE event_id = ${at(sampleEvents, 0).event_id} ORDER BY recipient_key`
      const byKey = new Map(midStates.map((r) => [r.recipient_key, r.state]))
      // A is ALREADY durably acked while B is still held and C failed to persist!
      assert.strictEqual(byKey.get(keyA), "acked")
      assert.strictEqual(byKey.get(keyB), "delivering")
      assert.strictEqual(byKey.get(keyC), "delivering")

      // DB outage clears WITHOUT restarting Gate (no recoverStuckSecurityDeliveries) while B is STILL held:
      // running poller recovers C's unpersisted ack without resetting held B or replaying durable A!
      yield* sql`DELETE FROM test_fail_persist`
      yield* sql`DROP TRIGGER fail_c_persist`
      yield* runSecurityEventsOnce
      const afterOnlineRecover = yield* sql<{ readonly recipient_key: string; readonly state: string }>`
        SELECT recipient_key, state FROM security_notice_deliveries
        WHERE event_id = ${at(sampleEvents, 0).event_id}`
      const onlineByKey = new Map(afterOnlineRecover.map((r) => [r.recipient_key, r.state]))
      assert.strictEqual(onlineByKey.get(keyA), "acked")
      assert.strictEqual(onlineByKey.get(keyB), "delivering")
      assert.strictEqual(onlineByKey.get(keyC), "acked")
      assert.strictEqual(counts.a, 1)
      assert.strictEqual(counts.c, 1)

      // Simulate crash/restart while B is still held (interrupt cycle and run startup recovery):
      // ONLY B resets to pending; already-acked A and C stay acked with zero replay.
      yield* Fiber.interrupt(cycleFiber)
      Deferred.doneUnsafe(bRelease, Effect.void)
      yield* recoverStuckSecurityDeliveries

      const afterRecover = yield* sql<{ readonly recipient_key: string; readonly state: string }>`
        SELECT recipient_key, state FROM security_notice_deliveries
        WHERE event_id = ${at(sampleEvents, 0).event_id}`
      const recoveredByKey = new Map(afterRecover.map((r) => [r.recipient_key, r.state]))
      assert.strictEqual(recoveredByKey.get(keyA), "acked")
      assert.strictEqual(recoveredByKey.get(keyB), "pending")
      assert.strictEqual(recoveredByKey.get(keyC), "acked")

      // Next cycle retries ONLY B — zero replay to already-acked A or C!
      holdB = false
      yield* runSecurityEventsOnce
      assert.strictEqual(counts.a, 1)
      assert.strictEqual(counts.b, 2)
      assert.strictEqual(counts.c, 1)
      const finalStates = yield* sql<{ readonly state: string }>`
        SELECT DISTINCT state FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 0).event_id}`
      assert.deepStrictEqual(finalStates, [{ state: "acked" }])
    }).pipe(Effect.provide(layer))
  })

  it.effect("leaves notified_at unset on authority refusal so startNotices catches up once authority returns", () => {
    const wp = webPushDevice("https://push.invalid/v1/start-catchup")
    let mode: OrdinaryNotifyAuthorityMode = { _tag: "Fenced", reason: "authority_unavailable" }
    let proxyHealthy = true
    const sentUrls: Array<string> = []

    const bound: BoundOrdinaryRecipient = {
      subscriptionId: "sub-catchup-1",
      subscriptionRevision: "1",
      destinationSha256: destinationSha256({ _tag: "WebPush", subscription: wp.subscription }),
      deviceId: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
      passkeyId: "cGstcHJpbWFyeS0wMDAwMQ",
      sessionBindingId: "Z2JpbmQta25vd24tMDAwMQ",
      sessionHash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
      deviceRevocationVersion: "1",
      globalSignoutEpoch: "1",
      device: { _tag: "WebPush", subscription: wp.subscription },
    }

    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.sync(() => mode),
        listEligibleOrdinary: () => Effect.succeed([bound]),
        findEligibleOrdinaryByDevice: () => Effect.succeed(Option.some(bound)),
        recheckBeforeTransmit: () => Effect.succeed("ok"),
        deactivateStaleOrdinary: () => Effect.void,
        removeGoneGuarded: () => Effect.void,
        listSecurityRecipients: () => Effect.succeed([]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )

    const proxySeam = Layer.succeed(
      OrdinaryNotifyProxySeam,
      OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (req) =>
          Effect.gen(function* () {
            if (!proxyHealthy) return Option.none<SignedOrdinaryDispatchAllow>()
            const nowS = Math.floor((yield* Clock.currentTimeMillis) / 1000)
            const allowPayload: OrdinaryDispatchAllowPayload = {
              authorized_recipients: req.recipients.map((r) => ({ ...r })),
              dispatch_batch_id: req.dispatch_batch_id,
              enforcement_generation: req.enforcement_generation,
              expires_at_s: String(nowS + 15),
              fence_seq: "10",
              global_signout_epoch: "1",
              issued_at_s: String(nowS),
              notification_id: req.notification_id,
              payload_sha256: req.payload_sha256,
              purpose: "ordinary.notify.dispatch",
              rejected_recipients: [],
              v: 1,
              vault_id: req.vault_id,
            }
            return Option.some<SignedOrdinaryDispatchAllow>({
              ...allowPayload,
              mac: signOrdinaryDispatchAllow(allowPayload, brokerSecret),
            })
          }),
      }),
    )

    const layer = appLayer(
      Layer.effect(
        WebConfig,
        WebConfig.make({
          origin: "http://localhost:3000",
          databasePath: ":memory:",
          seamSecret: Redacted.make(brokerSecret),
          vaultUrl: vaultOrigin,
        }),
      ),
      {
        outbound: Layer.succeed(
          OutboundFetch,
          OutboundFetch.of({
            fetch: async (url) => {
              sentUrls.push(url)
              return new Response(null, { status: 201 })
            },
          }),
        ),
        gates: Layer.succeed(Gates, []),
      },
    ).pipe(Layer.provideMerge(Layer.mergeAll(OrdinaryNotifyPolicy.failClosed, localSeam, proxySeam)))

    return Effect.gen(function* () {
      yield* TestClock.setTime(1_797_206_520_000)
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const approvalId = "apr_catchup_001"
      yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
                 VALUES (${approvalId}, 'github', 'laptop', 'fp_catchup', 'octo/hello', '{}', 'req_catchup', 'pending',
                         ${JSON.stringify({ _tag: "Pending", createdAt: now })}, ${now + hour}, ${now})`

      const notifier = yield* Notifier
      // 1. Local authority unavailable: notice refused and notified_at remains NULL.
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "waiting",
        url: `http://localhost:3000/approvals/${approvalId}`,
        waits: [`approval:${approvalId}`],
      })
      assert.deepStrictEqual(sentUrls, [])
      assert.deepStrictEqual(yield* sql`SELECT notified_at FROM approvals WHERE id = ${approvalId}`, [{ notified_at: null }])

      // 2. Proxy ordinary-notify unavailable in Enforced mode: notice refused and notified_at remains NULL.
      mode = { _tag: "Enforced", vaultId: fixtureVaultId, enforcementGeneration: "1" }
      proxyHealthy = false
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: "waiting",
        url: `http://localhost:3000/approvals/${approvalId}`,
        waits: [`approval:${approvalId}`],
      })
      assert.deepStrictEqual(sentUrls, [])
      assert.deepStrictEqual(yield* sql`SELECT notified_at FROM approvals WHERE id = ${approvalId}`, [{ notified_at: null }])

      // 3. Authority returns: startNotices delivers catch-up notice and marks notified_at; second run dedupes.
      proxyHealthy = true
      yield* startNotices
      assert.deepStrictEqual(sentUrls, [wp.subscription.endpoint])
      const marked = yield* sql<{ readonly notified_at: number | null }>`SELECT notified_at FROM approvals WHERE id = ${approvalId}`
      assert.isNumber(marked[0]?.notified_at)

      yield* startNotices
      assert.deepStrictEqual(sentUrls, [wp.subscription.endpoint])
    }).pipe(Effect.provide(layer))
  })

  it.effect("decodes OrdinaryDispatchAllow.mac through OrdinaryNotifyProxySeam.layer, rejects mac_b32, and enforces strict 9-field security events without fence_seq", () => {
    const fixtureSeamSecret = "scro-fixture-seam-secret-do-not-use-in-prod-0001"
    const wp = webPushDevice("https://push.invalid/v1/typed-seam-wp")
    const deliveredUrls: Array<string> = []
    const deactivated: Array<{ readonly subscriptionId: string; readonly sessionHash: string; readonly subscriptionRevision: string }> = []
    let emitWrongMacField = false

    const frozenPayload: OrdinaryDispatchAllowPayload = {
      authorized_recipients: [
        {
          destination_sha256: "46b2068d63a33a9ced1489b23c0b43f0aa5e78a34b5dbc4a589adb3ea45a257e",
          device_id: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
          device_revocation_version: "1",
          passkey_id: "cGstcHJpbWFyeS0wMDAwMQ",
          session_binding_id: "Z2JpbmQta25vd24tMDAwMQ",
          session_hash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
          subscription_id: "c3ViLWJyb3dzZXItY3VyMQ",
          subscription_revision: "2",
        },
      ],
      dispatch_batch_id: "ZGlzcC1iYXRjaC0wMDAwMQ",
      enforcement_generation: "1",
      expires_at_s: "1797206535",
      fence_seq: "10",
      global_signout_epoch: "1",
      issued_at_s: "1797206520",
      notification_id: "ntf_FixtureApproval1",
      payload_sha256: "e5ab5701c89b59088f6af3427c43ae15c95d28201e756bda97e6dd7fc519498d",
      purpose: "ordinary.notify.dispatch",
      rejected_recipients: [
        { reason: "signout_epoch_stale", subscription_id: "c3ViLWJyb3dzZXItb2xkMg" },
        { reason: "session_ended", subscription_id: "c3ViLWJyb3dzZXItcmVwMw" },
      ],
      v: 1,
      vault_id: fixtureVaultId,
    }
    const frozenMac = "yEXl76H_O7MbW0yFsEgeppFMPLDa5WsUbezxLkX5ZjU"
    let returnFrozenNext = false
    let securityFeedBody = JSON.stringify({
      vault_id: fixtureVaultId,
      enforcement_generation: "1",
      events: [at(sampleEvents, 0)],
    })

    const activeRecipient: BoundOrdinaryRecipient = {
      subscriptionId: "c3ViLWJyb3dzZXItY3VyMQ",
      subscriptionRevision: "2",
      destinationSha256: destinationSha256({ _tag: "WebPush", subscription: wp.subscription }),
      deviceId: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
      passkeyId: "cGstcHJpbWFyeS0wMDAwMQ",
      sessionBindingId: "Z2JpbmQta25vd24tMDAwMQ",
      sessionHash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
      deviceRevocationVersion: "1",
      globalSignoutEpoch: "1",
      device: { _tag: "WebPush", subscription: wp.subscription },
    }
    const rejectedRecipient: BoundOrdinaryRecipient = {
      ...activeRecipient,
      subscriptionId: "c3ViLWJyb3dzZXItb2xkMg",
      subscriptionRevision: "1",
    }

    const outbound = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: async (url, init) => {
          if (url.endsWith("/v1/devices/check-ordinary-notify")) {
            if (returnFrozenNext) {
              return Response.json(
                emitWrongMacField ? { ...frozenPayload, mac_b32: frozenMac } : { ...frozenPayload, mac: frozenMac },
                { status: 200 },
              )
            }
            const reqRecord = decodeRecord(JSON.parse(String(init.body ?? "{}")))
            const reqPayload: OrdinaryDispatchAllowPayload = {
              authorized_recipients: [
                {
                  destination_sha256: activeRecipient.destinationSha256,
                  device_id: activeRecipient.deviceId,
                  device_revocation_version: activeRecipient.deviceRevocationVersion,
                  passkey_id: activeRecipient.passkeyId,
                  session_binding_id: activeRecipient.sessionBindingId,
                  session_hash: activeRecipient.sessionHash,
                  subscription_id: activeRecipient.subscriptionId,
                  subscription_revision: activeRecipient.subscriptionRevision,
                },
              ],
              dispatch_batch_id: String(reqRecord["dispatch_batch_id"] ?? ""),
              enforcement_generation: String(reqRecord["enforcement_generation"] ?? "1"),
              expires_at_s: "1797206535",
              fence_seq: "10",
              global_signout_epoch: "1",
              issued_at_s: "1797206520",
              notification_id: String(reqRecord["notification_id"] ?? ""),
              payload_sha256: String(reqRecord["payload_sha256"] ?? ""),
              purpose: "ordinary.notify.dispatch",
              rejected_recipients: [{ reason: "signout_epoch_stale", subscription_id: rejectedRecipient.subscriptionId }],
              v: 1,
              vault_id: fixtureVaultId,
            }
            const mac = signOrdinaryDispatchAllow(reqPayload, fixtureSeamSecret)
            return Response.json(
              emitWrongMacField ? { ...reqPayload, mac_b32: mac } : { ...reqPayload, mac },
              { status: 200 },
            )
          }
          if (url.includes("/v1/security-events")) {
            return new Response(securityFeedBody, { status: 200, headers: { "content-type": "application/json" } })
          }
          deliveredUrls.push(url)
          return new Response(null, { status: 201 })
        },
      }),
    )

    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.succeed({ _tag: "Enforced", vaultId: fixtureVaultId, enforcementGeneration: "1" }),
        listEligibleOrdinary: () => Effect.succeed([activeRecipient, rejectedRecipient]),
        findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
        recheckBeforeTransmit: () => Effect.succeed("ok"),
        deactivateStaleOrdinary: (t) => Effect.sync(() => void deactivated.push(t)),
        removeGoneGuarded: () => Effect.void,
        listSecurityRecipients: () => Effect.succeed([]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )

    const configLayer = Layer.effect(
      WebConfig,
      WebConfig.make({
        origin: "http://localhost:3000",
        databasePath: ":memory:",
        brokerFetchUrl: "http://127.0.0.1:19090",
        seamSecret: Redacted.make(fixtureSeamSecret),
        vaultUrl: vaultOrigin,
      }),
    )

    const proxyLive = OrdinaryNotifyProxySeam.layer.pipe(Layer.provide(Layer.merge(configLayer, outbound)))
    const feedLive = SecurityEventsFeed.layer.pipe(Layer.provide(Layer.merge(configLayer, outbound)))
    const layer = appLayer(configLayer, { outbound, gates: Layer.succeed(Gates, []) }).pipe(
      Layer.provideMerge(Layer.mergeAll(OrdinaryNotifyPolicy.failClosed, localSeam, proxyLive, feedLive)),
    )

    return Effect.gen(function* () {
      yield* TestClock.setTime(1_797_206_525_000)
      const proxy = yield* OrdinaryNotifyProxySeam

      // 1. Exact frozen v12 signed permit with `mac` decodes & verifies through OrdinaryNotifyProxySeam.layer; `mac_b32` fails closed.
      returnFrozenNext = true
      emitWrongMacField = false
      const dummyReq: OrdinaryNotifyCheckRequest = {
        vault_id: fixtureVaultId,
        dispatch_batch_id: frozenPayload.dispatch_batch_id,
        enforcement_generation: "1",
        notification_id: frozenPayload.notification_id,
        payload_sha256: frozenPayload.payload_sha256,
        recipients: [],
      }
      const decodedFrozen = yield* proxy.checkOrdinaryNotify(dummyReq)
      assert.isTrue(Option.isSome(decodedFrozen))
      if (Option.isSome(decodedFrozen)) {
        assert.strictEqual(decodedFrozen.value.mac, frozenMac)
        assert.deepStrictEqual(
          verifyOrdinaryDispatchAllow(
            decodedFrozen.value,
            {
              vaultId: fixtureVaultId,
              enforcementGeneration: "1",
              dispatchBatchId: frozenPayload.dispatch_batch_id,
              notificationId: frozenPayload.notification_id,
              payloadSha256: frozenPayload.payload_sha256,
            },
            fixtureSeamSecret,
            1_797_206_525_000,
          ),
          { ok: true },
        )
      }

      emitWrongMacField = true
      assert.isTrue(Option.isNone(yield* proxy.checkOrdinaryNotify(dummyReq)))

      // 2. End-to-end through Notifier.notify + real OrdinaryNotifyProxySeam.layer -> inert transport.
      returnFrozenNext = false
      emitWrongMacField = true
      const notifier = yield* Notifier
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Rejected wrong field", url: "http://localhost:3000/approvals/apr_1" })
      assert.deepStrictEqual(deliveredUrls, [])

      emitWrongMacField = false
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Authorized mac", url: "http://localhost:3000/approvals/apr_2" })
      assert.deepStrictEqual(deliveredUrls, [wp.subscription.endpoint])
      assert.deepStrictEqual(deactivated, [
        {
          subscriptionId: rejectedRecipient.subscriptionId,
          sessionHash: rejectedRecipient.sessionHash,
          subscriptionRevision: rejectedRecipient.subscriptionRevision,
        },
      ])

      // 3. SecurityEventsFeed.layer accepts the 9-field public event shape and rejects internal `fence_seq`.
      const feed = yield* SecurityEventsFeed
      assert.isTrue(Option.isSome(yield* feed.read("0", 10)))
      securityFeedBody = JSON.stringify({
        vault_id: fixtureVaultId,
        enforcement_generation: "1",
        events: [{ ...at(sampleEvents, 0), fence_seq: "10" }],
      })
      assert.isTrue(Option.isNone(yield* feed.read("0", 10)))
    }).pipe(Effect.provide(layer))
  })

  it.effect("enforced ordinary APNs uses guarded removeGoneGuarded, enforces permit global_signout_epoch match, and rechecks relayExpiresAt after held sealing", () => {
    let sealStarted = Deferred.makeUnsafe<void>()
    let releaseSeal = Deferred.makeUnsafe<void>()
    let holdSeal = false
    let permitEpoch = "1"
    let relayStatus = 200
    let relayBody: Record<string, unknown> = { status: "sent" }
    const sentUrls: Array<string> = []
    const guardedGone: Array<string> = []
    let apnsCandidate: BoundOrdinaryRecipient | undefined

    const sealer = Layer.succeed(
      NoticeSealer,
      NoticeSealer.of({
        seal: (deviceKey, json) =>
          Effect.gen(function* () {
            const sealed = yield* Effect.tryPromise(() => sealNotice(deviceKey, json))
            if (holdSeal) {
              Deferred.doneUnsafe(sealStarted, Effect.void)
              yield* Deferred.await(releaseSeal)
            }
            return sealed
          }),
      }),
    )

    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.succeed({ _tag: "Enforced", vaultId: fixtureVaultId, enforcementGeneration: "1" }),
        listEligibleOrdinary: () => Effect.sync(() => (apnsCandidate === undefined ? [] : [apnsCandidate])),
        findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
        recheckBeforeTransmit: () => Effect.succeed("ok"),
        deactivateStaleOrdinary: () => Effect.void,
        removeGoneGuarded: (recipient) => Effect.sync(() => void guardedGone.push(recipient.subscriptionId)),
        listSecurityRecipients: () => Effect.succeed([]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )

    const proxySeam = Layer.succeed(
      OrdinaryNotifyProxySeam,
      OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (req) =>
          Effect.gen(function* () {
            const nowS = Math.floor((yield* Clock.currentTimeMillis) / 1000)
            const allowPayload: OrdinaryDispatchAllowPayload = {
              authorized_recipients: req.recipients.map((r) => ({ ...r })),
              dispatch_batch_id: req.dispatch_batch_id,
              enforcement_generation: req.enforcement_generation,
              expires_at_s: String(nowS + 15),
              fence_seq: "10",
              global_signout_epoch: permitEpoch,
              issued_at_s: String(nowS),
              notification_id: req.notification_id,
              payload_sha256: req.payload_sha256,
              purpose: "ordinary.notify.dispatch",
              rejected_recipients: [],
              v: 1,
              vault_id: req.vault_id,
            }
            return Option.some<SignedOrdinaryDispatchAllow>({
              ...allowPayload,
              mac: signOrdinaryDispatchAllow(allowPayload, brokerSecret),
            })
          }),
      }),
    )

    const layer = appLayer(
      Layer.effect(
        WebConfig,
        WebConfig.make({
          origin: "http://localhost:3000",
          databasePath: ":memory:",
          seamSecret: Redacted.make(brokerSecret),
          vaultUrl: vaultOrigin,
          pushRelayUrl: relayUrl,
        }),
      ),
      {
        outbound: Layer.succeed(
          OutboundFetch,
          OutboundFetch.of({
            fetch: async (url) => {
              sentUrls.push(url)
              return Response.json(relayBody, { status: relayStatus })
            },
          }),
        ),
        gates: Layer.succeed(Gates, []),
      },
    ).pipe(Layer.provideMerge(Layer.mergeAll(OrdinaryNotifyPolicy.failClosed, localSeam, proxySeam, sealer)))

    return Effect.gen(function* () {
      const startMs = 1_797_206_520_000
      yield* TestClock.setTime(startMs)
      const sql = yield* SqlClient.SqlClient
      const app = yield* Effect.promise(newDeviceKey)
      const token = relayToken(11)
      const shortExpiryS = Math.floor(startMs / 1000) + 5

      // Seed APNs row directly in SQLite so we prove legacy subscriptions.remove is NOT called on enforced unregistered.
      const sess = sha256Base64Url("sess-apns-enforced")
      yield* sql`INSERT INTO push_subscriptions (device_key, relay_token, relay_expires_at, session_hash, passkey_id, created_at, seen_at)
                 VALUES (${app.deviceKey}, ${token}, ${shortExpiryS}, ${sess}, 'pk-1', ${startMs}, ${startMs})`

      apnsCandidate = {
        subscriptionId: "sub-apns-enforced",
        subscriptionRevision: "2",
        destinationSha256: destinationSha256({
          _tag: "Apns",
          device: { deviceKey: app.deviceKey, relayToken: token, relayExpiresAt: shortExpiryS },
        }),
        deviceId: "pyltgrZsVAx5gouZ3LnbGX8Gs5NpUQwsevhxYQWptnc",
        passkeyId: "cGstaW9zLWFwcC0wMDAwMw",
        sessionBindingId: "Z2JpbmQtaW9zLTAwMDAwMw",
        sessionHash: sess,
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        device: {
          _tag: "Apns",
          device: { deviceKey: app.deviceKey, relayToken: token, relayExpiresAt: shortExpiryS },
        },
      }

      const notifier = yield* Notifier

      // 1. Permit global_signout_epoch ("2") disagrees with recipient tuple ("1") -> zero /v1/send.
      permitEpoch = "2"
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Epoch mismatch", url: "http://localhost:3000/approvals/apr_e" })
      assert.deepStrictEqual(sentUrls, [])

      // 2. Enforced APNs 410 unregistered calls localSeam.removeGoneGuarded (NOT legacy PushSubscriptions.remove).
      permitEpoch = "1"
      relayStatus = 410
      relayBody = { error: "unregistered" }
      yield* notifier.notify({ kind: "approval", title: "scro", body: "Unregistered APNs", url: "http://localhost:3000/approvals/apr_u" })
      assert.deepStrictEqual(sentUrls, [`${relayUrl}/v1/send`])
      assert.deepStrictEqual(guardedGone, ["sub-apns-enforced"])
      assert.strictEqual(
        (yield* sql`SELECT device_key FROM push_subscriptions WHERE device_key = ${app.deviceKey}`).length,
        1,
      )

      // 3. Held HPKE seal crosses relayExpiresAt (+6 s > +5 s) while batch permit (+15 s) is still valid -> zero /v1/send.
      relayStatus = 200
      relayBody = { status: "sent" }
      holdSeal = true
      sealStarted = Deferred.makeUnsafe<void>()
      releaseSeal = Deferred.makeUnsafe<void>()
      const sentBefore = sentUrls.length
      const heldFiber = yield* Effect.forkChild(
        notifier.notify({ kind: "approval", title: "scro", body: "Relay expired mid-seal", url: "http://localhost:3000/approvals/apr_r" }),
      )
      yield* Deferred.await(sealStarted)
      yield* TestClock.adjust(6_000)
      Deferred.doneUnsafe(releaseSeal, Effect.void)
      yield* Fiber.join(heldFiber)
      assert.strictEqual(sentUrls.length, sentBefore)
    }).pipe(Effect.provide(layer))
  })

  it.effect("requires pinned config.vault.origin before emitting security-event review links and keeps cursor retryable", () => {
    const wp = webPushDevice("https://push.invalid/v1/require-vault-origin")
    const deliveredBodies: Array<string> = []
    let feedReads = 0
    const feedEvents: Array<SecurityEvent> = [at(sampleEvents, 0)]

    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) =>
          Effect.sync(() => {
            feedReads += 1
            return Option.some({
              vault_id: fixtureVaultId,
              enforcement_generation: "1",
              events: feedEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
            })
          }),
      }),
    )

    const outbound = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: async (url, init) => {
          if (url === wp.subscription.endpoint) {
            const body = init.body instanceof Uint8Array ? Buffer.from(init.body).toString("base64") : String(init.body ?? "")
            deliveredBodies.push(body)
            return new Response(null, { status: 201 })
          }
          return new Response(null, { status: 200 })
        },
      }),
    )

    const unpinnedConfig = Layer.effect(
      WebConfig,
      WebConfig.make({
        origin: "https://gate.example",
        databasePath: ":memory:",
        seamSecret: Redacted.make(brokerSecret),
      }),
    )

    const layer = Layer.merge(
      appLayer(unpinnedConfig, { outbound, gates: Layer.succeed(Gates, []) }),
      feed,
    )

    return Effect.gen(function* () {
      yield* ensureSecurityNoticeTables
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const sess = sha256Base64Url("sess-unpinned-vault")
      yield* sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at)
                 VALUES (${wp.subscription.endpoint}, ${wp.subscription.keys.p256dh}, ${wp.subscription.keys.auth}, ${sess}, 'pk-1', ${now}, ${now})`

      // Without pinned config.vault.origin: skips ingestion, emits zero Gate-origin links, and keeps cursor unset/retryable.
      yield* runSecurityEventsOnce
      assert.strictEqual(feedReads, 0)
      assert.strictEqual(deliveredBodies.length, 0)
      assert.deepStrictEqual(yield* sql`SELECT last_event_seq FROM security_notice_cursor`, [])
      assert.deepStrictEqual(yield* sql`SELECT event_id FROM security_notice_deliveries`, [])

      // Once pinned config.vault.origin is available on the same database, the retryable cursor delivers on the pinned Vault origin.
      const pinnedConfig = yield* WebConfig.make({
        origin: "https://gate.example",
        databasePath: ":memory:",
        seamSecret: Redacted.make(brokerSecret),
        vaultUrl: vaultOrigin,
      })
      yield* runSecurityEventsOnce.pipe(Effect.provideService(WebConfig, pinnedConfig))
      assert.strictEqual(feedReads, 1)
      assert.strictEqual(deliveredBodies.length, 1)
      assert.deepStrictEqual(yield* sql`SELECT last_event_seq FROM security_notice_cursor`, [{ last_event_seq: "1" }])
      const payload = decodeRecord(wp.read(deliveredBodies[0] ?? ""))
      assert.isTrue(String(payload["url"]).startsWith(`${new URL(vaultOrigin).origin}/#device-review=`))
      assert.notInclude(String(payload["url"]), "gate.example")

      // Queued retries whose stored review URL does not match the current pinned Vault origin (or non-review path)
      // are refused BEFORE provider handoff; matching pinned review URLs still deliver.
      const rKey = securityRecipientKey({ _tag: "WebPush", subscription: wp.subscription })
      const badOriginPayload = JSON.stringify({
        title: "New device sign-in waiting",
        body: "Started 2026-12-14 00:00 UTC.",
        url: "https://old-vault.example/#device-review=YXR0ZW1wdC1icm93c2VyMQ",
        tag: "scro-sec:evt-bad-origin",
        waits: [],
      })
      const badPathPayload = JSON.stringify({
        title: "New device sign-in waiting",
        body: "Started 2026-12-14 00:00 UTC.",
        url: `${new URL(vaultOrigin).origin}/admin/settings`,
        tag: "scro-sec:evt-bad-path",
        waits: [],
      })
      const goodQueuedPayload = JSON.stringify({
        title: "A known device was forgotten",
        body: "Forgotten at 2026-12-14 00:00 UTC.",
        url: `${new URL(vaultOrigin).origin}/#devices`,
        tag: "scro-sec:evt-good-queued",
        waits: [],
      })
      yield* sql`INSERT INTO security_notice_deliveries
                   (event_id, recipient_key, channel, state, attempts, next_retry_at_ms, last_error_code, acked_at_ms, created_at_ms, payload_json)
                 VALUES
                   ('evt_bad_origin', ${rKey}, 'webpush', 'retry_wait', 1, ${now}, 'retryable_error', NULL, ${now}, ${badOriginPayload}),
                   ('evt_bad_path', ${rKey}, 'webpush', 'retry_wait', 1, ${now}, 'retryable_error', NULL, ${now}, ${badPathPayload}),
                   ('evt_good_queued', ${rKey}, 'webpush', 'retry_wait', 1, ${now}, 'retryable_error', NULL, ${now}, ${goodQueuedPayload})`

      const beforeQueued = deliveredBodies.length
      yield* runSecurityEventsOnce.pipe(Effect.provideService(WebConfig, pinnedConfig))
      assert.strictEqual(deliveredBodies.length, beforeQueued + 1)
      const queuedStates = yield* sql<{ readonly event_id: string; readonly state: string }>`
        SELECT event_id, state FROM security_notice_deliveries
        WHERE event_id IN ('evt_bad_origin', 'evt_bad_path', 'evt_good_queued')
        ORDER BY event_id`
      assert.deepStrictEqual(queuedStates, [
        { event_id: "evt_bad_origin", state: "permanent_gone" },
        { event_id: "evt_bad_path", state: "permanent_gone" },
        { event_id: "evt_good_queued", state: "acked" },
      ])
    }).pipe(Effect.provide(layer))
  })

  it.effect("excludes staged Class 2 Web Push and APNs registrations from fallback pruning, selection, C289 fan-out, and gone cleanup on a migrated table", () => {
    const activeWp = webPushDevice("https://push.invalid/v1/migrated-active-wp")
    const stagedOnlyWp = webPushDevice("https://push.invalid/v1/migrated-staged-only-wp")
    const sentUrls: Array<string> = []
    const sentRelayTokens: Array<string> = []
    let wpStatus = 201
    let apnsStatus = 200
    let apnsBody: Record<string, unknown> = { status: "sent" }
    const feedEvents: Array<SecurityEvent> = [at(sampleEvents, 0)]

    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) =>
          Effect.sync(() =>
            Option.some({
              vault_id: fixtureVaultId,
              enforcement_generation: "1",
              events: feedEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
            }),
          ),
      }),
    )

    const outbound = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: async (url, init) => {
          sentUrls.push(url)
          if (url === `${relayUrl}/v1/send`) {
            const parsed = decodeRecord(JSON.parse(String(init.body ?? "{}")))
            sentRelayTokens.push(String(parsed["relay_token"] ?? ""))
            return Response.json(apnsBody, { status: apnsStatus })
          }
          return new Response(null, { status: wpStatus })
        },
      }),
    )

    const layer = Layer.merge(
      appLayer(
        Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: "http://localhost:3000",
            databasePath: ":memory:",
            seamSecret: Redacted.make(brokerSecret),
            vaultUrl: vaultOrigin,
            pushRelayUrl: relayUrl,
          }),
        ),
        { outbound, gates: Layer.succeed(Gates, []) },
      ),
      feed,
    )

    return Effect.gen(function* () {
      const now = 1_797_206_520_000
      yield* TestClock.setTime(now)
      yield* ensureSecurityNoticeTables
      const sql = yield* SqlClient.SqlClient
      const activeApp = yield* Effect.promise(newDeviceKey)
      const stagedOnlyApp = yield* Effect.promise(newDeviceKey)
      const activeToken = relayToken(21)
      const stagedOnlyToken = relayToken(22)
      const sess = sha256Base64Url("sess-migrated")
      const activeWpDest = destinationSha256({ _tag: "WebPush", subscription: activeWp.subscription })
      const stagedOnlyWpDest = destinationSha256({ _tag: "WebPush", subscription: stagedOnlyWp.subscription })

      // Rebuild push_subscriptions to the exact migrated Class 2 schema (with status + staged_row_id + partial unique indexes).
      yield* sql`DROP TABLE push_subscriptions`
      yield* sql`
        CREATE TABLE push_subscriptions (
          subscription_id TEXT UNIQUE,
          endpoint TEXT,
          p256dh TEXT,
          auth TEXT,
          device_key TEXT,
          relay_token TEXT,
          relay_expires_at INTEGER,
          session_hash TEXT NOT NULL,
          passkey_id TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          seen_at INTEGER NOT NULL,
          user_agent TEXT,
          muted TEXT NOT NULL DEFAULT '[]',
          passkey_gone_at INTEGER,
          lapse_noticed_at INTEGER,
          device_id TEXT,
          session_binding_id TEXT,
          enforcement_generation INTEGER NOT NULL DEFAULT 0,
          device_revocation_version INTEGER NOT NULL DEFAULT 0,
          global_signout_epoch INTEGER NOT NULL DEFAULT 0,
          ordinary_eligible INTEGER NOT NULL DEFAULT 0 CHECK (ordinary_eligible IN (0, 1)),
          subscription_revision INTEGER NOT NULL DEFAULT 1,
          destination_sha256 TEXT,
          staged_row_id TEXT UNIQUE,
          status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('staged', 'active', 'ended')),
          notice_version INTEGER NOT NULL DEFAULT 0 CHECK (notice_version IN (0, 1))
        ) STRICT
      `
      yield* sql`CREATE UNIQUE INDEX push_subscriptions_endpoint_live ON push_subscriptions (endpoint) WHERE endpoint IS NOT NULL AND status != 'staged'`
      yield* sql`CREATE UNIQUE INDEX push_subscriptions_device_key_live ON push_subscriptions (device_key) WHERE device_key IS NOT NULL AND status != 'staged'`

      // Seed: 1 active retained Web Push + 1 active retained APNs, plus staged Class 2 Web Push & APNs rows
      // (both standalone staged rows with old seen_at past 30d and same-endpoint/same-device staged rows).
      yield* sql`INSERT INTO push_subscriptions
                   (subscription_id, endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, ordinary_eligible, subscription_revision, destination_sha256, status)
                 VALUES ('sub-live-wp', ${activeWp.subscription.endpoint}, ${activeWp.subscription.keys.p256dh}, ${activeWp.subscription.keys.auth},
                         ${sess}, 'pk-1', ${now - day}, ${now - hour}, 0, 1, ${activeWpDest}, 'active')`
      yield* sql`INSERT INTO push_subscriptions
                   (subscription_id, endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, ordinary_eligible, subscription_revision, destination_sha256, staged_row_id, status)
                 VALUES ('sub-staged-same-wp', ${activeWp.subscription.endpoint}, ${activeWp.subscription.keys.p256dh}, ${activeWp.subscription.keys.auth},
                         ${sess}, 'pk-1', ${now - 40 * day}, ${now - 40 * day}, 0, 1, ${activeWpDest}, 'stg_same_wp', 'staged')`
      yield* sql`INSERT INTO push_subscriptions
                   (subscription_id, endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at, ordinary_eligible, subscription_revision, destination_sha256, staged_row_id, status)
                 VALUES ('sub-staged-only-wp', ${stagedOnlyWp.subscription.endpoint}, ${stagedOnlyWp.subscription.keys.p256dh}, ${stagedOnlyWp.subscription.keys.auth},
                         ${sess}, 'pk-1', ${now - 40 * day}, ${now - 40 * day}, 0, 1, ${stagedOnlyWpDest}, 'stg_only_wp', 'staged')`
      yield* sql`INSERT INTO push_subscriptions
                   (subscription_id, device_key, relay_token, relay_expires_at, session_hash, passkey_id, created_at, seen_at, ordinary_eligible, subscription_revision, status)
                 VALUES ('sub-live-apns', ${activeApp.deviceKey}, ${activeToken}, ${farExpiry},
                         ${sess}, 'pk-1', ${now - day}, ${now - hour}, 0, 1, 'active')`
      yield* sql`INSERT INTO push_subscriptions
                   (subscription_id, device_key, relay_token, relay_expires_at, session_hash, passkey_id, created_at, seen_at, ordinary_eligible, subscription_revision, staged_row_id, status)
                 VALUES ('sub-staged-same-apns', ${activeApp.deviceKey}, ${activeToken}, ${farExpiry},
                         ${sess}, 'pk-1', ${now - 40 * day}, ${now - 40 * day}, 0, 1, 'stg_same_apns', 'staged')`
      yield* sql`INSERT INTO push_subscriptions
                   (subscription_id, device_key, relay_token, relay_expires_at, session_hash, passkey_id, created_at, seen_at, ordinary_eligible, subscription_revision, staged_row_id, status)
                 VALUES ('sub-staged-only-apns', ${stagedOnlyApp.deviceKey}, ${stagedOnlyToken}, ${farExpiry},
                         ${sess}, 'pk-1', ${now - 40 * day}, ${now - 40 * day}, 0, 1, 'stg_only_apns', 'staged')`

      // 1. Retained security outbox delivers ONLY to the two active rows and does not prune staged rows.
      yield* runSecurityEventsOnce
      assert.deepStrictEqual(sentUrls.filter((u) => u === activeWp.subscription.endpoint).length, 1)
      assert.deepStrictEqual(sentUrls.filter((u) => u === stagedOnlyWp.subscription.endpoint).length, 0)
      assert.deepStrictEqual(sentRelayTokens, [activeToken])
      const stagedAfterOutbox = yield* sql<{ readonly staged_row_id: string }>`
        SELECT staged_row_id FROM push_subscriptions WHERE status = 'staged' ORDER BY staged_row_id`
      assert.deepStrictEqual(
        stagedAfterOutbox.map((r) => r.staged_row_id),
        ["stg_only_apns", "stg_only_wp", "stg_same_apns", "stg_same_wp"],
      )

      // 2. C289 everyDevice fan-out also excludes staged rows and delivers only to active retained rows.
      sentUrls.length = 0
      sentRelayTokens.length = 0
      yield* (yield* Notifier).notify({
        kind: "lock",
        title: "iPhone started removing passkey YubiKey",
        body: "Not you? Cancel it on the vault page.",
        url: vaultOrigin,
        everyDevice: true,
      })
      assert.strictEqual(sentUrls.filter((u) => u === activeWp.subscription.endpoint).length, 1)
      assert.strictEqual(sentUrls.filter((u) => u === stagedOnlyWp.subscription.endpoint).length, 0)
      assert.deepStrictEqual(sentRelayTokens, [activeToken])

      // 3. Fallback 410 Gone (Web Push) and 410 unregistered (APNs) delete ONLY the active rows, leaving all staged rows intact!
      wpStatus = 410
      apnsStatus = 410
      apnsBody = { error: "unregistered" }
      feedEvents.push({ ...at(sampleEvents, 7), event_seq: "2" })
      yield* runSecurityEventsOnce
      const remaining = yield* sql<{ readonly subscription_id: string; readonly status: string }>`
        SELECT subscription_id, status FROM push_subscriptions ORDER BY subscription_id`
      assert.deepStrictEqual(remaining, [
        { subscription_id: "sub-staged-only-apns", status: "staged" },
        { subscription_id: "sub-staged-only-wp", status: "staged" },
        { subscription_id: "sub-staged-same-apns", status: "staged" },
        { subscription_id: "sub-staged-same-wp", status: "staged" },
      ])
    }).pipe(Effect.provide(layer))
  })

  it.effect("preserves notified_at catch-up across split Web Push and trimmed APNs batches when one batch is empty-terminal and the other is unresolved", () => {
    const world = new TestWorld()
    const wp = webPushDevice("https://push.invalid/v1/mixed-batch-wp")
    const recordedChecks: Array<OrdinaryNotifyCheckRequest> = []
    const deactivated: Array<{ readonly subscriptionId: string; readonly sessionHash: string; readonly subscriptionRevision: string }> = []
    let apnsCandidate: BoundOrdinaryRecipient | undefined
    let wpCandidate: BoundOrdinaryRecipient | undefined
    let apnsBatchMode: "missing" | "invalid_mac" | "empty_terminal" | "allow" = "missing"

    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.succeed<OrdinaryNotifyAuthorityMode>({
          _tag: "Enforced",
          vaultId: fixtureVaultId,
          enforcementGeneration: "1",
        }),
        listEligibleOrdinary: () =>
          Effect.sync(() => [wpCandidate, apnsCandidate].filter((c): c is BoundOrdinaryRecipient => c !== undefined)),
        findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
        recheckBeforeTransmit: () => Effect.succeed("ok"),
        deactivateStaleOrdinary: (target) => Effect.sync(() => void deactivated.push(target)),
        removeGoneGuarded: () => Effect.void,
        listSecurityRecipients: () => Effect.succeed([]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )

    const proxySeam = Layer.succeed(
      OrdinaryNotifyProxySeam,
      OrdinaryNotifyProxySeam.of({
        checkOrdinaryNotify: (req: OrdinaryNotifyCheckRequest) =>
          Effect.gen(function* () {
            recordedChecks.push(req)
            const nowS = Math.floor((yield* Clock.currentTimeMillis) / 1000)
            const isApnsBatch = req.recipients.some((r) => r.subscription_id === "sub-apns-mix")
            if (isApnsBatch && apnsBatchMode === "missing") {
              return Option.none<SignedOrdinaryDispatchAllow>()
            }
            const authorized = req.recipients
              .filter((r) => apnsBatchMode === "allow" && r.subscription_id === "sub-apns-mix")
              .map((r) => ({ ...r }))
            const rejected = req.recipients
              .filter((r) => !(apnsBatchMode === "allow" && r.subscription_id === "sub-apns-mix"))
              .map((r) => ({ reason: "session_ended", subscription_id: r.subscription_id }))
            const allowPayload: OrdinaryDispatchAllowPayload = {
              authorized_recipients: authorized,
              dispatch_batch_id: req.dispatch_batch_id,
              enforcement_generation: req.enforcement_generation,
              expires_at_s: String(nowS + 15),
              fence_seq: "10",
              global_signout_epoch: "1",
              issued_at_s: String(nowS),
              notification_id: req.notification_id,
              payload_sha256: req.payload_sha256,
              purpose: "ordinary.notify.dispatch",
              rejected_recipients: rejected,
              v: 1,
              vault_id: req.vault_id,
            }
            const mac =
              isApnsBatch && apnsBatchMode === "invalid_mac"
                ? "A".repeat(43)
                : signOrdinaryDispatchAllow(allowPayload, brokerSecret)
            return Option.some<SignedOrdinaryDispatchAllow>({ ...allowPayload, mac })
          }),
      }),
    )

    const layer = appLayer(
      Layer.effect(
        WebConfig,
        WebConfig.make({
          origin: "http://localhost:3000",
          databasePath: ":memory:",
          seamSecret: Redacted.make(brokerSecret),
          vaultUrl: vaultOrigin,
          pushRelayUrl: relayUrl,
        }),
      ),
      {
        outbound: Layer.succeed(
          OutboundFetch,
          OutboundFetch.of({
            fetch: async (url, init) => {
              const body = init.body instanceof Uint8Array ? Buffer.from(init.body).toString("base64") : String(init.body ?? "")
              world.sent.push({ url, method: init.method ?? "POST", headers: {}, body })
              return url === `${relayUrl}/v1/send`
                ? Response.json({ status: "sent" }, { status: 200 })
                : new Response(null, { status: 201 })
            },
          }),
        ),
        gates: Layer.succeed(Gates, []),
      },
    ).pipe(Layer.provideMerge(Layer.mergeAll(OrdinaryNotifyPolicy.failClosed, localSeam, proxySeam)))

    return Effect.gen(function* () {
      yield* TestClock.setTime(1_797_206_520_000)
      const app = yield* Effect.promise(newDeviceKey)
      wpCandidate = {
        subscriptionId: "sub-wp-mix",
        subscriptionRevision: "1",
        destinationSha256: destinationSha256({ _tag: "WebPush", subscription: wp.subscription }),
        deviceId: "PzziuxOowBRnjNH4Y9JZwDjnD15kmmBpl7SSlOADCZo",
        passkeyId: "cGstcHJpbWFyeS0wMDAwMQ",
        sessionBindingId: "Z2JpbmQta25vd24tMDAwMQ",
        sessionHash: "rN4zJ28AG73PbsJ2nR8lHWH0eIqNuKSVrG4BwHaRHGE",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        device: { _tag: "WebPush", subscription: wp.subscription },
      }
      apnsCandidate = {
        subscriptionId: "sub-apns-mix",
        subscriptionRevision: "1",
        destinationSha256: destinationSha256({
          _tag: "Apns",
          device: { deviceKey: app.deviceKey, relayToken: relayToken(31), relayExpiresAt: farExpiry },
        }),
        deviceId: "pyltgrZsVAx5gouZ3LnbGX8Gs5NpUQwsevhxYQWptnc",
        passkeyId: "cGstaW9zLWFwcC0wMDAwMw",
        sessionBindingId: "Z2JpbmQtaW9zLTAwMDAwMw",
        sessionHash: "HZk647qp_dDe4gQfqkY7tqLOyhubUJSCaBEC-kRjyZQ",
        deviceRevocationVersion: "1",
        globalSignoutEpoch: "1",
        device: {
          _tag: "Apns",
          device: { deviceKey: app.deviceKey, relayToken: relayToken(31), relayExpiresAt: farExpiry },
        },
      }

      // Seed 60 pending approvals so waitingSummary fills ~2 KB of ids, producing two distinct payload digests
      // (full Web Push vs trimmed APNs) when paired with a ~900 B body.
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const pendingState = JSON.stringify({ _tag: "Pending", createdAt: now })
      const targetId = `apr_mix_0000_${"x".repeat(24)}`
      const targetAgent = `agent_mix_${"a".repeat(700)}`
      for (let i = 0; i < 60; i++) {
        const id = i === 0 ? targetId : `apr_mix_${String(i).padStart(4, "0")}_${"x".repeat(24)}`
        const agentId = i === 0 ? targetAgent : "agent-filler"
        const notifiedAt = i === 0 ? null : now
        yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at, notified_at)
                   VALUES (${id}, 'github', ${agentId}, ${`fp_mix_${i}`}, 'octo/hello', '{}', ${`req_mix_${i}`}, 'pending', ${pendingState}, ${now + hour}, ${now}, ${notifiedAt})`
      }

      const notifier = yield* Notifier

      // 1. Web Push batch returns valid empty permit; trimmed APNs batch transiently returns no permit:
      //    two distinct digests, zero outbound calls, notified_at stays NULL.
      apnsBatchMode = "missing"
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: `Merge waiting: ${"m".repeat(900)}`,
        url: `http://localhost:3000/approvals/${targetId}`,
        waits: [`approval:${targetId}`],
      })
      assert.strictEqual(recordedChecks.length, 2)
      assert.notStrictEqual(recordedChecks[0]?.payload_sha256, recordedChecks[1]?.payload_sha256)
      assert.strictEqual(world.sent.length, 0)
      assert.deepStrictEqual(yield* sql`SELECT notified_at FROM approvals WHERE id = ${targetId}`, [{ notified_at: null }])

      // 2. Web Push batch returns valid empty permit; trimmed APNs batch returns invalid MAC:
      //    still zero outbound calls and notified_at stays NULL.
      apnsBatchMode = "invalid_mac"
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: `Merge waiting: ${"m".repeat(900)}`,
        url: `http://localhost:3000/approvals/${targetId}`,
        waits: [`approval:${targetId}`],
      })
      assert.strictEqual(recordedChecks.length, 4)
      assert.notStrictEqual(recordedChecks[2]?.payload_sha256, recordedChecks[3]?.payload_sha256)
      assert.strictEqual(world.sent.length, 0)
      assert.deepStrictEqual(yield* sql`SELECT notified_at FROM approvals WHERE id = ${targetId}`, [{ notified_at: null }])

      // 3. Later catch-up once the APNs batch resolves with APNs-only authorization:
      //    preserves the two-digest split on catch-up, keeps Web Push refused/deactivated, delivers APNs, and marks notified_at.
      const checksBeforeCatchup = recordedChecks.length
      const deactivatedBeforeCatchup = deactivated.length
      apnsBatchMode = "allow"
      yield* startNotices
      assert.strictEqual(recordedChecks.length, checksBeforeCatchup + 2)
      assert.notStrictEqual(
        recordedChecks[checksBeforeCatchup]?.payload_sha256,
        recordedChecks[checksBeforeCatchup + 1]?.payload_sha256,
      )
      assert.strictEqual(world.sent.filter((r) => r.url === wp.subscription.endpoint).length, 0)
      assert.strictEqual(world.sent.filter((r) => r.url === `${relayUrl}/v1/send`).length, 1)
      assert.isTrue(deactivated.slice(deactivatedBeforeCatchup).some((d) => d.subscriptionId === "sub-wp-mix"))
      const caughtUp = yield* sql<{ readonly notified_at: number | null }>`SELECT notified_at FROM approvals WHERE id = ${targetId}`
      assert.isNumber(caughtUp[0]?.notified_at)

      // 4. All-terminal empty case (BOTH distinct digest batches return valid empty permits) still marks notified_at.
      const terminalId = `apr_mix_term_${"y".repeat(24)}`
      yield* sql`INSERT INTO approvals (id, gate, agent_id, fingerprint, subject, intent, request_id, status, state, deadline, created_at)
                 VALUES (${terminalId}, 'github', 'agent-2', 'fp_mix_term', 'octo/hello', '{}', 'req_mix_term', 'pending', ${pendingState}, ${now + hour}, ${now})`
      const checksBeforeTerm = recordedChecks.length
      const sentBeforeTerm = world.sent.length
      apnsBatchMode = "empty_terminal"
      yield* notifier.notify({
        kind: "approval",
        title: "scro: approval needed",
        body: `Merge waiting: ${"m".repeat(900)}`,
        url: `http://localhost:3000/approvals/${terminalId}`,
        waits: [`approval:${terminalId}`],
      })
      assert.strictEqual(recordedChecks.length, checksBeforeTerm + 2)
      assert.notStrictEqual(recordedChecks[checksBeforeTerm]?.payload_sha256, recordedChecks[checksBeforeTerm + 1]?.payload_sha256)
      assert.strictEqual(world.sent.length, sentBeforeTerm)
      const termMarked = yield* sql<{ readonly notified_at: number | null }>`SELECT notified_at FROM approvals WHERE id = ${terminalId}`
      assert.isNumber(termMarked[0]?.notified_at)
    }).pipe(Effect.provide(layer))
  })

  it.effect("keeps exact 5-attempt budget and never resends a remembered ack across persistent outcome-write faults over multiple retry windows", () => {
    const wpA = webPushDevice("https://push.invalid/v1/persist-budget-a")
    const wpC = webPushDevice("https://push.invalid/v1/persist-budget-c")
    const wpD = webPushDevice("https://push.invalid/v1/persist-budget-d")
    const keyA = securityRecipientKey({ _tag: "WebPush", subscription: wpA.subscription })
    const keyC = securityRecipientKey({ _tag: "WebPush", subscription: wpC.subscription })
    const keyD = securityRecipientKey({ _tag: "WebPush", subscription: wpD.subscription })
    const counts = { a: 0, c: 0, d: 0 }

    const outbound = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: async (url) => {
          if (url === wpA.subscription.endpoint) {
            counts.a += 1
            return new Response(null, { status: 201 })
          }
          if (url === wpC.subscription.endpoint) {
            counts.c += 1
            return new Response(null, { status: 201 })
          }
          if (url === wpD.subscription.endpoint) {
            counts.d += 1
            return new Response(null, { status: 500 })
          }
          return new Response(null, { status: 200 })
        },
      }),
    )

    const feedEvents: Array<SecurityEvent> = [at(sampleEvents, 0)]
    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) =>
          Effect.sync(() =>
            Option.some({
              vault_id: fixtureVaultId,
              enforcement_generation: "1",
              events: feedEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
            }),
          ),
      }),
    )

    const layer = Layer.merge(
      appLayer(
        Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: "http://localhost:3000",
            databasePath: ":memory:",
            seamSecret: Redacted.make(brokerSecret),
            vaultUrl: vaultOrigin,
            pushRelayUrl: relayUrl,
          }),
        ),
        { outbound, gates: Layer.succeed(Gates, []) },
      ),
      feed,
    )

    return Effect.gen(function* () {
      yield* TestClock.setTime(1_797_206_520_000)
      yield* ensureSecurityNoticeTables
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const sess = sha256Base64Url("sess-persist-budget")
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at)
                 VALUES (${sess}, 'pk-1', ${now}, ${now + day})`
      for (const dev of [wpA, wpC, wpD]) {
        yield* sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at)
                   VALUES (${dev.subscription.endpoint}, ${dev.subscription.keys.p256dh}, ${dev.subscription.keys.auth}, ${sess}, 'pk-1', ${now}, ${now})`
      }

      // Inject a persistent settlement write failure for event 1 on recipients C (acked) and D (500 retryable).
      yield* sql`CREATE TABLE test_fail_budget (event_id TEXT NOT NULL, recipient_key TEXT NOT NULL, PRIMARY KEY (event_id, recipient_key)) STRICT`
      yield* sql`INSERT INTO test_fail_budget (event_id, recipient_key) VALUES (${at(sampleEvents, 0).event_id}, ${keyC}), (${at(sampleEvents, 0).event_id}, ${keyD})`
      yield* sql`CREATE TRIGGER fail_cd_persist BEFORE UPDATE ON security_notice_deliveries
                 WHEN NEW.state != 'delivering'
                   AND EXISTS (SELECT 1 FROM test_fail_budget WHERE event_id = NEW.event_id AND recipient_key = NEW.recipient_key)
                 BEGIN SELECT RAISE(ABORT, 'persistent outcome write failure'); END`

      // Initial cycle: A acks durably, C gets 201 (write fails), D gets 500 (write fails).
      yield* runSecurityEventsOnce
      assert.deepStrictEqual(counts, { a: 1, c: 1, d: 1 })

      // Persist fault across 7 retry windows (> previous 5-retry bound) while a new event 2 arrives for healthy sibling A.
      feedEvents.push({ ...at(sampleEvents, 7), event_seq: "2" })
      for (const stepMs of [5_000, 15_000, 60_000, 240_000, 600_000, 60_000, 60_000]) {
        yield* TestClock.adjust(stepMs)
        yield* runSecurityEventsOnce
      }

      // Neither C (remembered ack) nor D (remembered 500) was ever resent for event 1 during the persistent fault,
      // while healthy sibling A delivered event 2 cleanly!
      assert.strictEqual(counts.a, 2)
      assert.strictEqual(counts.c, 2) // 1 for event 1 + 1 for event 2 (zero resend of event 1!)
      assert.strictEqual(counts.d, 6) // 1 for event 1 + 5 attempts (exhausted) for event 2!
      const ev1DuringFault = yield* sql<{ readonly recipient_key: string; readonly state: string; readonly attempts: number }>`
        SELECT recipient_key, state, attempts FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 0).event_id}`
      const mapDuring = new Map(ev1DuringFault.map((r) => [r.recipient_key, { state: r.state, attempts: r.attempts }]))
      assert.deepStrictEqual(mapDuring.get(keyA), { state: "acked", attempts: 1 })
      assert.deepStrictEqual(mapDuring.get(keyC), { state: "delivering", attempts: 1 })
      assert.deepStrictEqual(mapDuring.get(keyD), { state: "delivering", attempts: 1 })

      const ev2States = yield* sql<{ readonly recipient_key: string; readonly state: string }>`
        SELECT recipient_key, state FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 7).event_id}`
      const mapEv2 = new Map(ev2States.map((r) => [r.recipient_key, r.state]))
      assert.strictEqual(mapEv2.get(keyA), "acked")
      assert.strictEqual(mapEv2.get(keyC), "acked")
      assert.strictEqual(mapEv2.get(keyD), "exhausted")

      // Clear the persistent fault WITHOUT restarting Gate:
      // C persists its remembered ack with ZERO resend; D persists attempt 1 (`retry_wait`) and finishes its exact 4 remaining attempts -> exhausted (5 total).
      yield* sql`DELETE FROM test_fail_budget`
      yield* sql`DROP TRIGGER fail_cd_persist`
      yield* TestClock.adjust(60_000)
      yield* runSecurityEventsOnce
      // Remembered ack on C settled cleanly without any extra HTTP send!
      assert.strictEqual(counts.c, 2)
      const ev1AfterClear = yield* sql<{ readonly recipient_key: string; readonly state: string; readonly attempts: number }>`
        SELECT recipient_key, state, attempts FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 0).event_id}`
      const mapAfterClear = new Map(ev1AfterClear.map((r) => [r.recipient_key, { state: r.state, attempts: r.attempts }]))
      assert.deepStrictEqual(mapAfterClear.get(keyC), { state: "acked", attempts: 1 })
      // D's first attempt settled at settleNow + 15s (which is already due after our clock advances), so the same cycle claimed attempt 2 (attempts = 2, counts.d = 7).
      assert.strictEqual(mapAfterClear.get(keyD)?.state, "retry_wait")
      assert.strictEqual(mapAfterClear.get(keyD)?.attempts, 2)
      assert.strictEqual(counts.d, 7)

      // Drive D through its remaining 3 retry windows (attempts 3, 4, 5) -> terminal exhausted at exact 5 total sends for event 1 (5 + 5 = 10 total).
      for (const waitMs of securityNoticeRetryBackoffMillis.slice(1)) {
        yield* TestClock.adjust(waitMs)
        yield* runSecurityEventsOnce
      }
      const ev1Final = yield* sql<{ readonly recipient_key: string; readonly state: string; readonly attempts: number }>`
        SELECT recipient_key, state, attempts FROM security_notice_deliveries WHERE event_id = ${at(sampleEvents, 0).event_id}`
      const mapFinal = new Map(ev1Final.map((r) => [r.recipient_key, { state: r.state, attempts: r.attempts }]))
      assert.deepStrictEqual(mapFinal.get(keyA), { state: "acked", attempts: 1 })
      assert.deepStrictEqual(mapFinal.get(keyC), { state: "acked", attempts: 1 })
      assert.deepStrictEqual(mapFinal.get(keyD), { state: "exhausted", attempts: 5 })
      assert.strictEqual(counts.a, 2)
      assert.strictEqual(counts.c, 2)
      assert.strictEqual(counts.d, 10)
    }).pipe(Effect.provide(layer))
  })

  it.effect("durably charges each security delivery attempt before handoff so restart before the fifth settlement never sends a sixth and leaves acked siblings untouched", () => {
    const wpA = webPushDevice("https://push.invalid/v1/restart-budget-a")
    const wpB = webPushDevice("https://push.invalid/v1/restart-budget-b")
    const keyA = securityRecipientKey({ _tag: "WebPush", subscription: wpA.subscription })
    const keyB = securityRecipientKey({ _tag: "WebPush", subscription: wpB.subscription })
    const holdFourth = Deferred.makeUnsafe<void>()
    const releaseFourth = Deferred.makeUnsafe<void>()
    const holdFifth = Deferred.makeUnsafe<void>()
    const releaseFifth = Deferred.makeUnsafe<void>()
    const counts = { a: 0, b: 0 }

    const outbound = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: async (url) => {
          if (url === wpA.subscription.endpoint) {
            counts.a += 1
            return new Response(null, { status: 201 })
          }
          if (url === wpB.subscription.endpoint) {
            counts.b += 1
            if (counts.b === 4) {
              Deferred.doneUnsafe(holdFourth, Effect.void)
              await Effect.runPromise(Deferred.await(releaseFourth))
            }
            if (counts.b === 5) {
              Deferred.doneUnsafe(holdFifth, Effect.void)
              await Effect.runPromise(Deferred.await(releaseFifth))
            }
            return new Response(null, { status: 500 })
          }
          return new Response(null, { status: 200 })
        },
      }),
    )

    const feedEvents: Array<SecurityEvent> = [at(sampleEvents, 0)]
    const feed = Layer.succeed(
      SecurityEventsFeed,
      SecurityEventsFeed.of({
        read: (afterSeq) =>
          Effect.sync(() =>
            Option.some({
              vault_id: fixtureVaultId,
              enforcement_generation: "1",
              events: feedEvents.filter((e) => BigInt(e.event_seq) > BigInt(afterSeq)),
            }),
          ),
      }),
    )

    const layer = Layer.merge(
      appLayer(
        Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: "http://localhost:3000",
            databasePath: ":memory:",
            seamSecret: Redacted.make(brokerSecret),
            vaultUrl: vaultOrigin,
            pushRelayUrl: relayUrl,
          }),
        ),
        { outbound, gates: Layer.succeed(Gates, []) },
      ),
      feed,
    )

    return Effect.gen(function* () {
      yield* TestClock.setTime(1_797_206_520_000)
      yield* ensureSecurityNoticeTables
      const sql = yield* SqlClient.SqlClient
      const now = yield* Clock.currentTimeMillis
      const sess = sha256Base64Url("sess-restart-budget")
      yield* sql`INSERT INTO sessions (token_hash, passkey_id, created_at, expires_at)
                 VALUES (${sess}, 'pk-1', ${now}, ${now + day})`
      for (const dev of [wpA, wpB]) {
        yield* sql`INSERT INTO push_subscriptions (endpoint, p256dh, auth, session_hash, passkey_id, created_at, seen_at)
                   VALUES (${dev.subscription.endpoint}, ${dev.subscription.keys.p256dh}, ${dev.subscription.keys.auth}, ${sess}, 'pk-1', ${now}, ${now})`
      }

      const eventId = at(sampleEvents, 0).event_id
      const readRows = () =>
        sql<{ readonly recipient_key: string; readonly state: string; readonly attempts: number }>`
          SELECT recipient_key, state, attempts FROM security_notice_deliveries WHERE event_id = ${eventId}`.pipe(
          Effect.map((rows) => new Map(rows.map((r) => [r.recipient_key, { state: r.state, attempts: r.attempts }]))),
        )

      // Attempts 1, 2, 3: A acks on attempt 1; B fails 3 times -> retry_wait (attempts = 3).
      yield* runSecurityEventsOnce
      yield* TestClock.adjust(securityNoticeRetryBackoffMillis[0] ?? 15_000)
      yield* runSecurityEventsOnce
      yield* TestClock.adjust(securityNoticeRetryBackoffMillis[1] ?? 60_000)
      yield* runSecurityEventsOnce
      assert.deepStrictEqual(counts, { a: 1, b: 3 })
      const afterThree = yield* readRows()
      assert.deepStrictEqual(afterThree.get(keyA), { state: "acked", attempts: 1 })
      assert.deepStrictEqual(afterThree.get(keyB), { state: "retry_wait", attempts: 3 })

      // Attempt 4: crash/restart while 4th handoff is in flight before settlement.
      // Durable claim already charged attempts = 4; startup recovery resets B to pending (remaining budget = 1), leaving A acked.
      yield* TestClock.adjust(securityNoticeRetryBackoffMillis[2] ?? 240_000)
      const fourthFiber = yield* Effect.forkChild(runSecurityEventsOnce)
      yield* Deferred.await(holdFourth)
      const duringFourth = yield* readRows()
      assert.deepStrictEqual(duringFourth.get(keyB), { state: "delivering", attempts: 4 })
      yield* Fiber.interrupt(fourthFiber)
      Deferred.doneUnsafe(releaseFourth, Effect.void)
      yield* recoverStuckSecurityDeliveries
      const afterFourthRestart = yield* readRows()
      assert.deepStrictEqual(afterFourthRestart.get(keyA), { state: "acked", attempts: 1 })
      assert.deepStrictEqual(afterFourthRestart.get(keyB), { state: "pending", attempts: 4 })

      // Attempt 5 (final budget slot): crash/restart while 5th handoff is in flight before settlement.
      // Durable claim already charged attempts = 5; startup recovery settles B terminally to `exhausted` (NO 6th send!), leaving A untouched.
      const fifthFiber = yield* Effect.forkChild(runSecurityEventsOnce)
      yield* Deferred.await(holdFifth)
      const duringFifth = yield* readRows()
      assert.deepStrictEqual(duringFifth.get(keyB), { state: "delivering", attempts: 5 })
      yield* Fiber.interrupt(fifthFiber)
      Deferred.doneUnsafe(releaseFifth, Effect.void)
      yield* recoverStuckSecurityDeliveries
      const afterFifthRestart = yield* readRows()
      assert.deepStrictEqual(afterFifthRestart.get(keyA), { state: "acked", attempts: 1 })
      assert.deepStrictEqual(afterFifthRestart.get(keyB), { state: "exhausted", attempts: 5 })

      // Further poll cycles never send a 6th attempt to B and never replay A.
      yield* runSecurityEventsOnce
      yield* TestClock.adjust(600_000)
      yield* runSecurityEventsOnce
      assert.deepStrictEqual(counts, { a: 1, b: 5 })
      const finalRows = yield* readRows()
      assert.deepStrictEqual(finalRows.get(keyA), { state: "acked", attempts: 1 })
      assert.deepStrictEqual(finalRows.get(keyB), { state: "exhausted", attempts: 5 })
    }).pipe(Effect.provide(layer))
  })
})
