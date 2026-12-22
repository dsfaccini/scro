import { assert, describe, it } from "@effect/vitest"
import { SqliteClient } from "@effect/sql-sqlite-node"
import { Clock, Effect, Layer, Option, Redacted } from "effect"
import { SqlClient } from "effect/sql"
import { WebConfig } from "../config"
import {
  type CanaryEvent,
  CanaryEventsFeed,
  CanaryRateBudget,
  canaryMachineMaxPerWindow,
  canaryMachineWindowMillis,
  canaryVaultMaxPerMinute,
  canaryVaultWindowMillis,
  ensureCanaryAlertTables,
  isPinnedCanaryReviewUrl,
  renderCanaryEventPayload,
  runCanaryAlertsOnce,
  wakeCanaryEvents,
} from "./canary-alerts"
import { Notifier, OrdinaryNotifyLocalSeam, OutboundFetch } from "./notifier"

const fixtureSeamSecret = "scro-test-canary-seam-secret-00000000000000001"

const testVaultOrigin = "https://vault.example.test"

const makeEvent = (seq: number, agentId: string): CanaryEvent => ({
  event_seq: String(seq),
  event_id: `evt_${seq.toString(16).padStart(32, "0")}`,
  incident_id: `inc_${seq.toString(16).padStart(32, "0")}`,
  window_seq: "1",
  kind: "canary.proxy_token",
  surface: "proxy_connect",
  agent_id: agentId,
  token_id: "tokAAAAAAAA",
  first_occurred_at: "2026-12-21T12:00:00Z",
  last_occurred_at: "2026-12-21T12:00:00Z",
  hit_count: 1,
  disposition: "alert",
  occurred_at: "2026-12-21T12:00:00Z",
})

describe("CanaryRateBudget & isolated canary alerts queue", () => {
  it("caps vault-wide burst at 6/60s and per-machine at 2/10m leaving >= 20 relay tokens free", () => {
    const budget = new CanaryRateBudget()
    const t0 = 1_700_000_000_000
    assert.strictEqual(canaryVaultMaxPerMinute, 6)
    assert.strictEqual(canaryMachineMaxPerWindow, 2)

    assert.isTrue(budget.tryAcquire("m1", t0))
    assert.isTrue(budget.tryAcquire("m1", t0 + 1000))
    assert.isFalse(budget.tryAcquire("m1", t0 + 2000))

    assert.isTrue(budget.tryAcquire("m2", t0 + 2000))
    assert.isTrue(budget.tryAcquire("m2", t0 + 3000))
    assert.isTrue(budget.tryAcquire("m3", t0 + 4000))
    assert.isTrue(budget.tryAcquire("m3", t0 + 5000))
    // 7th send across vault within 60 s must be deferred.
    assert.isFalse(budget.tryAcquire("m4", t0 + 6000))
    assert.strictEqual(budget.vaultCount(t0 + 6000), 6)
    // After 61 s vault window clears for a fresh machine while m1's 10 min cap still holds.
    assert.isTrue(budget.tryAcquire("m4", t0 + 61_000))
    assert.isFalse(budget.tryAcquire("m1", t0 + 61_000))
    // After 10 min m1 can dispatch again.
    assert.isTrue(budget.tryAcquire("m1", t0 + 10 * 60_000 + 5000))
  })

  it("pins review URL strictly to Vault origin /#tokens and redacts ntfy copy", () => {
    const ev = makeEvent(1, "laptop-1")
    const payload = renderCanaryEventPayload(ev, testVaultOrigin)
    assert.strictEqual(payload.url, `${testVaultOrigin}/#tokens`)
    assert.strictEqual(payload.tag, `scro-canary:${ev.incident_id}`)
    assert.isTrue(isPinnedCanaryReviewUrl(payload.url, testVaultOrigin))
    assert.isFalse(isPinnedCanaryReviewUrl("https://evil.example/#tokens", testVaultOrigin))
    assert.isFalse(payload.ntfy?.body.includes("laptop-1"))
  })

  it.effect("absorbs 200-event flood while delivering <= 6 pushes per minute and keeping queue isolated", () => {
    const sent: Array<string> = []
    const events = Array.from({ length: 200 }, (_, i) => makeEvent(i + 1, `m${i % 20}`))
    let served = false

    const sqlLayer = SqliteClient.layer({ filename: ":memory:" })
    const cfgLayer = Layer.effect(
      WebConfig,
      WebConfig.make({
        origin: "http://localhost:3000",
        databasePath: ":memory:",
        seamSecret: Redacted.make(fixtureSeamSecret),
        vaultUrl: testVaultOrigin,
        ntfyUrl: "https://ntfy.example.test/topic",
      }),
    )
    const feedLayer = Layer.succeed(
      CanaryEventsFeed,
      CanaryEventsFeed.of({
        read: (afterSeq) =>
          Effect.sync(() => {
            if (served || Number(afterSeq) >= 200) return Option.some({ events: [] })
            served = true
            return Option.some({ events: events.slice(0, 100) })
          }),
      }),
    )
    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.succeed({ _tag: "Staged" }),
        listEligibleOrdinary: () => Effect.succeed([]),
        findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
        recheckBeforeTransmit: () => Effect.succeed("ok"),
        deactivateStaleOrdinary: () => Effect.void,
        removeGoneGuarded: () => Effect.void,
        listSecurityRecipients: () => Effect.succeed([]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )
    const notifierLayer = Layer.succeed(
      Notifier,
      Notifier.of({
        notify: () => Effect.void,
        notifyDevice: () => Effect.void,
        sendSecurityNotice: (_r, payload) =>
          Effect.sync(() => {
            sent.push(payload.tag)
            return "acked"
          }),
      }),
    )
    const fetchLayer = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({
        fetch: () => Promise.reject(new Error("unused")),
      }),
    )

    return Effect.gen(function* () {
      yield* ensureCanaryAlertTables
      const budget = new CanaryRateBudget()
      yield* runCanaryAlertsOnce(budget)
      assert.isBelow(sent.length, 7)
      assert.strictEqual(sent.length, 6)

      // Deferred rows must carry the actual budget-slot expiry timestamp (>= 60s),
      // and a fresh CanaryRateBudget (simulating restart) must stay capped at 6/60s.
      const sql = yield* SqlClient.SqlClient
      const nowMs = yield* Clock.currentTimeMillis
      const deferred = yield* sql<{ next_retry_at_ms: number }>`
        SELECT next_retry_at_ms FROM canary_alert_deliveries WHERE state = 'retry_wait' LIMIT 1
      `
      assert.isAbove(deferred.length, 0)
      const retryAt = deferred[0]?.next_retry_at_ms ?? 0
      assert.isAtLeast(retryAt, nowMs + canaryVaultWindowMillis - 5_000)

      const restartedBudget = new CanaryRateBudget()
      yield* runCanaryAlertsOnce(restartedBudget)
      assert.strictEqual(sent.length, 6)
    }).pipe(
      Effect.provide(Layer.mergeAll(sqlLayer, cfgLayer, feedLayer, localSeam, notifierLayer, fetchLayer)),
    )
  })

  it.effect("counts rate budget per (incident_id, window_seq) batch across multiple recipient devices", () => {
    const sent: Array<string> = []
    const events = [makeEvent(1, "m1"), makeEvent(2, "m1"), makeEvent(3, "m1")]
    let served = false

    const sqlLayer = SqliteClient.layer({ filename: ":memory:" })
    const cfgLayer = Layer.effect(
      WebConfig,
      WebConfig.make({
        origin: "http://localhost:3000",
        databasePath: ":memory:",
        seamSecret: Redacted.make(fixtureSeamSecret),
        vaultUrl: testVaultOrigin,
        ntfyUrl: "https://ntfy.example.test/topic",
      }),
    )
    const feedLayer = Layer.succeed(
      CanaryEventsFeed,
      CanaryEventsFeed.of({
        read: () =>
          Effect.sync(() => {
            if (served) return Option.some({ events: [] })
            served = true
            return Option.some({ events })
          }),
      }),
    )
    const localSeam = Layer.succeed(
      OrdinaryNotifyLocalSeam,
      OrdinaryNotifyLocalSeam.of({
        authorityMode: Effect.succeed({ _tag: "Staged" }),
        listEligibleOrdinary: () => Effect.succeed([]),
        findEligibleOrdinaryByDevice: () => Effect.succeed(Option.none()),
        recheckBeforeTransmit: () => Effect.succeed("ok"),
        deactivateStaleOrdinary: () => Effect.void,
        removeGoneGuarded: () => Effect.void,
        listSecurityRecipients: () =>
          Effect.succeed([
            {
              _tag: "WebPush",
              subscription: { endpoint: "https://push.example/1", keys: { p256dh: "p1", auth: "a1" } },
              destinationSha256: "1".repeat(64),
              sessionHash: "a".repeat(64),
              subscriptionRevision: "rev-1",
            },
            {
              _tag: "WebPush",
              subscription: { endpoint: "https://push.example/2", keys: { p256dh: "p2", auth: "a2" } },
              destinationSha256: "2".repeat(64),
              sessionHash: "b".repeat(64),
              subscriptionRevision: "rev-2",
            },
          ]),
        removeGoneSecurityWebPush: () => Effect.void,
      }),
    )
    const notifierLayer = Layer.succeed(
      Notifier,
      Notifier.of({
        notify: () => Effect.void,
        notifyDevice: () => Effect.void,
        sendSecurityNotice: (_r, payload) =>
          Effect.sync(() => {
            sent.push(payload.tag)
            return "acked"
          }),
      }),
    )
    const fetchLayer = Layer.succeed(
      OutboundFetch,
      OutboundFetch.of({ fetch: () => Promise.reject(new Error("unused")) }),
    )

    return Effect.gen(function* () {
      yield* ensureCanaryAlertTables
      const budget = new CanaryRateBudget()
      yield* runCanaryAlertsOnce(budget)
      // 3 recipients (2 WebPush + 1 ntfy) x 2 allowed batches for m1 = 6 sends.
      // 3rd batch for m1 is deferred for the full 10-minute machine window.
      assert.strictEqual(sent.length, 6)
      const sql = yield* SqlClient.SqlClient
      const nowMs = yield* Clock.currentTimeMillis
      const deferred = yield* sql<{ next_retry_at_ms: number }>`
        SELECT next_retry_at_ms FROM canary_alert_deliveries WHERE state = 'retry_wait'
      `
      assert.strictEqual(deferred.length, 3)
      for (const row of deferred) {
        assert.isAtLeast(row.next_retry_at_ms, nowMs + canaryMachineWindowMillis - 5_000)
      }
    }).pipe(
      Effect.provide(Layer.mergeAll(sqlLayer, cfgLayer, feedLayer, localSeam, notifierLayer, fetchLayer)),
    )
  })

  it.effect("authenticates POST /v1/internal/canary-events/wake strictly", () => {
    const cfgLayer = Layer.effect(
      WebConfig,
      WebConfig.make({
        origin: "http://localhost:3000",
        databasePath: ":memory:",
        seamSecret: Redacted.make(fixtureSeamSecret),
        vaultUrl: testVaultOrigin,
      }),
    )
    return Effect.gen(function* () {
      const unauth = yield* wakeCanaryEvents(
        new Request("http://localhost/v1/internal/canary-events/wake", { method: "POST", body: "{}" }),
      )
      assert.strictEqual(unauth.status, 401)
      const badBody = yield* wakeCanaryEvents(
        new Request("http://localhost/v1/internal/canary-events/wake", {
          method: "POST",
          headers: { authorization: `Bearer ${fixtureSeamSecret}` },
          body: '{"extra":1}',
        }),
      )
      assert.strictEqual(badBody.status, 400)
      const ok = yield* wakeCanaryEvents(
        new Request("http://localhost/v1/internal/canary-events/wake", {
          method: "POST",
          headers: { authorization: `Bearer ${fixtureSeamSecret}` },
          body: "{}",
        }),
      )
      assert.strictEqual(ok.status, 200)
    }).pipe(Effect.provide(cfgLayer))
  })
})
