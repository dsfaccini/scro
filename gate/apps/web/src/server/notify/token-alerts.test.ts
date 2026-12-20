import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import { WebConfig } from "../config"
import { ProxyReads } from "../proxy-reads"
import type { TokenExpiry } from "../proxy-token-expiries"
import { type Notice, Notifier } from "./notifier"
import { initialTokenMemory, nextTokenAlerts, renewLink, tokenAlertPoller } from "./token-alerts"

const minute = 60_000
const hour = 60 * minute
const day = 24 * hour

/** RFC 3339 in UTC, whole seconds, as the proxy process writes it. */
const iso = (millis: number) => new Date(millis).toISOString().replace(/\.\d{3}Z$/, "Z")

/** A token that expires at `expiresAt` with alerts `before` it, both in milliseconds. */
const token = (expiresAt: number, before: ReadonlyArray<number>, more: Partial<TokenExpiry> = {}): TokenExpiry => ({
  id: "AbC-12_xyz0",
  agent_id: "buildbox",
  label: "",
  expires_at: iso(expiresAt),
  alerts_s: before.map((millis) => millis / 1000),
  ...more,
})

/**
 * The poller over tokens the test sets, `None` for a failed read, and a
 * notifier that records each notice. The first poll runs at time 0; each
 * `after` moves the test clock, and a poll runs every minute.
 */
const poller = (first: Option.Option<ReadonlyArray<TokenExpiry>>, vaultUrl: string | null = "https://vault.example.com/") =>
  Effect.gen(function* () {
    const sent: Array<Notice> = []
    const proxy = { tokens: first }
    yield* Layer.build(
      tokenAlertPoller.pipe(
        Layer.provide(
          Layer.mergeAll(
            ProxyReads.layerFixed({ tokens: () => proxy.tokens }),
            Layer.succeed(Notifier, Notifier.of({ notify: (notice) => Effect.sync(() => void sent.push(notice)), notifyDevice: () => Effect.void })),
            Layer.effect(
              WebConfig,
              WebConfig.make({ origin: "https://scro.example.com", databasePath: ":memory:", ...(vaultUrl === null ? {} : { vaultUrl }) }),
            ),
          ),
        ),
      ),
    )
    yield* TestClock.adjust(0)
    return {
      set: (tokens: Option.Option<ReadonlyArray<TokenExpiry>>) => {
        proxy.tokens = tokens
      },
      after: (millis: number) => TestClock.adjust(millis),
      titles: () => sent.map((notice) => notice.title),
      sent,
    }
  })

describe("token expiry alerts", () => {
  it.effect("notify once at each alert, naming the token, its agent and its expiry, with a link to its Renew", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.some([token(3 * day, [day, 4 * hour], { label: "Mac / zeppelin-claude" })]))
      yield* alerts.after(2 * day - minute)
      assert.deepStrictEqual(alerts.titles(), [])
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.sent, [
        {
          kind: "token",
          title: `The token "Mac / zeppelin-claude" for buildbox expires in 24 h`,
          body: "At 1970-01-04 00:00 UTC. Renew it on the vault page.",
          url: "https://vault.example.com/#renew=AbC-12_xyz0",
          // The stage it reached names it, as the waiting list does.
          waits: ["token:AbC-12_xyz0@1970-01-04T00:00:00Z:86400"],
        },
      ])
      yield* alerts.after(20 * hour - minute)
      assert.lengthOf(alerts.sent, 1)
      yield* alerts.after(minute)
      yield* alerts.after(4 * hour)
      assert.deepStrictEqual(alerts.titles().slice(1), [`The token "Mac / zeppelin-claude" for buildbox expires in 4 h`])
      // Expired: nothing more.
      yield* alerts.after(day)
      assert.lengthOf(alerts.sent, 2)
    }),
  )

  it.effect("a renewal arms the alerts again; one to a lifetime shorter than an alert announces nothing", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.some([token(2 * day, [day])]))
      yield* alerts.after(day)
      assert.deepStrictEqual(alerts.titles(), ["The token for buildbox expires in 24 h"])
      // Renewed at 1 d + 1 min for 8 h: the 1 d alert was passed when the expiry was set.
      alerts.set(Option.some([token(day + minute + 8 * hour, [day])]))
      yield* alerts.after(2 * minute)
      assert.lengthOf(alerts.sent, 1)
      // Renewed for 30 d: the alert fires a day before the new expiry.
      alerts.set(Option.some([token(day + 3 * minute + 30 * day, [day])]))
      yield* alerts.after(29 * day + 2 * minute)
      assert.deepStrictEqual(alerts.titles(), ["The token for buildbox expires in 24 h", "The token for buildbox expires in 24 h"])
    }),
    // 29 days of polls a minute apart take 2 s alone and pass the default 5 s beside the rest of the suite.
    30_000,
  )

  it.effect("a mint or an alert edit whose alert is already passed announces nothing; a later alert still does", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.some([]))
      alerts.set(Option.some([token(8 * hour, [day, hour])]))
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles(), [])
      yield* alerts.after(7 * hour - minute)
      assert.deepStrictEqual(alerts.titles(), ["The token for buildbox expires in 60 min"])
    }),
  )

  it.effect("at the gate's first read, each token's reached alert notifies once, the shortest", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.some([token(3 * hour, [day, 4 * hour, hour]), token(30 * day, [day], { id: "BbC-12_xyz0", agent_id: "laptop" })]))
      assert.deepStrictEqual(alerts.titles(), ["The token for buildbox expires in 3 h"])
      yield* alerts.after(2 * hour)
      assert.deepStrictEqual(alerts.titles().slice(1), ["The token for buildbox expires in 60 min"])
    }),
  )

  it.effect("a failed read, a locked vault among them, keeps the memory; the alert reached meanwhile goes out at the next read", () =>
    Effect.gen(function* () {
      const tokens = [token(2 * day, [day])]
      const alerts = yield* poller(Option.some(tokens))
      alerts.set(Option.none())
      yield* alerts.after(30 * hour)
      assert.deepStrictEqual(alerts.titles(), [])
      alerts.set(Option.some(tokens))
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles(), ["The token for buildbox expires in 18 h"])
    }),
  )

  it.effect("a gate that starts while the vault is locked notifies at its first read", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.none())
      alerts.set(Option.some([token(2 * hour, [day])]))
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles(), ["The token for buildbox expires in 119 min"])
    }),
  )

  it.effect("open the UI origin when no vault page is set", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.some([token(hour, [day])]), null)
      assert.deepStrictEqual(
        alerts.sent.map((notice) => notice.url),
        ["https://scro.example.com"],
      )
    }),
  )

  it("forgets a token that is gone", () => {
    const step = nextTokenAlerts(initialTokenMemory, Option.some([token(day, [hour])]), 0)
    assert.strictEqual(nextTokenAlerts(step.memory, Option.some([]), minute).memory.tokens.size, 0)
  })

  it("builds each renew link of link_fragments.json, which the vault page reads back", () => {
    const links: { renew: ReadonlyArray<{ vault_origin: string; token_id: string; url: string }> } = JSON.parse(
      readFileSync(new URL("../../../../../../proxy/docs/testdata/link_fragments.json", import.meta.url), "utf8"),
    )
    assert.isAbove(links.renew.length, 0)
    for (const link of links.renew) assert.strictEqual(renewLink(link.vault_origin, "https://scro.example.com", link.token_id), link.url)
  })
})
