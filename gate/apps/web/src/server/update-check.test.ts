import { assert, describe, it } from "@effect/vitest"
import { Effect, Fiber, Layer } from "effect"
import { TestClock } from "effect/testing"
import {
  decode,
  newAuthenticator,
  setUp,
  TestBrowser,
  TestWorld,
  worldLayer,
} from "../../test/harness"
import {
  changelogUrlPrefix,
  releaseManifestUrl,
  UpdateStatusResponse,
} from "../lib/update-check-api"
import { WaitingReply } from "../lib/waiting-api"
import { WebConfig } from "./config"
import { OutboundFetch } from "./notify/notifier"
import {
  dailyCheckIntervalMs,
  getUpdateStatus,
  postUpdateCheck,
  postUpdateDismiss,
  postUpdateSettings,
  RunningVersion,
  UpdateCheck,
} from "./update-check"
import { getWaiting } from "./waiting-handlers"

const manifest = (overrides: Record<string, unknown> = {}) =>
  JSON.stringify({
    v: 1,
    version: "0.14.1",
    publishedAt: "2026-12-31T20:00:00Z",
    changelogUrl: `${changelogUrlPrefix}v0141--2026-12-31`,
    summary: "Fix update notice timing.",
    security: false,
    estimatedDuration: "~2–3 min",
    noRollback: false,
    ...overrides,
  })

const makeUpdateTestLayer = ({
  runningVersion = "v0.14.0",
  updateCheckDisabled = false,
  fetchImpl,
}: {
  readonly runningVersion?: string
  readonly updateCheckDisabled?: boolean
  readonly fetchImpl: (url: string, init?: RequestInit) => Promise<Response>
}) => {
  const world = new TestWorld()
  const base = worldLayer(world)
  const customUpdates = Layer.fresh(UpdateCheck.layer).pipe(
    Layer.provide(Layer.succeed(RunningVersion, RunningVersion.of({ value: runningVersion }))),
    Layer.provide(Layer.succeed(OutboundFetch, OutboundFetch.of({ fetch: fetchImpl }))),
    Layer.provide(
      Layer.succeed(
        WebConfig,
        WebConfig.of({
          origin: "http://localhost:3000",
          databasePath: ":memory:",
          secureCookies: false,
          sessionIdleMillis: 24 * 60 * 60_000,
          updateCheckDisabled,
        }),
      ),
    ),
  )
  return Layer.provideMerge(customUpdates, base)
}

describe("UpdateCheck service and handlers", () => {
  it.effect("polls anonymously once per day and exposes updateNotice outside WaitingReply.items", () => {
    const calls: Array<{ readonly url: string; readonly init: RequestInit | undefined }> = []
    const layer = makeUpdateTestLayer({
      fetchImpl: async (url, init) => {
        calls.push({ url, init })
        return new Response(manifest(), { status: 200, headers: { "content-type": "application/json" } })
      },
    })
    return Effect.gen(function* () {
      const updates = yield* UpdateCheck
      yield* updates.tick
      assert.strictEqual(calls.length, 1)
      assert.strictEqual(calls[0]?.url, releaseManifestUrl)
      assert.strictEqual(calls[0]?.init?.method, "GET")
      assert.strictEqual(calls[0]?.init?.credentials, "omit")
      assert.strictEqual(new Headers(calls[0]?.init?.headers).get("user-agent"), "scro")

      // Within 24h, tick does not poll again.
      yield* TestClock.adjust(`${dailyCheckIntervalMs - 1000} millis`)
      yield* updates.tick
      assert.strictEqual(calls.length, 1)

      // After 24h, tick polls again.
      yield* TestClock.adjust("2 seconds")
      yield* updates.tick
      assert.strictEqual(calls.length, 2)

      // Set up a signed-in browser and check /api/waiting omits any new WaitingItem kind.
      const device = newAuthenticator()
      const browser = new TestBrowser()
      yield* setUp(browser, device)
      const waitReply = yield* browser.get(getWaiting, "/api/waiting").pipe(Effect.flatMap(decode(WaitingReply)))
      assert.strictEqual(waitReply.count, 0)
      assert.deepStrictEqual(waitReply.items, [])
      assert.isDefined(waitReply.updateNotice)
      assert.strictEqual(waitReply.updateNotice?.version, "0.14.1")
      assert.strictEqual(waitReply.updateNotice?.security, false)
    }).pipe(Effect.provide(layer))
  })

  it.effect("makes zero HTTP calls and locks toggle OFF when SCRO_UPDATE_CHECK=off", () => {
    let calls = 0
    const layer = makeUpdateTestLayer({
      updateCheckDisabled: true,
      fetchImpl: async () => {
        calls++
        return new Response(manifest(), { status: 200 })
      },
    })
    return Effect.gen(function* () {
      const updates = yield* UpdateCheck
      yield* updates.tick
      assert.strictEqual(calls, 0)
      const status = yield* updates.status
      assert.strictEqual(status.autoCheck, false)
      assert.strictEqual(status.lockedByEnv, true)
      assert.strictEqual(status.noticeVisible, false)
      assert.isNull(yield* updates.waitingNotice)

      const device = newAuthenticator()
      const browser = new TestBrowser()
      yield* setUp(browser, device)
      const checkResp = yield* browser.post(postUpdateCheck, "/api/update/check", {})
      assert.strictEqual(checkResp.status, 409)
      const toggleResp = yield* browser.post(postUpdateSettings, "/api/update/settings", { autoCheck: true })
      assert.strictEqual(toggleResp.status, 409)
      const waitReply = yield* browser.get(getWaiting, "/api/waiting").pipe(Effect.flatMap(decode(WaitingReply)))
      assert.isUndefined(waitReply.updateNotice)
      assert.strictEqual(calls, 0)
    }).pipe(Effect.provide(layer))
  })

  it.effect("toggling autoCheck OFF clears cached notices across /api/update and /api/waiting", () => {
    let calls = 0
    const layer = makeUpdateTestLayer({
      fetchImpl: async () => {
        calls++
        return new Response(manifest(), { status: 200 })
      },
    })
    return Effect.gen(function* () {
      const device = newAuthenticator()
      const browser = new TestBrowser()
      yield* setUp(browser, device)

      const checked = yield* browser.post(postUpdateCheck, "/api/update/check", {}).pipe(Effect.flatMap(decode(UpdateStatusResponse)))
      assert.strictEqual(checked.updateAvailable, true)
      assert.strictEqual(checked.noticeVisible, true)
      assert.strictEqual(calls, 1)

      const turnedOff = yield* browser
        .post(postUpdateSettings, "/api/update/settings", { autoCheck: false })
        .pipe(Effect.flatMap(decode(UpdateStatusResponse)))
      assert.strictEqual(turnedOff.autoCheck, false)
      assert.isNull(turnedOff.latest)
      assert.strictEqual(turnedOff.noticeVisible, false)

      const waitReply = yield* browser.get(getWaiting, "/api/waiting").pipe(Effect.flatMap(decode(WaitingReply)))
      assert.isUndefined(waitReply.updateNotice)

      // Subsequent tick after 24h does not poll.
      yield* TestClock.adjust(`${dailyCheckIntervalMs + 1000} millis`)
      yield* (yield* UpdateCheck).tick
      assert.strictEqual(calls, 1)
    }).pipe(Effect.provide(layer))
  })

  it.effect("dismisses routine updates per version and refuses dismissing security updates", () => {
    let current = manifest({ version: "0.14.1", security: false })
    const layer = makeUpdateTestLayer({
      fetchImpl: async () => new Response(current, { status: 200 }),
    })
    return Effect.gen(function* () {
      const device = newAuthenticator()
      const browser = new TestBrowser()
      yield* setUp(browser, device)

      yield* browser.post(postUpdateCheck, "/api/update/check", {})
      const before = yield* browser.get(getWaiting, "/api/waiting").pipe(Effect.flatMap(decode(WaitingReply)))
      assert.strictEqual(before.updateNotice?.version, "0.14.1")
      assert.strictEqual(before.count, 0)

      // Dismiss routine v0.14.1.
      const dismissed = yield* browser
        .post(postUpdateDismiss, "/api/update/dismiss", { version: "0.14.1" })
        .pipe(Effect.flatMap(decode(UpdateStatusResponse)))
      assert.strictEqual(dismissed.dismissedVersion, "0.14.1")
      assert.strictEqual(dismissed.noticeVisible, false)

      const afterDismiss = yield* browser.get(getWaiting, "/api/waiting").pipe(Effect.flatMap(decode(WaitingReply)))
      assert.isUndefined(afterDismiss.updateNotice)

      // Newer security release v0.14.2 reappears and cannot be dismissed.
      current = manifest({ version: "0.14.2", security: true })
      yield* browser.post(postUpdateCheck, "/api/update/check", {})
      const securityWait = yield* browser.get(getWaiting, "/api/waiting").pipe(Effect.flatMap(decode(WaitingReply)))
      assert.strictEqual(securityWait.updateNotice?.version, "0.14.2")
      assert.strictEqual(securityWait.updateNotice?.security, true)

      const refused = yield* browser.post(postUpdateDismiss, "/api/update/dismiss", { version: "0.14.2" })
      assert.strictEqual(refused.status, 400)

      const stillVisible = yield* browser.get(getUpdateStatus, "/api/update").pipe(Effect.flatMap(decode(UpdateStatusResponse)))
      assert.strictEqual(stillVisible.noticeVisible, true)
    }).pipe(Effect.provide(layer))
  })

  it.effect("fails silently on HTTP error or invalid JSON and keeps previous valid manifest", () => {
    let mode: "ok" | "http503" | "badjson" = "ok"
    const layer = makeUpdateTestLayer({
      fetchImpl: async () => {
        if (mode === "ok") return new Response(manifest(), { status: 200 })
        if (mode === "http503") return new Response("unavailable", { status: 503 })
        return new Response("{broken", { status: 200 })
      },
    })
    return Effect.gen(function* () {
      const updates = yield* UpdateCheck
      yield* updates.tick
      assert.strictEqual((yield* updates.status).latest?.version, "0.14.1")

      mode = "http503"
      yield* TestClock.adjust(`${dailyCheckIntervalMs + 1000} millis`)
      yield* updates.tick
      const after503 = yield* updates.status
      assert.strictEqual(after503.lastError, "HTTP 503")
      assert.strictEqual(after503.latest?.version, "0.14.1")

      mode = "badjson"
      yield* TestClock.adjust(`${dailyCheckIntervalMs + 1000} millis`)
      yield* updates.tick
      const afterBad = yield* updates.status
      assert.strictEqual(afterBad.lastError, "Invalid response")
      assert.strictEqual(afterBad.latest?.version, "0.14.1")
    }).pipe(Effect.provide(layer))
  })

  it.effect("does not resurrect cached notice when toggled OFF while a fetch is in flight", () => {
    let releaseFetch: () => void = () => undefined
    let markStarted: () => void = () => undefined
    const started = new Promise<void>((resolve) => {
      markStarted = resolve
    })
    const layer = makeUpdateTestLayer({
      fetchImpl: () =>
        new Promise<Response>((resolve) => {
          markStarted()
          releaseFetch = () => resolve(new Response(manifest(), { status: 200 }))
        }),
    })
    return Effect.gen(function* () {
      const updates = yield* UpdateCheck
      const tickFiber = yield* Effect.forkChild(updates.tick)
      yield* Effect.promise(() => started)
      const toggleFiber = yield* Effect.forkChild(updates.setAutoCheck(false))
      releaseFetch()
      yield* Fiber.join(tickFiber)
      yield* Fiber.join(toggleFiber)
      const status = yield* updates.status
      assert.strictEqual(status.autoCheck, false)
      assert.isNull(status.latest)
      assert.strictEqual(status.noticeVisible, false)
    }).pipe(Effect.provide(layer))
  })
})
