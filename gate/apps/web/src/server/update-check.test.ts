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
  rollbackCommandFor,
  type UpdateDeployment,
  UpdateStatusResponse,
  upgradeCommandFor,
} from "../lib/update-check-api"
import { WaitingReply } from "../lib/waiting-api"
import { WebConfig } from "./config"
import { OutboundFetch } from "./notify/notifier"
import {
  dailyCheckIntervalMs,
  getUpdateStatus,
  manualCheckCooldownMs,
  postUpdateCheck,
  postUpdateDismiss,
  postUpdateSettings,
  RunningVersion,
  UpdateCheck,
} from "./update-check"
import { Sessions } from "./sessions"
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
  deployment,
  fetchImpl,
}: {
  readonly runningVersion?: string
  readonly updateCheckDisabled?: boolean
  readonly deployment?: UpdateDeployment
  readonly fetchImpl: (url: string, init?: RequestInit) => Promise<Response>
}) => {
  const world = new TestWorld()
  const base = worldLayer(world)
  const customUpdates = Layer.fresh(UpdateCheck.layer).pipe(
    Layer.provide(Layer.succeed(RunningVersion, RunningVersion.of({ value: runningVersion }))),
    Layer.provide(Layer.succeed(OutboundFetch, OutboundFetch.of({ fetch: fetchImpl }))),
    Layer.provide(
      Layer.orDie(
        Layer.effect(
          WebConfig,
          WebConfig.make({
            origin: "http://localhost:3000",
            databasePath: ":memory:",
            sessionIdleMillis: 24 * 60 * 60_000,
            updateCheckDisabled,
            ...(deployment === undefined ? {} : { deployment }),
          }),
        ),
      ),
    ),
  )
  return Layer.provideMerge(customUpdates, base)
}

describe("UpdateCheck service and handlers", () => {
  it.effect("polls anonymously once per day with redirect error + AbortSignal and exposes updateNotice outside WaitingReply.items", () => {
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
      assert.strictEqual(calls[0]?.init?.redirect, "error")
      assert.isTrue(calls[0]?.init?.signal instanceof AbortSignal)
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

  it.effect("rejects unauthenticated (401) and cross-origin CSRF (403) requests with zero fetches", () => {
    let calls = 0
    const layer = makeUpdateTestLayer({
      fetchImpl: async () => {
        calls++
        return new Response(manifest(), { status: 200 })
      },
    })
    return Effect.gen(function* () {
      const unauthGet = yield* getUpdateStatus(new Request("http://localhost:3000/api/update"))
      assert.strictEqual(unauthGet.status, 401)

      const unauthCheck = yield* postUpdateCheck(
        new Request("http://localhost:3000/api/update/check", {
          method: "POST",
          headers: { origin: "http://localhost:3000", "content-type": "application/json" },
          body: "{}",
        }),
      )
      assert.strictEqual(unauthCheck.status, 401)

      const device = newAuthenticator()
      const browser = new TestBrowser()
      yield* setUp(browser, device)

      const csrfRes = yield* browser.post(postUpdateCheck, "/api/update/check", {}, { origin: "https://evil.example" })
      assert.strictEqual(csrfRes.status, 403)
      assert.strictEqual(calls, 0)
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

  it.effect("refuses POST /api/update/check with 409 when autoCheck is OFF and clears checkedAt for OFF->ON recovery", () => {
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
      assert.isNull(turnedOff.checkedAt)
      assert.strictEqual(turnedOff.noticeVisible, false)

      // Manual Check now is strictly refused while autoCheck is OFF.
      const refusedCheck = yield* browser.post(postUpdateCheck, "/api/update/check", {})
      assert.strictEqual(refusedCheck.status, 409)
      assert.strictEqual(calls, 1)

      const waitReply = yield* browser.get(getWaiting, "/api/waiting").pipe(Effect.flatMap(decode(WaitingReply)))
      assert.isUndefined(waitReply.updateNotice)

      // Subsequent tick after 24h does not poll while OFF.
      yield* TestClock.adjust(`${dailyCheckIntervalMs + 1000} millis`)
      yield* (yield* UpdateCheck).tick
      assert.strictEqual(calls, 1)

      // Turning back ON lets the next tick fetch immediately (no 24h blind spot).
      yield* (yield* UpdateCheck).setAutoCheck(true)
      yield* (yield* UpdateCheck).tick
      assert.strictEqual(calls, 2)
    }).pipe(Effect.provide(layer))
  })

  it.effect("lets only the vault owner change update checks, and lets others read them", () => {
    let calls = 0
    const layer = makeUpdateTestLayer({
      fetchImpl: async () => {
        calls++
        return new Response(manifest(), { status: 200 })
      },
    })
    return Effect.gen(function* () {
      const updates = yield* UpdateCheck
      yield* updates.tick
      const before = yield* updates.status
      const alice = new TestBrowser()
      alice.cookie = `scro-session=${yield* (yield* Sessions).start("pk_alice", "alice")}`
      for (const [handler, path, body] of [
        [postUpdateSettings, "/api/update/settings", { autoCheck: false }],
        [postUpdateCheck, "/api/update/check", {}],
        [postUpdateDismiss, "/api/update/dismiss", { version: "0.14.1" }],
      ] as const) {
        assert.strictEqual((yield* alice.post(handler, path, body)).status, 403, path)
      }
      assert.deepStrictEqual(yield* updates.status, before)
      assert.strictEqual(calls, 1)
      assert.strictEqual((yield* alice.get(getUpdateStatus, "/api/update")).status, 200)
    }).pipe(Effect.provide(layer))
  })

  it.effect("coalesces concurrent manual checks into one fetch and enforces 60s cooldown", () => {
    let calls = 0
    let releaseFetch: () => void = () => undefined
    let markStarted: () => void = () => undefined
    const started = new Promise<void>((resolve) => {
      markStarted = resolve
    })
    const layer = makeUpdateTestLayer({
      fetchImpl: () => {
        calls++
        if (calls === 1) {
          return new Promise<Response>((resolve) => {
            markStarted()
            releaseFetch = () => resolve(new Response(manifest(), { status: 200 }))
          })
        }
        return Promise.resolve(new Response(manifest(), { status: 200 }))
      },
    })
    return Effect.gen(function* () {
      const device = newAuthenticator()
      const browser = new TestBrowser()
      yield* setUp(browser, device)

      const f1 = yield* Effect.forkChild(browser.post(postUpdateCheck, "/api/update/check", {}))
      yield* Effect.promise(() => started)
      const f2 = yield* Effect.forkChild(browser.post(postUpdateCheck, "/api/update/check", {}))
      yield* Effect.yieldNow
      releaseFetch()

      const r1 = yield* Fiber.join(f1)
      const r2 = yield* Fiber.join(f2)
      assert.strictEqual(r1.status, 200)
      assert.strictEqual(r2.status, 200)
      assert.strictEqual(calls, 1)

      // Within 60s cooldown, manual check returns 429 with zero extra fetches.
      const tooSoon = yield* browser.post(postUpdateCheck, "/api/update/check", {})
      assert.strictEqual(tooSoon.status, 429)
      assert.strictEqual(calls, 1)

      // After cooldown, manual check runs again.
      yield* TestClock.adjust(`${manualCheckCooldownMs + 1000} millis`)
      const afterCooldown = yield* browser.post(postUpdateCheck, "/api/update/check", {})
      assert.strictEqual(afterCooldown.status, 200)
      assert.strictEqual(calls, 2)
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

      // Newer security release v0.14.2 reappears after cooldown and cannot be dismissed.
      yield* TestClock.adjust(`${manualCheckCooldownMs + 1000} millis`)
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

  it.effect("cancels bodies on non-OK/oversized responses and rejects >16 KiB streaming bodies", () => {
    let mode: "ok" | "http503" | "oversizedHeader" | "oversizedStream" | "badjson" = "ok"
    let canceled = 0
    const layer = makeUpdateTestLayer({
      fetchImpl: async () => {
        if (mode === "ok") return new Response(manifest(), { status: 200 })
        if (mode === "http503") {
          const stream = new ReadableStream<Uint8Array>({
            cancel() {
              canceled++
            },
          })
          return new Response(stream, { status: 503 })
        }
        if (mode === "oversizedHeader") {
          const stream = new ReadableStream<Uint8Array>({
            cancel() {
              canceled++
            },
          })
          return new Response(stream, { status: 200, headers: { "content-length": "99999" } })
        }
        if (mode === "oversizedStream") {
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new Uint8Array(17 * 1024))
            },
            cancel() {
              canceled++
            },
          })
          return new Response(stream, { status: 200 })
        }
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
      assert.strictEqual(canceled, 1)

      mode = "oversizedHeader"
      yield* TestClock.adjust(`${dailyCheckIntervalMs + 1000} millis`)
      yield* updates.tick
      assert.strictEqual((yield* updates.status).lastError, "Invalid response")
      assert.strictEqual(canceled, 2)

      mode = "oversizedStream"
      yield* TestClock.adjust(`${dailyCheckIntervalMs + 1000} millis`)
      yield* updates.tick
      assert.strictEqual((yield* updates.status).lastError, "Invalid response")
      assert.strictEqual(canceled, 3)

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
      assert.isNull(status.checkedAt)
      assert.strictEqual(status.noticeVisible, false)
    }).pipe(Effect.provide(layer))
  })

  it.effect("exposes deployment mode on GET /api/update so laptop and VM deployments render matching upgrade commands", () =>
    Effect.gen(function* () {
      for (const mode of ["laptop", "other"] as const) {
        const layer = makeUpdateTestLayer({
          runningVersion: "v0.14.0",
          deployment: mode,
          fetchImpl: async () =>
            new Response(manifest(), { status: 200, headers: { "content-type": "application/json" } }),
        })
        yield* Effect.gen(function* () {
          const updates = yield* UpdateCheck
          yield* updates.tick
          const device = newAuthenticator()
          const browser = new TestBrowser()
          yield* setUp(browser, device)
          const status = yield* browser
            .get(getUpdateStatus, "/api/update")
            .pipe(Effect.flatMap(decode(UpdateStatusResponse)))
          assert.strictEqual(status.deployment, mode)
          assert.strictEqual(status.runningVersion, "v0.14.0")
          assert.isTrue(status.updateAvailable)
          assert.isNotNull(status.latest)
          const cmd = upgradeCommandFor(status.latest.version, status.deployment)
          const rb = rollbackCommandFor(status.deployment)
          if (mode === "laptop") {
            assert.include(cmd, "sudo scro setup laptop --upgrade --bundle")
            assert.notInclude(cmd, "scro-host")
            assert.include(rb, "sudo scro setup laptop --upgrade")
          } else {
            assert.include(cmd, "sudo scro-host self-upgrade --apply")
            assert.include(rb, "scro-host upgrade --rollback")
          }
        }).pipe(Effect.provide(layer))
      }
    }),
  )
})
