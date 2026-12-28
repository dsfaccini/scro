// When an agent's batched approvals are announced (C-approval-notice-deadline).
import { assert, describe, it } from "@effect/vitest"
import { Clock, ConfigProvider, Deferred, Effect, Layer } from "effect"
import { TestClock } from "effect/testing"
import { settle } from "../../../test/harness"
import { ApprovalStore } from "../approvals/store"
import { awsModule } from "../aws/gate"
import { cloudflareModule } from "../cloudflare/gate"
import { WebConfig } from "../config"
import { githubModule } from "../github/gate"
import { railwayModule } from "../railway/gate"
import { slackModule } from "../slack/gate"
import { ApprovalNotices, holdLeadMillis, noticesPerWindow, noticeWindowMillis } from "./approval-notices"
import { Notifier } from "./notifier"

/** The approvals one machine opened, the pending ones among them, and when each notification went out with what it said. */
class Desk {
  readonly pending = new Set<string>()
  readonly sent: Array<{ readonly at: number; readonly body: string; readonly waits: ReadonlyArray<string> }> = []
  readonly pauseReads: Array<Deferred.Deferred<void>> = []

  open(id: string, module: { readonly holdMillis: number }) {
    this.pending.add(id)
    return Effect.gen(function* () {
      yield* (yield* ApprovalNotices).opened({
        id,
        agentId: "laptop",
        holdMillis: module.holdMillis,
        summary: id,
        view: [{ title: "Ask", items: [] }],
      })
      yield* settle
    })
  }

  get sentAt(): ReadonlyArray<number> {
    return this.sent.map((notice) => notice.at)
  }

  get layer() {
    const { pending, sent, pauseReads } = this
    return ApprovalNotices.layer.pipe(
      Layer.provide(
        Layer.mergeAll(
          Layer.mock(ApprovalStore, {
            pendingIds: () =>
              Effect.gen(function* () {
                const gate = pauseReads.shift()
                if (gate !== undefined) yield* Deferred.await(gate)
                return [...pending]
              }),
          }),
          Layer.mock(Notifier, {
            notify: (notice) =>
              Effect.map(Clock.currentTimeMillis, (at) => {
                sent.push({ at, body: notice.body, waits: notice.waits ?? [] })
              }),
          }),
          WebConfig.layer.pipe(
            Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env: { SCRO_GATE_ORIGIN: "https://gate.example" } }))),
          ),
        ),
      ),
    )
  }
}

/** Moves the clock and lets what fell due run. */
const pass = (millis: number) => Effect.andThen(TestClock.adjust(millis), settle)

const withDesk = (run: (desk: Desk) => Effect.Effect<void, never, ApprovalNotices>) => {
  const desk = new Desk()
  return run(desk).pipe(Effect.provide(desk.layer))
}

describe("when an agent's batched approvals are announced", () => {
  for (const { name, module } of [
    { name: "Cloudflare", module: cloudflareModule },
    { name: "Railway", module: railwayModule },
    { name: "Slack", module: slackModule },
  ]) {
    it.effect(`a ${name} ask opened right after a notification is announced while its call still holds`, () =>
      withDesk((desk) =>
        Effect.gen(function* () {
          yield* desk.open("first", githubModule)
          yield* pass(1000)
          yield* desk.open("short", module)
          const dueAt = 1000 + module.holdMillis - holdLeadMillis
          yield* pass(dueAt - 1000 - 1)
          assert.deepStrictEqual(desk.sentAt, [0])
          yield* pass(1)
          assert.deepStrictEqual(desk.sentAt, [0, dueAt])
          assert.isBelow(dueAt, 1000 + module.holdMillis)
          assert.strictEqual(desk.sent[1]?.body, "machine laptop has 2 requests to decide")
        }),
      ),
    )
  }

  it.effect("a Slack ask that joins a GitHub batch brings the whole batch forward, in one notification", () =>
    withDesk((desk) =>
      Effect.gen(function* () {
        yield* desk.open("first", githubModule)
        yield* pass(1000)
        yield* desk.open("github", githubModule)
        yield* pass(4000)
        yield* desk.open("slack", slackModule)
        yield* pass(slackModule.holdMillis - holdLeadMillis)
        assert.deepStrictEqual(desk.sentAt, [0, 10_000])
        assert.deepStrictEqual(desk.sent[1]?.waits, ["approval:first", "approval:github", "approval:slack"])
        yield* pass(3 * noticeWindowMillis)
        assert.lengthOf(desk.sent, 2)
      }),
    ),
  )

  it.effect("GitHub's and AWS's asks wait for the window's end", () =>
    withDesk((desk) =>
      Effect.gen(function* () {
        yield* desk.open("first", githubModule)
        yield* pass(1000)
        yield* desk.open("github", githubModule)
        yield* desk.open("aws", awsModule)
        yield* pass(noticeWindowMillis - 1000 - 1)
        assert.deepStrictEqual(desk.sentAt, [0])
        yield* pass(1)
        assert.deepStrictEqual(desk.sentAt, [0, noticeWindowMillis])
      }),
    ),
  )

  it.effect("an ask settled before its notification is due sends none, and the rest wait for their own time", () =>
    withDesk((desk) =>
      Effect.gen(function* () {
        yield* desk.open("first", githubModule)
        yield* pass(1000)
        yield* desk.open("slack", slackModule)
        desk.pending.delete("slack")
        yield* pass(noticeWindowMillis)
        assert.deepStrictEqual(desk.sentAt, [0])

        yield* desk.open("second", githubModule)
        assert.deepStrictEqual(desk.sentAt, [0, 61_000])
        yield* desk.open("github", githubModule)
        yield* desk.open("slack again", slackModule)
        desk.pending.delete("slack again")
        yield* pass(noticeWindowMillis - 1)
        assert.deepStrictEqual(desk.sentAt, [0, 61_000])
        yield* pass(1)
        assert.deepStrictEqual(desk.sentAt, [0, 61_000, 121_000])
      }),
    ),
  )

  it.effect("with the window's notifications spent, a short hold waits for the ordinary batch, if it still waits", () =>
    withDesk((desk) =>
      Effect.gen(function* () {
        yield* desk.open("first", githubModule)
        yield* pass(1000)
        yield* desk.open("slack 1", slackModule)
        yield* pass(5000)
        assert.deepStrictEqual(desk.sentAt, [0, 6000])
        yield* desk.open("slack 2", slackModule)
        yield* pass(noticeWindowMillis - 1)
        assert.deepStrictEqual(desk.sentAt, [0, 6000])
        yield* pass(1)
        assert.deepStrictEqual(desk.sentAt, [0, 6000, 6000 + noticeWindowMillis])
        assert.deepStrictEqual(desk.sent[2]?.waits, ["approval:first", "approval:slack 1", "approval:slack 2"])
      }),
    ),
  )

  it.effect("a steady stream of short holds on several gates never passes the budget", () =>
    withDesk((desk) =>
      Effect.gen(function* () {
        const modules = [slackModule, cloudflareModule, githubModule, railwayModule]
        for (let i = 0; i < 100; i++) {
          yield* desk.open(`ask ${i}`, modules[i % modules.length] ?? slackModule)
          yield* pass(3000)
        }
        assert.isAbove(desk.sent.length, noticesPerWindow)
        desk.sentAt.forEach((at, i) => {
          const before = desk.sentAt[i - noticesPerWindow]
          if (before !== undefined) assert.isAtLeast(at - before, noticeWindowMillis)
        })
      }),
    ),
  )

  it.effect("an ask that joins while pendingIds is in flight and appears in the batch is not announced a second time", () =>
    withDesk((desk) =>
      Effect.gen(function* () {
        yield* desk.open("first", githubModule)
        yield* pass(1000)
        yield* desk.open("github", githubModule)
        const gate = yield* Deferred.make<void>()
        desk.pauseReads.push(gate)
        yield* pass(noticeWindowMillis - 1000)
        // Batch is due and blocked inside pendingIds; a Slack ask joins before pendingIds returns.
        yield* desk.open("slack", slackModule)
        yield* Deferred.succeed(gate, undefined)
        yield* settle
        assert.deepStrictEqual(desk.sentAt, [0, noticeWindowMillis])
        assert.deepStrictEqual(desk.sent[1]?.waits, ["approval:first", "approval:github", "approval:slack"])
        yield* pass(3 * noticeWindowMillis)
        assert.lengthOf(desk.sent, 2)
      }),
    ),
  )
})
