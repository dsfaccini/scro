import { assert, describe, it } from "@effect/vitest"
import { Context, Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import { appLayer } from "../app-layer"
import { WebConfig } from "../config"
import { GateFence } from "../fence"
import { Gates } from "../gate-registry"
import { ProxyVaultState, type LockedBy, type VaultState } from "../proxy-vault-state"
import { initialMemory, lockAlertPoller, nextAlerts, rollbackAlert, securityNotice } from "./lock-alerts"
import { type Notice, Notifier } from "./notifier"

const minute = 60_000
const hour = 60 * minute

/** RFC 3339 in UTC, whole seconds, as the proxy process writes it. */
const iso = (millis: number) => new Date(millis).toISOString().replace(/\.\d{3}Z$/, "Z")

const unlocked = (since: number, windowEndsAt: number): VaultState => ({
  vault: "unlocked",
  since: iso(since),
  window_ends_at: iso(windowEndsAt),
  locked_by: null,
})
const locked = (since: number, lockedBy: LockedBy): VaultState => ({
  vault: "locked",
  since: iso(since),
  window_ends_at: null,
  locked_by: lockedBy,
})

/**
 * The poller over a vault state the test sets, `None` for a failed poll, and
 * a notifier that records each notice. The first poll runs at time 0; each
 * `after` moves the test clock, and a poll runs every minute.
 */
const poller = (first: Option.Option<VaultState>, vaultUrl: string | null = "https://vault.example.com/") =>
  Effect.gen(function* () {
    const sent: Array<Notice> = []
    const vault = { state: first }
    const base = appLayer(
      Layer.effect(
        WebConfig,
        WebConfig.make({
          origin: "https://scro.example.com",
          databasePath: ":memory:",
          ...(vaultUrl === null ? {} : { vaultUrl }),
        }),
      ),
      { vaultState: ProxyVaultState.layerFixed(() => vault.state), gates: Layer.succeed(Gates, []) },
    ).pipe(Layer.flatMap((ctx) => Layer.succeedContext(Context.omit(GateFence)(ctx))))
    yield* Layer.build(
      lockAlertPoller.pipe(
        Layer.provide(Layer.succeed(Notifier, Notifier.of({ notify: (notice) => Effect.sync(() => void sent.push(notice)), notifyDevice: () => Effect.void }))),
        Layer.provide(base),
      ),
    )
    yield* TestClock.adjust(0)
    return {
      set: (state: Option.Option<VaultState>) => {
        vault.state = state
      },
      after: (millis: number) => TestClock.adjust(millis),
      titles: () => sent.map((notice) => notice.title),
      sent,
    }
  })

describe("pending passkey changes (C289)", () => {
  const change = {
    id: "AAAAAAAAAAAAAAAAAAAAAA",
    kind: "passkey.remove" as const,
    target_name: "YubiKey",
    signer_name: "iPhone",
    started_at: iso(0),
    earliest_finish_at: iso(24 * hour),
  }
  const ntfyNamesNoPasskey = (notices: ReadonlyArray<Notice>) =>
    notices.every((n) => n.ntfy !== undefined && !`${n.ntfy.title} ${n.ntfy.body}`.includes("YubiKey") && !`${n.ntfy.title} ${n.ntfy.body}`.includes("iPhone"))

  it("labels recovery role changes and keeps passkey names out of ntfy", () => {
    const start = securityNotice({ ...change, kind: "passkey.recovery_enable" }, "started")
    const revoke = securityNotice({ ...change, kind: "passkey.recovery_disable" }, "started")
    assert.strictEqual(start.title, "iPhone started turning on the recovery role for YubiKey")
    assert.strictEqual(revoke.title, "iPhone started turning off the recovery role for YubiKey")
    for (const alert of [start, revoke]) {
      assert.strictEqual(alert.everyDevice, true)
      assert.notInclude(JSON.stringify(alert.ntfy), "YubiKey")
    }
  })

  it.effect("notify every device at the start, 12 h before the finish, at the finish and at the outcome; ntfy names no passkey", () =>
    Effect.gen(function* () {
      const state = (changes: ReadonlyArray<typeof change>) => Option.some({ ...unlocked(0, 100 * hour), security_changes: changes })
      const alerts = yield* poller(state([change]))
      assert.deepStrictEqual(alerts.titles(), ["iPhone started removing passkey YubiKey"])
      assert.deepInclude(alerts.sent[0], { kind: "lock", everyDevice: true, body: "It can finish after 1970-01-02 00:00 UTC. Not you? Cancel it on the vault page.", url: "https://vault.example.com" })
      yield* alerts.after(12 * hour - minute)
      assert.strictEqual(alerts.sent.length, 1)
      yield* alerts.after(minute)
      yield* alerts.after(12 * hour)
      alerts.set(state([]))
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles(), [
        "iPhone started removing passkey YubiKey",
        "12 h left to cancel: iPhone removing passkey YubiKey",
        "A passkey change can finish now: iPhone removing passkey YubiKey",
        "A passkey change ended: iPhone removing passkey YubiKey",
      ])
      assert.isTrue(ntfyNamesNoPasskey(alerts.sent))
      assert.include(alerts.sent[0]?.ntfy?.body ?? "", "anyone who knows this topic can post to it")
    }),
  )

  it.effect("a change first seen within 12 h of its finish gets no 12 h notice, and a read without the list ends nothing", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.some({ ...unlocked(0, 100 * hour), security_changes: [{ ...change, earliest_finish_at: iso(2 * minute) }] }))
      yield* alerts.after(2 * minute)
      alerts.set(Option.some(unlocked(0, 100 * hour)))
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles(), ["iPhone started removing passkey YubiKey", "A passkey change can finish now: iPhone removing passkey YubiKey"])
    }),
  )

  it.effect("a pending add's notices never carry the name of the passkey it adds", () =>
    Effect.gen(function* () {
      const add = { ...change, kind: "passkey.add" as const, target_name: "Verified by scro" }
      const state = (changes: ReadonlyArray<typeof add>) => Option.some({ ...unlocked(0, 100 * hour), security_changes: changes })
      const alerts = yield* poller(state([add]))
      yield* alerts.after(24 * hour)
      alerts.set(state([]))
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles(), [
        "iPhone started adding a passkey",
        "12 h left to cancel: iPhone adding a passkey",
        "A passkey change can finish now: iPhone adding a passkey",
        "A passkey change ended: iPhone adding a passkey",
      ])
      assert.isTrue(alerts.sent.every((n) => !JSON.stringify(n).includes("Verified by scro")))
    }),
  )
})

describe("the rollback witness (C281)", () => {
  it("alerts when state_seq or the audit record count is below the one kept, and not on the first read", () => {
    const kept = { stateSeq: 12, auditRecords: 40 }
    assert.isUndefined(rollbackAlert(undefined, { stateSeq: 0, auditRecords: 0 }, 0))
    assert.isUndefined(rollbackAlert(kept, kept, 0))
    assert.isUndefined(rollbackAlert(kept, { stateSeq: 13, auditRecords: 41 }, 0))
    assert.strictEqual(rollbackAlert(kept, { stateSeq: 9, auditRecords: 40 }, 0)?.title, "The vault's files went back")
    assert.deepStrictEqual(rollbackAlert(kept, { stateSeq: 12, auditRecords: 30 }, 0), {
      waits: [],
      title: "The vault's files went back",
      body:
        "state_seq went from 12 to 12 and the audit log from 40 to 30 records, seen 1970-01-01 00:00 UTC. " +
        "Someone restored or cut the proxy process's files. Not you? Lock the vault and check its passkeys.",
    })
  })

  it.effect("a lower value sends one alert to every device, while locked too, and the next read keeps it", () =>
    Effect.gen(function* () {
      const at = (state: VaultState, stateSeq: number, auditRecords: number) => Option.some({ ...state, state_seq: stateSeq, audit_records: auditRecords })
      const alerts = yield* poller(at(unlocked(0, 30 * hour), 12, 40))
      alerts.set(at(unlocked(0, 30 * hour), 13, 41))
      yield* alerts.after(minute)
      alerts.set(at(locked(2 * minute, "start"), 9, 30))
      yield* alerts.after(minute)
      alerts.set(at(locked(2 * minute, "start"), 9, 30))
      yield* alerts.after(minute)
      const rolled = alerts.sent.filter((notice) => notice.title === "The vault's files went back")
      assert.strictEqual(rolled.length, 1)
      assert.deepInclude(rolled[0], { kind: "lock", waits: [], url: "https://vault.example.com" })
      assert.include(rolled[0]?.body ?? "", "state_seq went from 13 to 9 and the audit log from 41 to 30 records")
      // A failed read checks nothing.
      alerts.set(Option.none())
      yield* alerts.after(minute)
      assert.strictEqual(alerts.sent.filter((notice) => notice.title === "The vault's files went back").length, 1)
    }),
  )
})

describe("lock alerts", () => {
  it.effect("warn once when the window has an hour left, and again after an extend", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.some(unlocked(0, 3 * hour)))
      yield* alerts.after(2 * hour - minute)
      assert.deepStrictEqual(alerts.titles(), [])
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.sent, [
        {
          kind: "lock",
          waits: [`vault:window@${iso(3 * hour)}`],
          title: "The vault locks in 60 min",
          body: "Its window ends at 1970-01-01 03:00 UTC. Extend it on the vault page.",
          url: "https://vault.example.com",
        },
      ])
      yield* alerts.after(30 * minute)
      assert.lengthOf(alerts.sent, 1)

      // At 2:30 an extend moves window_ends_at to 5:30, which arms the warning again.
      alerts.set(Option.some(unlocked(0, 5 * hour + 30 * minute)))
      yield* alerts.after(2 * hour - minute)
      assert.lengthOf(alerts.sent, 1)
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles(), ["The vault locks in 60 min", "The vault locks in 60 min"])

      // At 4:31, a window that ends within the hour warns at the first poll that sees it.
      alerts.set(Option.some(unlocked(4 * hour + 30 * minute, 5 * hour + 16 * minute)))
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles().slice(2), ["The vault locks in 45 min"])
    }),
  )

  for (const [lockedBy, title, body] of [
    ["window", "The vault locked: its window ended", "Locked since 1970-01-01 00:00 UTC. Unlock it on the vault page."],
    [
      "start",
      "The vault locked: the proxy process restarted",
      "The proxy process restarted at 1970-01-01 00:00 UTC, and no upgrade announced it. Find out why before you unlock.",
    ],
    [
      "upgrade",
      "The vault locked: upgrade",
      "Locked by the upgrade at 1970-01-01 00:00 UTC. Unlock it on the vault page.",
    ],
    [
      "error",
      "The vault locked after a failed write",
      "The proxy process locked it at 1970-01-01 00:00 UTC when it could not write its audit log or state. Check its log, then unlock on the vault page.",
    ],
  ] as const) {
    it.effect(`announce a lock by ${lockedBy} at the gate's first poll, then every 6 h while it holds`, () =>
      Effect.gen(function* () {
        const alerts = yield* poller(Option.some(locked(0, lockedBy)))
        assert.deepStrictEqual(alerts.sent, [{ kind: "lock", waits: [`vault:locked@${iso(0)}`], title, body, url: "https://vault.example.com" }])
        yield* alerts.after(6 * hour - minute)
        assert.lengthOf(alerts.sent, 1)
        yield* alerts.after(minute)
        assert.deepStrictEqual(alerts.titles(), [title, title])
        yield* alerts.after(6 * hour - minute)
        assert.lengthOf(alerts.sent, 2)

        // A new lock, with a new since, is announced at once.
        alerts.set(Option.some(unlocked(12 * hour, 24 * hour)))
        yield* alerts.after(minute)
        alerts.set(Option.some(locked(12 * hour + minute, lockedBy)))
        yield* alerts.after(minute)
        assert.deepStrictEqual(alerts.titles(), [title, title, title])
      }),
    )
  }

  it.effect("announce a planned upgrade lock with its version", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(
        Option.some({ vault: "locked", since: iso(0), window_ends_at: null, locked_by: "upgrade", upgrade_version: "v0.3.2" }),
      )
      assert.deepStrictEqual(alerts.sent, [
        {
          kind: "lock",
          waits: [`vault:locked@${iso(0)}`],
          title: "The vault locked: upgrade to v0.3.2",
          body: "Locked by the upgrade to v0.3.2 at 1970-01-01 00:00 UTC. Unlock it on the vault page.",
          url: "https://vault.example.com",
        },
      ])
    }),
  )

  for (const [lockedBy, title] of [
    ["passkey", "The vault was locked with a passkey"],
    ["local", "The vault was locked on the proxy VM"],
  ] as const) {
    it.effect(`announce a lock by ${lockedBy} once`, () =>
      Effect.gen(function* () {
        const alerts = yield* poller(Option.some(unlocked(0, 12 * hour)))
        alerts.set(Option.some(locked(30 * 1000, lockedBy)))
        yield* alerts.after(minute)
        assert.deepStrictEqual(alerts.sent, [
          { kind: "lock", waits: [`vault:locked@${iso(30 * 1000)}`], title, body: "Locked at 1970-01-01 00:00 UTC.", url: "https://vault.example.com" },
        ])
        yield* alerts.after(24 * hour)
        assert.lengthOf(alerts.sent, 1)
      }),
    )
  }

  it.effect("announce nothing for a setup lock or an uninitialized vault", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.some({ vault: "uninitialized", since: iso(0), window_ends_at: null, locked_by: null }))
      yield* alerts.after(hour)
      alerts.set(Option.some(locked(hour, "setup")))
      yield* alerts.after(7 * hour)
      assert.deepStrictEqual(alerts.titles(), [])
    }),
  )

  it.effect("announce the proxy process unreachable after 3 failed polls, every 6 h, apart from a lock", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.none())
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles(), [])
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.sent, [
        {
          kind: "lock",
          waits: ["vault:unreachable@0"],
          title: "scro cannot reach the proxy process",
          body: "No answer to the vault state read since 1970-01-01 00:00 UTC. Check the proxy process on its VM.",
          url: "https://vault.example.com",
        },
      ])
      yield* alerts.after(6 * hour - minute)
      assert.lengthOf(alerts.sent, 1)
      yield* alerts.after(minute)
      assert.lengthOf(alerts.sent, 2)

      // A poll that succeeds resets the count silently; the lock it finds is its own notice.
      alerts.set(Option.some(locked(0, "start")))
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles().slice(2), ["The vault locked: the proxy process restarted"])
      alerts.set(Option.none())
      yield* alerts.after(2 * minute)
      assert.lengthOf(alerts.sent, 3)
      alerts.set(Option.some(locked(0, "start")))
      yield* alerts.after(minute)
      alerts.set(Option.none())
      yield* alerts.after(2 * minute)
      assert.lengthOf(alerts.sent, 3)
      yield* alerts.after(minute)
      assert.deepStrictEqual(alerts.titles().slice(3), ["scro cannot reach the proxy process"])
    }),
  )

  it.effect("open the UI origin when no vault page is set", () =>
    Effect.gen(function* () {
      const alerts = yield* poller(Option.some(locked(0, "window")), null)
      assert.deepStrictEqual(
        alerts.sent.map((notice) => notice.url),
        ["https://scro.example.com"],
      )
    }),
  )

  it("tell two locks in the same second apart by their reason", () => {
    const first = nextAlerts(initialMemory, Option.some(locked(0, "passkey")), 0)
    const second = nextAlerts(first.memory, Option.some(locked(0, "error")), minute)
    assert.deepStrictEqual(
      [...first.alerts, ...second.alerts].map((alert) => alert.title),
      ["The vault was locked with a passkey", "The vault locked after a failed write"],
    )
  })
})
