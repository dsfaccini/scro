import { Context, Deferred, Effect, Layer, type Scope } from "effect"

/** Identifies the agent session holding an approval or CLI wait listener. */
export interface SignalSession {
  readonly agentId: string
  readonly instanceId: string | null
}

const sessionKey = (session: SignalSession): string =>
  `${session.agentId.toLowerCase()}\0${session.instanceId ?? ""}`

/** Maximum concurrent CLI long-poll waiters allowed per `(agentId, instanceId)` session. */
export const maxCliWaitersPerSession = 16

/**
 * In-process wake-ups for held authorize calls, CLI `wait`/`reply --wait`
 * listeners, and waiting-list change subscribers.
 *
 * It also knows which approvals an authorize call holds on right now, from
 * the moment the call opens or joins the approval until it has its answer. A
 * pending approval no call holds on is one the agent stopped waiting for,
 * unless a `cliWaiter` is actively registered on it.
 */
export class ApprovalSignals extends Context.Service<
  ApprovalSignals,
  {
    /** A deferred that completes when `wake(id)` runs. Listening ends with the scope. */
    listen(id: string, options?: { readonly silent?: boolean }): Effect.Effect<Deferred.Deferred<void>, never, Scope.Scope>
    /** Signals `nextListen` for a listener previously registered with `{ silent: true }`. */
    readonly announceListen: Effect.Effect<void>
    /** Registers a scoped CLI waiter (used by `approval wait` / `reply --wait` and bundle long-polls). */
    cliWait(id: string, session?: SignalSession): Effect.Effect<Deferred.Deferred<void>, never, Scope.Scope>
    /** Whether a CLI waiter is actively registered on `id`. */
    hasCliWaiter(id: string): Effect.Effect<boolean>
    wake(id: string): Effect.Effect<void>
    /**
     * Immediately wakes every held authorize call and CLI waiter belonging to
     * `(agentId, instanceId)` without changing sibling turn states. Breaks
     * parallel tool-call deadlocks in <100ms when one item enters
     * `waiting_for_agent`.
     */
    releaseSessionHolds(agentId: string, instanceId: string | null): Effect.Effect<number>
    /** How many held calls are listening, over every approval. */
    readonly listening: Effect.Effect<number>
    /** How many authorize calls hold on an approval right now. */
    readonly heldCount: Effect.Effect<number>
    /** Whether `endHolds` has run because the gate process is stopping. */
    readonly stopping: Effect.Effect<boolean>
    /**
     * A deferred that completes at the next `listen` on any approval. Tests
     * wait on it for a call to reach its hold, the moment its approval exists.
     */
    readonly nextListen: Effect.Effect<Deferred.Deferred<void>>
    /** Marks approval `id` as held by one more authorize call until the scope closes. */
    hold(id: string, session?: SignalSession): Effect.Effect<void, never, Scope.Scope>
    /** Whether an authorize call holds on approval `id` now. */
    held(id: string): Effect.Effect<boolean>
    /** Completes once no authorize call holds on approval `id`; at once when none does. */
    released(id: string): Effect.Effect<void>
    /** Current monotonically increasing waiting-change sequence number. */
    readonly waitingSeq: Effect.Effect<number>
    /** Subscribes to waiting/turn-state change ticks (with the new sequence number). */
    subscribeWaiting(listener: (seq: number) => void): Effect.Effect<void, never, Scope.Scope>
    /** Emits a waiting/turn-state change tick to all active subscribers. */
    readonly emitWaiting: Effect.Effect<void>
    /**
     * Wakes every listener and every later one as soon as it listens: the
     * server is stopping. A held call then answers with its approval as it
     * stands, a deny while it is pending.
     */
    readonly endHolds: Effect.Effect<void>
  }
>()("@scro/web/server/approvals/signals/ApprovalSignals") {
  static readonly layer = Layer.sync(ApprovalSignals, () => {
    const listeners = new Map<string, Set<Deferred.Deferred<void>>>()
    const cliWaiters = new Map<string, Set<Deferred.Deferred<void>>>()
    const cliWaiterCounts = new Map<string, number>()
    const holds = new Map<string, { count: number; readonly done: Deferred.Deferred<void> }>()
    const sessionIds = new Map<string, Set<string>>()
    const idSessions = new Map<string, Set<string>>()
    const waitingSubscribers = new Set<(seq: number) => void>()
    let waitingSeq = 0
    let nextListen = Deferred.makeUnsafe<void>()
    let ended = false

    const trackSession = (id: string, session: SignalSession | undefined) => {
      if (session === undefined) return
      const key = sessionKey(session)
      const ids = sessionIds.get(key) ?? new Set<string>()
      ids.add(id)
      sessionIds.set(key, ids)
      const keys = idSessions.get(id) ?? new Set<string>()
      keys.add(key)
      idSessions.set(id, keys)
    }

    const untrackIfIdle = (id: string) => {
      if (holds.has(id) || cliWaiters.has(id)) return
      const keys = idSessions.get(id)
      if (keys === undefined) return
      for (const key of keys) {
        const ids = sessionIds.get(key)
        ids?.delete(id)
        if (ids?.size === 0) sessionIds.delete(key)
      }
      idSessions.delete(id)
    }

    const notifyWaiting = () => {
      waitingSeq++
      const seq = waitingSeq
      for (const fn of waitingSubscribers) {
        try {
          fn(seq)
        } catch {
          // A disconnected subscriber must not block wakes.
        }
      }
    }

    const wakeId = (id: string) =>
      Effect.gen(function* () {
        const targets = [
          ...(listeners.get(id) ?? []),
          ...(cliWaiters.get(id) ?? []),
        ]
        yield* Effect.forEach(targets, (deferred) => Deferred.succeed(deferred, undefined), {
          discard: true,
        })
        notifyWaiting()
      })

    return ApprovalSignals.of({
      listen: (id, options) =>
        Effect.acquireRelease(
          Effect.suspend(() => {
            const deferred = Deferred.makeUnsafe<void>()
            if (ended) Deferred.doneUnsafe(deferred, Effect.void)
            const set = listeners.get(id) ?? new Set()
            set.add(deferred)
            listeners.set(id, set)
            if (options?.silent === true) return Effect.succeed(deferred)
            const listened = nextListen
            nextListen = Deferred.makeUnsafe<void>()
            return Effect.as(Deferred.succeed(listened, undefined), deferred)
          }),
          (deferred) =>
            Effect.sync(() => {
              const set = listeners.get(id)
              set?.delete(deferred)
              if (set?.size === 0) listeners.delete(id)
            }),
        ),
      announceListen: Effect.suspend(() => {
        const listened = nextListen
        nextListen = Deferred.makeUnsafe<void>()
        return Deferred.succeed(listened, undefined).pipe(Effect.asVoid)
      }),
      cliWait: (id, session) =>
        Effect.acquireRelease(
          Effect.suspend(() => {
            const deferred = Deferred.makeUnsafe<void>()
            const skey = session === undefined ? undefined : sessionKey(session)
            if (ended) {
              Deferred.doneUnsafe(deferred, Effect.void)
            } else if (skey !== undefined && (cliWaiterCounts.get(skey) ?? 0) >= maxCliWaitersPerSession) {
              // Fail-soft cap: immediately resolve excess concurrent CLI waiters instead of growing unboundedly.
              Deferred.doneUnsafe(deferred, Effect.void)
              return Effect.succeed(deferred)
            }
            const set = cliWaiters.get(id) ?? new Set()
            set.add(deferred)
            cliWaiters.set(id, set)
            if (skey !== undefined) cliWaiterCounts.set(skey, (cliWaiterCounts.get(skey) ?? 0) + 1)
            trackSession(id, session)
            const listened = nextListen
            nextListen = Deferred.makeUnsafe<void>()
            return Effect.as(Deferred.succeed(listened, undefined), deferred)
          }),
          (deferred) =>
            Effect.sync(() => {
              const set = cliWaiters.get(id)
              const removed = set?.delete(deferred) ?? false
              if (set?.size === 0) cliWaiters.delete(id)
              if (removed && session !== undefined) {
                const skey = sessionKey(session)
                const next = (cliWaiterCounts.get(skey) ?? 1) - 1
                if (next <= 0) cliWaiterCounts.delete(skey)
                else cliWaiterCounts.set(skey, next)
              }
              untrackIfIdle(id)
            }),
        ),
      hasCliWaiter: (id) => Effect.sync(() => (cliWaiters.get(id)?.size ?? 0) > 0),
      wake: wakeId,
      releaseSessionHolds: (agentId, instanceId) =>
        Effect.gen(function* () {
          const key = sessionKey({ agentId, instanceId })
          const ids = [...(sessionIds.get(key) ?? [])]
          let wokenCount = 0
          for (const id of ids) {
            const targets = [
              ...(listeners.get(id) ?? []),
              ...(cliWaiters.get(id) ?? []),
            ]
            wokenCount += targets.length
            yield* Effect.forEach(targets, (deferred) => Deferred.succeed(deferred, undefined), {
              discard: true,
            })
          }
          notifyWaiting()
          return wokenCount
        }),
      listening: Effect.sync(
        () =>
          [...listeners.values()].reduce((n, set) => n + set.size, 0) +
          [...cliWaiters.values()].reduce((n, set) => n + set.size, 0),
      ),
      heldCount: Effect.sync(() => [...holds.values()].reduce((n, entry) => n + entry.count, 0)),
      stopping: Effect.sync(() => ended),
      nextListen: Effect.sync(() => nextListen),
      hold: (id, session) =>
        Effect.acquireRelease(
          Effect.sync(() => {
            const entry = holds.get(id)
            if (entry === undefined) holds.set(id, { count: 1, done: Deferred.makeUnsafe<void>() })
            else entry.count++
            trackSession(id, session)
          }),
          () =>
            Effect.suspend(() => {
              const entry = holds.get(id)
              if (entry === undefined) return Effect.void
              entry.count--
              if (entry.count > 0) return Effect.void
              holds.delete(id)
              untrackIfIdle(id)
              return Deferred.succeed(entry.done, undefined)
            }),
        ),
      held: (id) => Effect.sync(() => holds.has(id) || (cliWaiters.get(id)?.size ?? 0) > 0),
      released: (id) =>
        Effect.suspend(() => {
          const entry = holds.get(id)
          return entry === undefined ? Effect.void : Deferred.await(entry.done)
        }),
      waitingSeq: Effect.sync(() => waitingSeq),
      subscribeWaiting: (listener) =>
        Effect.acquireRelease(
          Effect.sync(() => {
            waitingSubscribers.add(listener)
          }),
          () =>
            Effect.sync(() => {
              waitingSubscribers.delete(listener)
            }),
        ),
      emitWaiting: Effect.sync(notifyWaiting),
      endHolds: Effect.suspend(() => {
        ended = true
        const all = [
          ...[...listeners.values()].flatMap((set) => [...set]),
          ...[...cliWaiters.values()].flatMap((set) => [...set]),
        ]
        notifyWaiting()
        return Effect.forEach(all, (deferred) => Deferred.succeed(deferred, undefined), {
          discard: true,
        })
      }),
    })
  })
}
