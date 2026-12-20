import { Context, Deferred, Effect, Layer, type Scope } from "effect"

/**
 * In-process wake-ups for held authorize calls. A held call listens on its
 * approval; whoever decides the approval wakes it. Nothing polls SQLite.
 *
 * It also knows which approvals an authorize call holds on right now, from
 * the moment the call opens or joins the approval until it has its answer. A
 * pending approval no call holds on is one the agent stopped waiting for.
 */
export class ApprovalSignals extends Context.Service<
  ApprovalSignals,
  {
    /** A deferred that completes when `wake(id)` runs. Listening ends with the scope. */
    listen(id: string): Effect.Effect<Deferred.Deferred<void>, never, Scope.Scope>
    wake(id: string): Effect.Effect<void>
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
    hold(id: string): Effect.Effect<void, never, Scope.Scope>
    /** Whether an authorize call holds on approval `id` now. */
    held(id: string): Effect.Effect<boolean>
    /** Completes once no authorize call holds on approval `id`; at once when none does. */
    released(id: string): Effect.Effect<void>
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
    const holds = new Map<string, { count: number; readonly done: Deferred.Deferred<void> }>()
    let nextListen = Deferred.makeUnsafe<void>()
    let ended = false
    return ApprovalSignals.of({
      listen: (id) =>
        Effect.acquireRelease(
          Effect.suspend(() => {
            const deferred = Deferred.makeUnsafe<void>()
            if (ended) Deferred.doneUnsafe(deferred, Effect.void)
            const set = listeners.get(id) ?? new Set()
            set.add(deferred)
            listeners.set(id, set)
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
      wake: (id) =>
        Effect.forEach(listeners.get(id) ?? [], (deferred) => Deferred.succeed(deferred, undefined), {
          discard: true,
        }),
      listening: Effect.sync(() => [...listeners.values()].reduce((n, set) => n + set.size, 0)),
      heldCount: Effect.sync(() => [...holds.values()].reduce((n, entry) => n + entry.count, 0)),
      stopping: Effect.sync(() => ended),
      nextListen: Effect.sync(() => nextListen),
      hold: (id) =>
        Effect.acquireRelease(
          Effect.sync(() => {
            const entry = holds.get(id)
            if (entry === undefined) holds.set(id, { count: 1, done: Deferred.makeUnsafe<void>() })
            else entry.count++
          }),
          () =>
            Effect.suspend(() => {
              const entry = holds.get(id)
              if (entry === undefined) return Effect.void
              entry.count--
              if (entry.count > 0) return Effect.void
              holds.delete(id)
              return Deferred.succeed(entry.done, undefined)
            }),
        ),
      held: (id) => Effect.sync(() => holds.has(id)),
      released: (id) =>
        Effect.suspend(() => {
          const entry = holds.get(id)
          return entry === undefined ? Effect.void : Deferred.await(entry.done)
        }),
      endHolds: Effect.suspend(() => {
        ended = true
        return Effect.forEach([...listeners.values()].flatMap((set) => [...set]), (deferred) => Deferred.succeed(deferred, undefined), {
          discard: true,
        })
      }),
    })
  })
}
