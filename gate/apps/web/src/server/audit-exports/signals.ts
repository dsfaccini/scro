import { Context, Deferred, Effect, Layer, type Scope } from "effect"

/**
 * In-process wake-ups for agents polling `GET /v1/agent/audit-exports/:id?wait=N`.
 * Mirrors `ApprovalSignals` without polling SQLite.
 */
export class AuditExportSignals extends Context.Service<
  AuditExportSignals,
  {
    listen(id: string): Effect.Effect<Deferred.Deferred<void>, never, Scope.Scope>
    wake(id: string): Effect.Effect<void>
  }
>()("@scro/web/server/audit-exports/signals/AuditExportSignals") {
  static readonly layer = Layer.sync(AuditExportSignals, () => {
    const listeners = new Map<string, Set<Deferred.Deferred<void>>>()
    return AuditExportSignals.of({
      listen: (id) =>
        Effect.acquireRelease(
          Effect.sync(() => {
            const deferred = Deferred.makeUnsafe<void>()
            const set = listeners.get(id) ?? new Set()
            set.add(deferred)
            listeners.set(id, set)
            return deferred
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
    })
  })
}
