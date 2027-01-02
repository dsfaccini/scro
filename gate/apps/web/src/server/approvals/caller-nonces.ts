/**
 * The nonces of approvals whose caller minted the nonce the person signs, such
 * as an SSH login (`ApprovalPages.callerNonce`). The proxy process verifies
 * the assertion against its own nonce, so the approval is worth signing only
 * while that caller waits. Held in memory: an approval without an entry has no
 * caller left, and its ceremony refuses.
 */
import { Context, Effect, Layer, Option, type Scope } from "effect"

export interface CallerNonce {
  /** 32 bytes, base64url. */
  readonly nonce: string
  /** What the caller's machine says about itself, unverified. It is shown and never stored or logged. */
  readonly hint?: string | undefined
}

export class CallerNonces extends Context.Service<
  CallerNonces,
  {
    /** Holds the caller's nonce for approval `id` until the scope closes. */
    hold(id: string, caller: CallerNonce): Effect.Effect<void, never, Scope.Scope>
    find(id: string): Effect.Effect<Option.Option<CallerNonce>>
  }
>()("@scro/web/server/approvals/caller-nonces/CallerNonces") {
  static readonly layer = Layer.sync(CallerNonces, () => {
    const held = new Map<string, CallerNonce>()
    return CallerNonces.of({
      hold: (id, caller) =>
        Effect.acquireRelease(
          Effect.sync(() => {
            held.set(id, caller)
          }),
          () =>
            Effect.sync(() => {
              held.delete(id)
            }),
        ),
      find: (id) => Effect.sync(() => Option.fromUndefinedOr(held.get(id))),
    })
  })
}
