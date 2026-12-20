/** Test helper: runs an effect on a clock that moves only while it sleeps. */
import { Clock, Duration, Effect, Fiber } from "effect"

/**
 * Runs the CLI in a fiber on a clock that moves only while the CLI sleeps
 * between polls: each sleep wakes at its own end, and no time passes while a
 * read is in flight, however slow the machine.
 */
export const driven = <A, E, R>(run: Effect.Effect<A, E, R>) =>
  Effect.gen(function* () {
    let now = 0
    const sleeping: Array<{ readonly until: number; readonly wake: () => void }> = []
    const clock: Clock.Clock = {
      currentTimeMillisUnsafe: () => now,
      currentTimeMillis: Effect.sync(() => now),
      currentTimeNanosUnsafe: () => BigInt(now) * 1_000_000n,
      currentTimeNanos: Effect.sync(() => BigInt(now) * 1_000_000n),
      monotonicTimeNanosUnsafe: () => BigInt(now) * 1_000_000n,
      monotonicTimeNanos: Effect.sync(() => BigInt(now) * 1_000_000n),
      sleep: (duration) =>
        Effect.callback<void>((resume) => {
          const entry = { until: now + Duration.toMillis(duration), wake: () => resume(Effect.void) }
          sleeping.push(entry)
          return Effect.sync(() => {
            const index = sleeping.indexOf(entry)
            if (index !== -1) sleeping.splice(index, 1)
          })
        }),
    }
    const fiber = yield* Effect.forkChild(run.pipe(Effect.provideService(Clock.Clock, clock)))
    while (fiber.pollUnsafe() === undefined) {
      sleeping.sort((a, b) => a.until - b.until)
      const next = sleeping.shift()
      if (next === undefined) yield* Effect.promise(() => new Promise((resolve) => setTimeout(resolve, 1)))
      else {
        now = Math.max(now, next.until)
        next.wake()
      }
    }
    return yield* Fiber.join(fiber)
  })
