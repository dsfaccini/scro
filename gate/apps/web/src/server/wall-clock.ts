/**
 * Wall-clock deadline helpers resilient to OS suspend/sleep.
 *
 * Node/libuv timers pause while the host sleeps, so a single long
 * `Effect.timeoutOption(duration)` or `Effect.sleep(duration)` grants fresh
 * waiting time after wake. Slicing sleeps to at most `tickMs` and comparing
 * against `Clock.currentTimeMillis` ensures a waiter exits within one tick
 * once the original wall-clock deadline has passed, while staying deterministic
 * under Effect's `TestClock`.
 */
import { Clock, Effect, Option } from "effect"

/** Default slice length for wall-clock deadline polling. */
export const defaultWallClockTickMs = 1_000

/** Sleeps in slices of at most `tickMs` until `Clock.currentTimeMillis >= deadlineMs`. */
export const sleepUntilWallClock = (
  deadlineMs: number,
  tickMs = defaultWallClockTickMs,
): Effect.Effect<void> =>
  Effect.gen(function* () {
    if (!Number.isFinite(deadlineMs)) return
    const stepMs = Number.isFinite(tickMs) && tickMs > 0 ? Math.max(1, tickMs) : defaultWallClockTickMs
    for (;;) {
      const now = yield* Clock.currentTimeMillis
      if (now >= deadlineMs) return
      yield* Effect.sleep(Math.min(deadlineMs - now, stepMs))
    }
  })

/**
 * Races `wait` against a wall-clock deadline captured once at start
 * (`now + durationMs`). Returns `Option.some(value)` if `wait` completes first,
 * or `Option.none()` immediately when `durationMs` is not finite or `<= 0`, or
 * on the first tick where `Clock.currentTimeMillis >= deadlineMs`.
 */
export const awaitUntilWallClock = <A, E, R>(
  durationMs: number,
  wait: Effect.Effect<A, E, R>,
  tickMs = defaultWallClockTickMs,
): Effect.Effect<Option.Option<A>, E, R> =>
  Effect.gen(function* () {
    if (!Number.isFinite(durationMs) || !(durationMs > 0)) return Option.none<A>()
    const deadlineMs = (yield* Clock.currentTimeMillis) + durationMs
    return yield* Effect.raceFirst(
      Effect.map(wait, Option.some),
      Effect.as(sleepUntilWallClock(deadlineMs, tickMs), Option.none<A>()),
    )
  })
