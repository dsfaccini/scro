/** Test helper: a terminal where the person types from a script. */
import { type Cause, Effect, Layer, Option, Queue, Terminal } from "effect"

const named: Readonly<Record<string, string>> = { "\n": "return", "↓": "down", "↑": "up", " ": "space" }

/**
 * Types `keys` one character at a time, then quits as Ctrl-C does: `\n` is Enter, `↓` and `↑` the
 * arrows. `shown` is everything the prompts displayed.
 */
export const scriptedTerminal = (keys: string) => {
  const shown: Array<string> = []
  const layer = Layer.effect(
    Terminal.Terminal,
    Effect.gen(function* () {
      const typed = yield* Queue.unbounded<Terminal.UserInput, Cause.Done>()
      for (const key of keys) {
        yield* Queue.offer(typed, {
          input: "\n↓↑".includes(key) ? Option.none() : Option.some(key),
          key: { name: named[key] ?? key, ctrl: false, meta: false, shift: false },
        })
      }
      yield* Queue.end(typed)
      return Terminal.make({
        columns: Effect.succeed(100),
        rows: Effect.succeed(40),
        size: Effect.die("no resize in a script"),
        readInput: Effect.succeed(typed),
        readLine: Effect.die("no line read in a script"),
        display: (text) => Effect.sync(() => void shown.push(text)),
      })
    }),
  )
  return { layer, shown }
}
