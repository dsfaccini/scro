import { PassThrough } from "node:stream"
import { BunServices, BunTerminal } from "@effect/platform-bun"
import { assert, it } from "@effect/vitest"
import { Context, Effect, Fiber, Layer, Redacted, Terminal } from "effect"
import { TestClock } from "effect/testing"
import { KeyInput } from "./key-input"

/** A terminal on stdin for the test: `echoed` is what the person typed while raw mode was off. */
const terminalOnStdin = Effect.acquireRelease(
  Effect.sync(() => {
    const before = Object.getOwnPropertyDescriptor(process, "stdin")
    const stream = new PassThrough()
    const state = { raw: false, echoed: "" }
    const stdin = Object.assign(stream, {
      isTTY: true,
      setRawMode: (raw: boolean) => {
        state.raw = raw
      },
    })
    Object.defineProperty(process, "stdin", { configurable: true, value: stdin })
    return { before, state, stream }
  }),
  ({ before }) =>
    Effect.sync(() => {
      if (before !== undefined) Object.defineProperty(process, "stdin", before)
    }),
)

/** `KeyInput` on Effect's own terminal, which prints nothing here. */
const keyInput = KeyInput.layer.pipe(
  Layer.provide(
    Layer.effect(
      Terminal.Terminal,
      Effect.map(BunTerminal.make(), (terminal) => Terminal.make({ ...terminal, display: () => Effect.void })),
    ),
  ),
  Layer.provide(BunServices.layer),
)

/** Lets the events of the stream and the fibers run; the test clock stands still. */
const settle = Effect.promise(async () => {
  for (let turn = 0; turn < 20; turn++) await new Promise((resolve) => setImmediate(resolve))
})

/** A person at a terminal who has just answered a prompt, as the wizard leaves it. */
const afterPrompt = Effect.gen(function* () {
  const { state, stream } = yield* terminalOnStdin
  const type = (text: string) =>
    Effect.andThen(
      Effect.sync(() => {
        if (!state.raw) state.echoed += text
        stream.write(text)
      }),
      settle,
    )
  const keys = Context.get(yield* Layer.build(keyInput), KeyInput)
  const label = yield* Effect.forkChild(keys.text("Label"))
  yield* settle
  yield* type("work\r")
  assert.strictEqual(yield* Fiber.join(label), "work")
  return { keys, state, type }
})

it.effect("muted: the hidden prompt right after it reads the key and does not echo it", () =>
  Effect.gen(function* () {
    const { keys, state, type } = yield* afterPrompt
    yield* keys.muted(Effect.void)
    const hidden = yield* Effect.forkChild(keys.hidden("Key"))
    yield* settle
    yield* type("not-a-key\r")
    assert.strictEqual(state.echoed, "")
    assert.strictEqual(Redacted.value(yield* Fiber.join(hidden)), "not-a-key")
  }).pipe(Effect.scoped),
)

it.effect("muted: does not echo what the person types, and says they typed", () =>
  Effect.gen(function* () {
    const { keys, state, type } = yield* afterPrompt
    const muted = yield* Effect.forkChild(keys.muted(Effect.sleep("1 second")))
    yield* settle
    yield* TestClock.adjust("500 millis")
    yield* type("not-a-key\r")
    assert.strictEqual(state.echoed, "")
    yield* TestClock.adjust("1 second")
    assert.isTrue((yield* Fiber.join(muted)).typed)
    assert.isFalse((yield* keys.muted(Effect.void)).typed)
  }).pipe(Effect.scoped),
)

it.effect("muted: Ctrl-C stops it", () =>
  Effect.gen(function* () {
    const { keys, type } = yield* afterPrompt
    const muted = yield* Effect.forkChild(Effect.flip(keys.muted(Effect.never)))
    yield* settle
    yield* TestClock.adjust("500 millis")
    yield* type("\u0003")
    const error = yield* Fiber.join(muted)
    assert.strictEqual(error.reason, "stopped")
  }).pipe(Effect.scoped),
)
