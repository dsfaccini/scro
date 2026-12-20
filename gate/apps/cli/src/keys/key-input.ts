/**
 * Where `scro add-key` reads the key: a hidden prompt at the terminal, or
 * one line of stdin with `--stdin`. Never argv or the environment, which
 * other processes can read. And the clipboard, which it empties when the key
 * is on it.
 */
import { spawn } from "node:child_process"
import { createInterface } from "node:readline"
import { Context, Effect, Layer, Queue, Redacted, Schema, Terminal } from "effect"
import { Prompt } from "effect/cli"

/** What `muted` returns: the effect's value, and whether the person typed while it ran. */
export interface Muted<A> {
  readonly value: A
  readonly typed: boolean
}

/** The key could not be read: no terminal, or the person quit the prompt. */
export class KeyInputError extends Schema.TaggedError<KeyInputError>()("KeyInputError", {
  reason: Schema.Literals(["no_terminal", "stopped"]),
}) {}

export class KeyInput extends Context.Service<
  KeyInput,
  {
    /** Whether stdin is an interactive terminal. */
    readonly isTTY: boolean
    /** What the person types after `message`, echoed; optional `defaultValue` when the person presses Enter. */
    readonly text: (message: string, defaultValue?: string) => Effect.Effect<string, KeyInputError>
    /** What the person types after `message`, never echoed. */
    readonly hidden: (message: string) => Effect.Effect<Redacted.Redacted<string>, KeyInputError>
    /** One choice from a list that narrows as the person types (`Prompt.AutoComplete`). */
    readonly chooseAgent: (
      message: string,
      choices: ReadonlyArray<{ readonly title: string; readonly value: string }>,
    ) => Effect.Effect<string, KeyInputError>
    /** Yes/no confirmation at the terminal, defaulting to no. */
    readonly confirm: (message: string) => Effect.Effect<boolean, KeyInputError>
    /** The first line of stdin, without its line ending. */
    readonly line: Effect.Effect<Redacted.Redacted<string>>
    /** Stdin to its end, or its first `limit` + 1 bytes when it holds more. */
    readonly all: (limit: number) => Effect.Effect<Uint8Array<ArrayBuffer>>
    /**
     * Runs `effect` with the terminal's echo off, dropping what the person
     * types meanwhile, so a key pasted before its prompt neither shows nor
     * reaches the shell once scro exits. The keys that quit a prompt stop it.
     */
    readonly muted: <A, E, R>(effect: Effect.Effect<A, E, R>) => Effect.Effect<Muted<A>, E | KeyInputError, R>
  }
>()("@scro/cli/keys/KeyInput") {
  static readonly layer = Layer.effect(
    KeyInput,
    Effect.gen(function* () {
      const services = yield* Effect.context<Prompt.Environment>()
      const terminal = yield* Terminal.Terminal
      return KeyInput.of({
        isTTY: process.stdin.isTTY === true,
        text: (message, defaultValue) =>
          process.stdin.isTTY === true
            ? Prompt.run(Prompt.String(defaultValue === undefined ? { message } : { message, default: defaultValue })).pipe(
                Effect.provideContext(services),
                Effect.mapError(() => new KeyInputError({ reason: "stopped" })),
              )
            : Effect.fail(new KeyInputError({ reason: "no_terminal" })),
        hidden: (message) =>
          process.stdin.isTTY === true
            ? Prompt.run(Prompt.Hidden({ message })).pipe(
                Effect.provideContext(services),
                Effect.mapError(() => new KeyInputError({ reason: "stopped" })),
              )
            : Effect.fail(new KeyInputError({ reason: "no_terminal" })),
        chooseAgent: (message, choices) =>
          process.stdin.isTTY === true
            ? Prompt.run(Prompt.AutoComplete({ message, choices: choices.map((c) => ({ title: c.title, value: c.value })) })).pipe(
                Effect.provideContext(services),
                Effect.mapError(() => new KeyInputError({ reason: "stopped" })),
              )
            : Effect.fail(new KeyInputError({ reason: "no_terminal" })),
        confirm: (message) =>
          process.stdin.isTTY === true
            ? Prompt.run(Prompt.Confirm({ message, initial: false })).pipe(
                Effect.provideContext(services),
                Effect.mapError(() => new KeyInputError({ reason: "stopped" })),
              )
            : Effect.fail(new KeyInputError({ reason: "no_terminal" })),
        line: Effect.callback<Redacted.Redacted<string>>((resume) => {
          const lines = createInterface({ input: process.stdin, terminal: false })
          let read = false
          lines.once("line", (line) => {
            read = true
            lines.close()
            resume(Effect.succeed(Redacted.make(line)))
          })
          lines.once("close", () => {
            if (!read) resume(Effect.succeed(Redacted.make("")))
          })
        }),
        all: (limit) =>
          Effect.callback<Uint8Array<ArrayBuffer>>((resume) => {
            const chunks: Array<Buffer> = []
            let size = 0
            const done = () => {
              process.stdin.off("data", onData)
              process.stdin.off("end", done)
              process.stdin.pause()
              const bytes = new Uint8Array(Buffer.concat(chunks).subarray(0, limit + 1))
              for (const c of chunks) c.fill(0)
              resume(Effect.succeed(bytes))
            }
            const onData = (chunk: Buffer) => {
              chunks.push(chunk)
              size += chunk.length
              if (size > limit) done()
            }
            process.stdin.on("data", onData)
            process.stdin.once("end", done)
          }),
        muted: (effect) =>
          Effect.suspend(() => {
            let typed = false
            const run = Effect.map(effect, (value) => ({ value, typed }))
            if (process.stdin.isTTY !== true) return run
            // Effect's own reader, never `setRawMode` here: Effect keeps raw mode on for 10 ms after a
            // prompt and lends it to the next one, so a switch of our own leaves the echo on there.
            return Effect.scoped(
              Effect.flatMap(terminal.readInput, (keys) =>
                Effect.raceFirst(
                  run,
                  Queue.take(keys).pipe(
                    Effect.andThen(
                      Effect.sync(() => {
                        typed = true
                      }),
                    ),
                    Effect.forever,
                    Effect.mapError(() => new KeyInputError({ reason: "stopped" })),
                  ),
                ),
              ),
            )
          }),
      })
    }),
  )
}

/** A clipboard tool: how it prints the clipboard and how it empties it. */
interface Tool {
  readonly read: ReadonlyArray<string>
  readonly clear: ReadonlyArray<string>
}

/** The tool for this platform and session: `pbpaste` on macOS, `wl-paste` under Wayland, `xclip` under X. */
const toolFor = (env: Readonly<Record<string, string | undefined>>): Tool | undefined => {
  if (process.platform === "darwin") return { read: ["pbpaste"], clear: ["pbcopy"] }
  if (env["WAYLAND_DISPLAY"] !== undefined) return { read: ["wl-paste", "--no-newline"], clear: ["wl-copy", "--clear"] }
  if (env["DISPLAY"] !== undefined) {
    return { read: ["xclip", "-selection", "clipboard", "-o"], clear: ["xclip", "-selection", "clipboard", "-i"] }
  }
  return undefined
}

/** Runs `argv` with empty stdin for at most 2 s: its stdout when it exits 0, else `undefined`. */
const runTool = (argv: ReadonlyArray<string>) =>
  Effect.callback<string | undefined>((resume) => {
    const [command, ...args] = argv
    if (command === undefined) return resume(Effect.succeed(undefined))
    const child = spawn(command, args, { stdio: ["pipe", "pipe", "ignore"], timeout: 2_000 })
    const chunks: Array<Buffer> = []
    let settled = false
    const settle = (out: string | undefined) => {
      if (settled) return
      settled = true
      resume(Effect.succeed(out))
    }
    child.stdout.on("data", (c: Buffer) => chunks.push(c))
    // A tool that is not installed fails to start, then closes too.
    child.on("error", () => settle(undefined))
    child.on("close", (code) => settle(code === 0 ? Buffer.concat(chunks).toString("utf8") : undefined))
    child.stdin.end()
  })

export class Clipboard extends Context.Service<
  Clipboard,
  {
    /** The clipboard's text, or `undefined` when there is no clipboard tool or it failed. */
    readonly read: Effect.Effect<string | undefined>
    /** Whether the clipboard is empty now. */
    readonly clear: Effect.Effect<boolean>
  }
>()("@scro/cli/keys/Clipboard") {
  static readonly layer = Layer.sync(Clipboard, () => {
    const isRoot =
      (typeof process.getuid === "function" && process.getuid() === 0) ||
      (typeof process.geteuid === "function" && process.geteuid() === 0)
    // Never invoke user clipboard tools as root (spawn uid/gid retains root supplementary groups).
    const tool = isRoot ? undefined : toolFor(process.env)
    return Clipboard.of({
      read: tool === undefined ? Effect.succeed(undefined) : runTool(tool.read),
      clear: tool === undefined ? Effect.succeed(false) : Effect.map(runTool(tool.clear), (out) => out !== undefined),
    })
  })
}
