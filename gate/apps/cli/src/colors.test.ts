/** Every color scro prints is readable on a light and a dark background (`colors.ts`). */
import { assert, describe, it } from "@effect/vitest"
import { Effect, Layer, Option } from "effect"
import { CommandSpec, Prompt, TerminalCapabilities } from "effect/cli"
import { scro } from "./cli"
import { readableColors } from "./colors"
import { keyMachine } from "./keys/test-machine"
import { serveFakeKeyHost } from "./keys/fake-key-host"
import { runCli } from "./run-cli"
import { scriptedTerminal } from "./scripted-terminal"

/** The text's styles: each escape that sets a color or a style, as its numbers. */
const stylesIn = (text: string) =>
  text.split("\u001b[").slice(1).flatMap((part) => /^([\d;]*)m/.exec(part)?.slice(1) ?? [])

/** Reset, bold, italic, underlined, strikethrough, red, magenta and the fixed orange. */
const readable = ["0", "1", "3", "31", "35", "38;5;166", "4", "9"]

const paths = (path: ReadonlyArray<string>): ReadonlyArray<ReadonlyArray<string>> =>
  Option.match(CommandSpec.resolve(scro, path), {
    onNone: () => [],
    onSome: (spec) => [path, ...spec.subcommands.filter((c) => !c.unlisted).flatMap((c) => paths([...path, c.name]))],
  })

/** What scro prints of its help texts, an error and the wizard, with colors on or off. */
const printed = (colors: boolean) =>
  Effect.gen(function* () {
    const { url } = yield* serveFakeKeyHost()
    const machine = keyMachine().layer
    const texts: Array<string> = []
    for (const args of [...paths(["scro"]).map((path) => [...path.slice(1), "--help"]), ["--version"], ["key", "add", "nope", "--what"]]) {
      const r = yield* runCli({ url, machine }, ...args)
      texts.push(...r.out, ...r.err)
    }
    // A narrowing list, a list to pick from, a warning, a refused value, a shown command line and a yes or no.
    const terminal = scriptedTerminal("aws\n↑ \nBuildbox\nwork\n\nus-east-1\n\nn")
    const r = yield* runCli({ url, machine, terminal: terminal.layer }, "key", "add", "--wizard")
    assert.include(r.out.join("\n"), "scro key add aws --for buildbox")
    // The list of commands, and a list of choices to pick from.
    const lists = [
      { args: ["--wizard"], keys: "↓" },
      { args: ["key", "import", "--wizard"], keys: "\n\nn↓ " },
    ].map(({ args, keys }) => ({ args, terminal: scriptedTerminal(keys) }))
    for (const { args, terminal } of lists) yield* runCli({ url, machine, terminal: terminal.layer }, ...args)
    const shown = lists.map(({ terminal }) => terminal.shown.join(""))
    assert.include(shown[0], "Command")
    assert.include(shown[1], "Space picks")
    return [...texts, ...r.out, ...terminal.shown, ...shown].join("\n")
  }).pipe(
    Effect.updateService(Prompt.Theme, (theme) => ({ ...theme, colors })),
    Effect.provide(
      Layer.provideMerge(
        readableColors,
        Layer.succeed(TerminalCapabilities.TerminalCapabilities, { canColor: colors, canAnimate: false, canPrompt: true }),
      ),
    ),
    Effect.scoped,
  )

describe("colors", () => {
  it.effect("help, errors, prompts and the wizard print only readable ones, never bold", () =>
    Effect.gen(function* () {
      const text = yield* printed(true)
      const styles = stylesIn(text)
      assert.deepStrictEqual([...new Set(styles)].sort(), readable.filter((style) => styles.includes(style)))
      assert.includeMembers(styles, ["1", "31", "35", "38;5;166"], "colors are on")
      assert.notInclude(text, "\u001b[1m\u001b[3", "bold with a color")
    }),
  )

  it.effect("print none when colors are off", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(stylesIn(yield* printed(false)), [])
    }),
  )
})
