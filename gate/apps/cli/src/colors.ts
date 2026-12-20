/**
 * The colors scro prints in. A terminal's theme sets what each one looks like, so scro uses only
 * those that stay readable on a light and a dark background: the theme's own text color, magenta
 * and red, and for a warning an orange of the 256-color palette, which no theme changes, since
 * yellow is unreadable on white. Never bold with a color, which many terminals show as the bright
 * one, and never dim.
 * Effect's prompts take theirs from a theme; its help text has fixed ones, which `readable` swaps.
 */
import { Effect, Layer } from "effect"
import { CliOutput, Prompt, TerminalCapabilities } from "effect/cli"

const accent = "\u001b[35m"
const red = "\u001b[31m"
const orange = "\u001b[38;5;166m"
const reset = "\u001b[0m"

const inColor = (color: string) => (text: string) => Effect.map(Prompt.Theme, ({ colors }) => (colors ? `${color}${text}${reset}` : text))

/** `text` in the accent color, when the terminal takes colors. */
export const inAccent = inColor(accent)

/** `text` in the warning color, when the terminal takes colors. */
export const inWarning = inColor(orange)

/** Bold red, green, cyan and dim, as Effect's help text has them, and what scro prints instead. */
const swaps = [
  [`\u001b[1m${red}`, red],
  ["\u001b[32m", accent],
  ["\u001b[36m", accent],
  ["\u001b[2m", ""],
] as const

const readable = (text: string): string => swaps.reduce((shown, [from, to]) => shown.replaceAll(from, to), text)

const theme = Layer.sync(Prompt.Theme, () =>
  Prompt.makeTheme({ primaryColor: accent, successColor: accent, mutedColor: "", submittedColor: "", errorColor: red }),
)

const help = Layer.effect(
  CliOutput.Formatter,
  Effect.map(TerminalCapabilities.TerminalCapabilities, ({ canColor }) => {
    const formatter = CliOutput.defaultFormatter({ colors: canColor })
    return {
      ...formatter,
      formatHelpDoc: (doc) => readable(formatter.formatHelpDoc(doc)),
      formatError: (error) => readable(formatter.formatError(error)),
      formatErrors: (errors) => readable(formatter.formatErrors(errors)),
      formatVersion: (name, version) => readable(formatter.formatVersion(name, version)),
    } satisfies CliOutput.Formatter
  }),
)

/** Effect's prompts and help text in scro's colors. */
export const readableColors = Layer.merge(theme, help)
