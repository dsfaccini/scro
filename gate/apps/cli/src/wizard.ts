/**
 * `--wizard`: asks for a command and what it needs, one question at a time, then shows the command
 * line and runs it (`runScro` in `cli.ts`). It replaces Effect's wizard, which asks a count for each
 * repeatable flag, asks a command's flags before its arguments and prints white and bright cyan. It
 * reads the commands from Effect's public `CommandSpec`, so it follows none of Effect's internals.
 */
import { Console, Context, Effect, Option, Terminal } from "effect"
import { type Command, CommandSpec, Prompt } from "effect/cli"
import type { ClientError, ScroClient } from "./client"
import { inAccent } from "./colors"
import { AgentMachine } from "./intake/source"
import { UsageError } from "./operations"
import { pickSeveral } from "./pick-several"
import { escapeTerminal, shellArg } from "./terminal"

/** What the person answered, by parameter name; a switch that is on holds `"true"`. */
export type Answers = Readonly<Record<string, ReadonlyArray<string>>>

type Asking<A> = Effect.Effect<A, Terminal.QuitError | ClientError, ScroClient | AgentMachine | Prompt.Environment>

/** How the wizard asks for a parameter, where its type alone does not say. */
export interface Question {
  /** What it says above the question, in place of the parameter's description. */
  readonly about?: string
  /** Whether it asks at all and takes no answer, given the answers before; without it, the parameter's own rule. */
  readonly need?: (answers: Answers) => "required" | "optional" | "skip"
  /** Asks in place of the question of the parameter's type. */
  readonly ask?: Asking<Answers>
}

/** The annotation that puts a `Question` on a parameter. */
export const Question = Context.Reference<Question>("@scro/cli/wizard/Question", { defaultValue: () => ({}) })

type Parameter = CommandSpec.Argument | CommandSpec.Flag

const isFlag = (param: Parameter): param is CommandSpec.Flag => "scope" in param

const inWords = (name: string): string => name.charAt(0).toUpperCase() + name.slice(1).replace(/[-_]+/g, " ")

/** Prints `text` with its lines broken between words, where a terminal would break them anywhere. */
const say = (text: string) =>
  Effect.gen(function* () {
    const columns = Math.max(20, yield* (yield* Terminal.Terminal).columns)
    yield* Console.log(text.replace(new RegExp(`(.{1,${columns}})(?: |$)`, "g"), "$1\n").trimEnd())
  })

/** One line of text, trimmed. No shell reads it, so a leading `~/` becomes the home directory here. */
const line = (message: string, required: boolean) =>
  Effect.gen(function* () {
    const { home } = yield* AgentMachine
    const typed = yield* Prompt.run(
      Prompt.String({
        message,
        validate: (typed) => (required && typed.trim() === "" ? Effect.fail("Type a value") : Effect.succeed(typed.trim())),
      }),
    )
    return typed.startsWith("~/") ? `${home}${typed.slice(1)}` : typed
  })

/** The question of a parameter's type; a repeatable text parameter takes one value after another until an empty one. */
const plainQuestion = (param: Parameter, required: boolean) =>
  Effect.gen(function* () {
    const about = Context.get(param.annotations, Question).about ?? param.description ?? ""
    const name = isFlag(param) ? ` (--${param.name})` : ""
    const short = about !== "" && about.length <= 32
    const label = `${short && isFlag(param) ? about : inWords(param.name)}${name}`
    yield* Console.log()
    if (param.type._tag === "Choice") {
      const choices = param.type.values.map((value) => ({ title: value, value }))
      if (param.variadic !== undefined) return yield* Prompt.run(pickSeveral(label, choices))
      const skip = required ? [] : [{ title: "(skip)", value: "" }]
      const value = yield* Prompt.run(Prompt.AutoComplete({ message: label, choices: [...skip, ...choices] }))
      return value === "" ? [] : [value]
    }
    if (about !== "" && !short) yield* say(about)
    if (param.type._tag === "Boolean") return (yield* Prompt.run(Prompt.Confirm({ message: label }))) ? ["true"] : []
    const values: Array<string> = []
    while (values.length === 0 || param.variadic !== undefined) {
      const needed = required && values.length === 0
      const value = yield* line(needed ? label : `${label}, Enter to ${param.variadic === undefined ? "skip" : "go on"}`, needed)
      if (value === "") break
      values.push(value)
    }
    return values
  })

/** A flag's words on the command line. A value like an option goes in the flag's own word. */
const flagWords = (flag: CommandSpec.Flag, values: ReadonlyArray<string>) =>
  values.flatMap((value) =>
    flag.type._tag === "Boolean" ? [`--${flag.name}`] : value.startsWith("-") ? [`--${flag.name}=${value}`] : [`--${flag.name}`, value],
  )

/** Daemon entrypoints run by launchd/systemd, never interactive wizard targets. */
const wizardHiddenRootCommands = new Set(["forwarder", "gateway"])

/** The command under `path` that the person picks from the lists of commands: `path` itself when it has none under it. */
export const pickCommand = (root: Command.Command.Any, path: ReadonlyArray<string>): Asking<ReadonlyArray<string>> =>
  Effect.gen(function* () {
    const spec = CommandSpec.resolve(root, path)
    const commands = Option.isNone(spec)
      ? []
      : spec.value.subcommands.filter(
          (command) => !command.unlisted && !(path.length === 1 && wizardHiddenRootCommands.has(command.name)),
        )
    if (commands.length === 0) return path
    const name = yield* Prompt.run(
      Prompt.Select({
        message: "Command",
        choices: commands.map((command) => ({
          title: command.name,
          value: command.name,
          ...(command.description === undefined ? {} : { description: command.description }),
        })),
      }),
    )
    return yield* pickCommand(root, [...path, name])
  })

/** The words after the command's name that the person's answers make: its arguments first, so the questions start with what it is about. */
const askWords = (root: Command.Command.Any, path: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const spec = CommandSpec.resolve(root, path)
    if (Option.isNone(spec)) return []
    const flags = spec.value.flags.filter((flag) => flag.scope._tag === "Local" && !flag.hidden)
    let answers: Answers = {}
    for (const param of [...spec.value.arguments, ...flags]) {
      const question = Context.get(param.annotations, Question)
      const need = question.need?.(answers) ?? (param.required ? "required" : "optional")
      if (need === "skip") continue
      if (param.type._tag === "Redacted") {
        // An answer shows on screen and in the command line.
        const why = `The wizard does not ask for ${isFlag(param) ? `--${param.name}` : param.name}: it is a secret.`
        if (need === "required") return yield* new UsageError({ message: `${why} Run the command without --wizard.` })
        yield* say(`\n${why}`)
        continue
      }
      answers = { ...answers, ...(yield* question.ask ?? Effect.map(plainQuestion(param, need === "required"), (values) => ({ [param.name]: values }))) }
    }
    const positional = spec.value.arguments.flatMap((param) => answers[param.name] ?? [])
    const options = flags.flatMap((flag) => flagWords(flag, answers[flag.name] ?? []))
    return positional.some((word) => /^-./.test(word)) ? [...options, "--", ...positional] : [...positional, ...options]
  })

/** Asks what the command at `path` needs: the words that run it, `path`'s root left out, or undefined when the person says not to run it. */
export const askCommand = (root: Command.Command.Any, path: ReadonlyArray<string>, globals: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const words = [...path.slice(1), ...globals, ...(yield* askWords(root, path))]
    const shown = [...path.slice(0, 1), ...words].map((word) => shellArg(escapeTerminal(word))).join(" ")
    yield* Console.log(`\n  $ ${yield* inAccent(shown)}\n`)
    return (yield* Prompt.run(Prompt.Confirm({ message: "Run this command?", initial: true }))) ? words : undefined
  })
