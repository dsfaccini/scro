/**
 * The two questions `scro import` asks the person at the terminal: may it
 * upload what it found, and what is the code on the vault page. Never read
 * from the environment: a variable is something an agent could set without
 * the person seeing it.
 */
import { Context, Effect, Layer, Schema } from "effect"
import { Prompt } from "effect/cli"
import { normalizeCode } from "./wire"

/** The person cannot be asked: no terminal, or they quit the prompt. */
export class AskError extends Schema.TaggedError<AskError>()("AskError", { message: Schema.String }) {}

export class Ask extends Context.Service<
  Ask,
  {
    readonly confirm: (message: string) => Effect.Effect<boolean, AskError>
    /** The code in its canonical form (`normalizeCode`). */
    readonly code: Effect.Effect<string, AskError>
  }
>()("@scro/cli/intake/Ask") {
  static readonly layer = Layer.effect(
    Ask,
    Effect.gen(function* () {
      const services = yield* Effect.context<Prompt.Environment>()
      const noTerminal = new AskError({
        message:
          "scro key import asks the person at a terminal. Run it there, or pass --code with the code from the vault page and --yes.",
      })
      const prompt = <A>(p: Prompt.Prompt<A>) =>
        process.stdin.isTTY === true
          ? Prompt.run(p).pipe(
              Effect.provideContext(services),
              Effect.mapError(() => new AskError({ message: "scro key import stopped: nothing was uploaded." })),
            )
          : Effect.fail(noTerminal)
      return Ask.of({
        confirm: (message) => prompt(Prompt.Confirm({ message, initial: false })),
        code: prompt(
          Prompt.String({
            message: "Intake code from the vault page",
            validate: (typed) => {
              const code = normalizeCode(typed)
              return code === undefined
                ? Effect.fail("The code is 10 letters and digits, as the vault page shows it")
                : Effect.succeed(code)
            },
          }),
        ).pipe(Effect.map((typed) => normalizeCode(typed) ?? typed)),
      })
    }),
  )
}
