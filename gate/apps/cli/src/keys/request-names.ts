/**
 * `scro request-names`: asks the person, through the proxy process, to give a credential
 * this machine's capability token uses new placeholder names, and waits until it has them; then
 * rewrites the env file. A names request is a credential request: it holds no secret, and the
 * person's tap on the vault page's Edit placeholders decides.
 */
import { Console, Effect, Result, Schema } from "effect"
import { ScroClient } from "../client"
import { UsageError } from "../operations"
import { escapeTerminal as e } from "../terminal"
import { sentence, waitAnswered } from "./request-key"
import { setupEnv } from "./setup-env"
import { keyPaths, RequestReply } from "./wire"

/** A names request's answer: a proxy process that takes one names the vault page's link, `""` for none. */
const NamesReply = Schema.Struct({ ...RequestReply.fields, url: Schema.String })

const say = (...lines: ReadonlyArray<string>) => Effect.forEach(lines, (line) => Console.log(line), { discard: true })

/** `scro request-names` with the env file loaded: its exit code, after it printed why. */
export const requestNames = (credential: string, env: ReadonlyArray<string>, timeoutMillis: number) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const names = env.map(e).join(", ")
    const asked = yield* Effect.result(client.call("POST", keyPaths.requests, NamesReply, { noNonce: true, body: { credential, env } }))
    if (Result.isFailure(asked)) {
      const { error, message, status } = asked.failure
      if (error === "has_names") {
        yield* say(e(sentence(message)))
        return 0
      }
      if (error === "name_taken" || error === "unknown_credential") {
        yield* Console.error(e(sentence(message)))
        return 1
      }
      // An older proxy process takes a preset on this route, and refuses credential as an unknown member.
      if (status === 400 && message.includes("exactly this route's members")) {
        return yield* new UsageError({ message: "this proxy process takes no names requests yet. Ask the person to upgrade scro, or to change the names with Edit placeholders under Credentials" })
      }
      return yield* asked.failure
    }
    const link = asked.success.url === "" ? "They review it under Waiting on the vault page." : `Give them this link: ${e(asked.success.url)}`
    yield* say(`Asked the person to give ${e(credential)} the placeholder names ${names}. ${link}`, `Waiting up to ${Math.round(timeoutMillis / 1000)} s.`)
    const again = ["scro key names", credential, ...env.flatMap((n) => ["--env", n])].map(e).join(" ")
    const result = yield* waitAnswered(asked.success, timeoutMillis, (until) =>
      `Not renamed yet. The request stays open until ${until}. Run ${again} again to keep waiting.`,
    )
    if (typeof result === "number") return result
    const done = yield* setupEnv()
    if (done.rewrite._tag === "Refused") return yield* new UsageError({ message: done.rewrite.reason })
    yield* say(`${e(result.credential_id)} now has ${names}. The env file now sets them.`, "Run commands that need them as scro run -- <command>.")
    return 0
  })
