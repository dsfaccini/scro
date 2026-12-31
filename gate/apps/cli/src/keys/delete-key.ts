/**
 * `scro key delete` (`docs/design/credential-prompts.md` §5.7): asks the person,
 * through the proxy process, to delete a stored credential for good, and waits
 * until they decide. Only the person's passkey on the vault page deletes it.
 */
import { Console, Effect, Result } from "effect"
import { ScroClient } from "../client"
import { UsageError } from "../operations"
import { escapeTerminal as e } from "../terminal"
import { isOlderProxyStrictBody, olderProxyMessage } from "./add-key"
import { reviewLink, sentence, waitAnswered } from "./request-key"
import { setupEnv } from "./setup-env"
import { keyPaths, RequestReply } from "./wire"

const say = (...lines: ReadonlyArray<string>) => Effect.forEach(lines, (line) => Console.log(line), { discard: true })

/** The longest `--reason`, in characters, as the proxy process checks it. */
export const maxReasonLength = 200

/** A `--reason` for a deletion as one trimmed line, or why it is refused. */
export const checkReason = (raw: string): Effect.Effect<string, UsageError> => {
  const reason = raw.trim()
  const length = [...reason].length
  return length === 0 || length > maxReasonLength || /[\p{Cc}\u2028\u2029]/u.test(reason)
    ? Effect.fail(new UsageError({ message: `--reason takes 1 to ${maxReasonLength} characters on one line: why nothing needs it any more` }))
    : Effect.succeed(reason)
}

/** `scro key delete <credential id> --reason <why>` with the env file loaded: its exit code. */
export const deleteKey = (id: string, reason: string, timeoutMillis: number) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const asked = yield* Effect.result(client.call("POST", keyPaths.requests, RequestReply, { noNonce: true, body: { delete: id, reason } }))
    if (Result.isFailure(asked)) {
      if (isOlderProxyStrictBody(asked.failure)) {
        yield* Console.error(`scro key delete: ${olderProxyMessage}`)
        return 1
      }
      if (asked.failure.error === "unknown_credential" || asked.failure.error === "bad_request") {
        yield* Console.error(e(sentence(asked.failure.message)))
        return 1
      }
      return yield* asked.failure
    }
    yield* say(
      `Asked the person to delete ${e(id)}. ${reviewLink(asked.success.url)}`,
      `Waiting up to ${Math.round(timeoutMillis / 1000)} s.`,
    )
    const result = yield* waitAnswered(
      asked.success,
      timeoutMillis,
      (until) => `Not deleted yet. The request stays open until ${until}. Run the same command again to keep waiting.`,
    )
    if (typeof result === "number") return result
    if (result.state === "rejected") {
      yield* say(`The person kept ${e(id)}. Do not ask again unless something changed.`)
      return 3
    }
    const done = yield* setupEnv()
    yield* say(`Deleted ${e(id)}.`)
    if (done.rewrite._tag === "Refused") return yield* new UsageError({ message: done.rewrite.reason })
    return 0
  })
