/**
 * `scro key release` (`docs/design/credential-prompts.md` §4): asks the person,
 * through the proxy process, to take credentials off this machine's token, and
 * waits until they decide. Then it rewrites the env file with `scro setup env`.
 */
import { Console, Effect, Result } from "effect"
import { ScroClient } from "../client"
import { UsageError } from "../operations"
import { escapeTerminal as e } from "../terminal"
import { olderProxyMessage } from "./add-key"
import { reviewLink, sentence, waitAnswered } from "./request-key"
import { setupEnv } from "./setup-env"
import { keyPaths, listed, RequestReply } from "./wire"

const say = (...lines: ReadonlyArray<string>) => Effect.forEach(lines, (line) => Console.log(line), { discard: true })

/** What a proxy process that still releases with no tap answers to a request that only releases. */
const olderRelease = "a release alone needs no tap"

/**
 * `scro key release <credential id|preset>...` with the env file loaded: its exit code, 0 once
 * released, 2 pending, 3 rejected or changed by the person, 1 closed or error.
 */
export const releaseKey = (names: ReadonlyArray<string>, timeoutMillis: number) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const asked = yield* Effect.result(client.call("POST", keyPaths.requests, RequestReply, { noNonce: true, body: { release: names } }))
    if (Result.isFailure(asked)) {
      const { error, message } = asked.failure
      if (error === "vault_locked") {
        yield* say("The vault is locked, so nothing attaches now, but the token still lists them. Run this again once the person unlocks it.")
        return 1
      }
      if (error === "not_used") {
        yield* say(e(sentence(message)))
        return 0
      }
      if (message.includes(olderRelease)) {
        yield* Console.error(`scro key release: ${olderProxyMessage}`)
        return 1
      }
      if (error === "unknown_credential" || error === "bad_request" || error === "action_off") {
        yield* Console.error(e(sentence(message)))
        return 1
      }
      return yield* asked.failure
    }
    const release = asked.success.release ?? names
    const notUsed = asked.success.not_used ?? []
    yield* say(
      ...(notUsed.length === 0 ? [] : [`This token does not use ${notUsed.map(e).join(", ")}.`]),
      `Asked the person to take ${listed(release.map(e))} off this machine's token. ${reviewLink(asked.success.url)}`,
      `Every agent that uses this token loses ${release.length === 1 ? "it" : "them"}. Waiting up to ${Math.round(timeoutMillis / 1000)} s.`,
    )
    const result = yield* waitAnswered(
      asked.success,
      timeoutMillis,
      (until) => `Not released yet: the token still uses ${release.length === 1 ? "it" : "them"}. The request stays open until ${until}. Run the same command again to keep waiting.`,
    )
    if (typeof result === "number") return result
    if (result.rejected === true) {
      yield* say("The person rejected the release. Nothing changed.")
      return 3
    }
    const agent = e(result.agent_id ?? "this token")
    const list = result.credentials ?? []
    const kept = release.filter((id) => list.includes(id))
    const released = release.filter((id) => !list.includes(id))
    const lines = [
      ...(released.length === 0 ? [] : [`Released ${released.map(e).join(", ")} from ${agent}.`]),
      ...(kept.length === 0 ? [] : [`The person kept ${kept.map(e).join(", ")}.`]),
    ]
    const done = yield* setupEnv()
    if (done.rewrite._tag === "Refused") {
      yield* say(...lines)
      return yield* new UsageError({ message: done.rewrite.reason })
    }
    yield* say(
      ...lines,
      `${e(done.shown)}: placeholders updated.`,
      ...(released.length === 0 ? [] : [`To get ${released.length === 1 ? "it" : "them"} back: scro key request ${released.map(e).join(" ")}`]),
    )
    return result.matched === false ? 3 : 0
  })
