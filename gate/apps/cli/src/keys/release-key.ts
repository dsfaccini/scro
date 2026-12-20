/**
 * `scro release-key` (`docs/design/credential-prompts.md` §4): takes
 * credentials off this machine's capability token with no passkey tap, while
 * the vault is unlocked, then rewrites the env file with `scro setup env`.
 */
import { Console, Effect, Result } from "effect"
import { ScroClient } from "../client"
import { UsageError } from "../operations"
import { escapeTerminal as e } from "../terminal"
import { isOlderProxyRoute, olderProxyMessage } from "./add-key"
import { sentence } from "./request-key"
import { setupEnv } from "./setup-env"
import { keyPaths, ReleaseReply } from "./wire"

const say = (...lines: ReadonlyArray<string>) => Effect.forEach(lines, (line) => Console.log(line), { discard: true })

/** `scro release-key <credential id|preset>...` with the env file loaded: its exit code. */
export const releaseKey = (names: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const reply = yield* Effect.result(
      client.call("POST", keyPaths.releases, ReleaseReply, { noNonce: true, body: { credentials: names } }),
    )
    if (Result.isFailure(reply)) {
      if (reply.failure.error === "vault_locked") {
        yield* say("The vault is locked, so nothing attaches now, but the token still lists them. Run this again once the person unlocks it.")
        return 1
      }
      if (reply.failure.error === "unknown_credential" || reply.failure.error === "bad_request") {
        yield* Console.error(e(sentence(reply.failure.message)))
        return 1
      }
      if (isOlderProxyRoute(reply.failure)) {
        yield* Console.error(`scro key release: ${olderProxyMessage}`)
        return 1
      }
      return yield* reply.failure
    }
    const { agent_id, released, not_used, removed_env } = reply.success
    if (released.length === 0) {
      yield* say(`${e(agent_id)} does not use ${not_used.map(e).join(", ")}. Nothing changed.`)
      return 0
    }
    const lines = [
      `Released ${released.map(e).join(", ")} from ${e(agent_id)}.`,
      "Every agent that uses this token lost them.",
    ]
    const done = yield* setupEnv()
    if (done.rewrite._tag === "Refused") {
      yield* say(...lines)
      return yield* new UsageError({ message: done.rewrite.reason })
    }
    if (removed_env.length > 0) {
      lines.push(`${e(done.shown)}: removed ${removed_env.map(e).join(", ")}.`)
    }
    lines.push(`To get them back: scro key request ${released.map(e).join(" ")}`)
    yield* say(...lines)
    return 0
  })
