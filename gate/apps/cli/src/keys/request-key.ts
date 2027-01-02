/**
 * `scro request-key` (`docs/design/key-onboarding.md` §4.4, §5.4, §6.2): asks
 * the person, through the proxy process, for a key of a preset, and waits
 * until this machine's capability token may use one; then rewrites the env
 * file. The request holds no secret, so the key never reaches this machine.
 */
import { withArticle } from "@scro/core"
import { Clock, Console, Effect, Result } from "effect"
import { ScroClient } from "../client"
import type { CloudflarePermission } from "../setup/cloudflare-token"
import { UsageError } from "../operations"
import { escapeTerminal as e } from "../terminal"
import { isOlderProxyStrictBody, olderProxyMessage } from "./add-key"
import { setupEnv } from "./setup-env"
import { clockTime, keyPaths, pollMillis, RequestReply, RequestResult, setupLinesHeaders, SetupLinesReply, transient } from "./wire"

/** A request stays open 1 h, so waiting longer cannot help. */
export const maxRequestWaitMillis = 60 * 60_000

const say = (...lines: ReadonlyArray<string>) => Effect.forEach(lines, (line) => Console.log(line), { discard: true })

/** The proxy process's message as a sentence of its own: `scro: this token …` becomes `This token ….`. */
export const sentence = (message: string) => {
  const text = message.replace(/^scro: /, "")
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}${text.endsWith(".") ? "" : "."}`
}

/** Where the person reviews a request: its link, or the vault page's list when the proxy process knows no vault origin. */
export const reviewLink = (url: string | undefined) =>
  url === undefined || url === "" ? "They review it under Waiting on the vault page." : `Give them this link: ${e(url)}`

/** What the agent passes on about the key's IP filter. It never holds the addresses: scro shows them to the person alone (C-vault-egress-ips). */
export const ipFilterStep =
  "If the provider can limit the key by IP address, tell the person to allow every vault egress IP the vault page shows on this request."

/** The token uses a credential of the preset now: `scro setup env`, then what the agent does next. */
export const answered = (result: typeof RequestResult.Type) =>
  Effect.gen(function* () {
    const id = e(result.credential_id)
    if (result.env.length === 0) {
      yield* say(`Stored as ${id}. It has no placeholder names yet: ask the person to add them with Edit placeholders under Credentials.`)
      return 0
    }
    const done = yield* setupEnv()
    if (done.rewrite._tag === "Refused") {
      yield* say(`Stored as ${id}.`)
      return yield* new UsageError({ message: done.rewrite.reason })
    }
    yield* say(`Stored as ${id}. The env file now sets ${result.env.map(e).join(", ")}.`, "Run commands that need it as scro run -- <command>.")
    return 0
  })

/** The name each Railway preset's placeholder goes by (`docs/design/railway.md` §7.1). */
const railwayNames: ReadonlyMap<string, string> = new Map([
  ["railway", "RAILWAY_API_TOKEN"],
  ["railway-project", "RAILWAY_TOKEN"],
])

/**
 * What a proxy process older than C-several-railway-tokens adds to `has_credential` on a Railway
 * preset. Such a proxy process gives a machine token one Railway credential, so it answers
 * `has_credential` to a request for either Railway preset while the token holds the other.
 */
const oneRailway = "holds one Railway credential"

/** The refusal of a Railway key when an older proxy process answers with the other Railway preset's credential (C502). */
const olderRailway = (preset: string) =>
  `this token already holds the other kind of Railway credential, and the proxy process, older than this CLI, gives a machine token one Railway credential; upgrade scro on the scro VM, or ask the person to add another token for ${withArticle(preset)} key`

/**
 * What a request asks for beyond its preset: the permission groups of Cloudflare's token page,
 * the placeholder names the key is to take in place of the preset's, sorted and unique,
 * and the flags that named them.
 */
export interface RequestAsk {
  readonly permissions: ReadonlyArray<CloudflarePermission>
  readonly env: ReadonlyArray<string>
  readonly flags: ReadonlyArray<string>
  readonly placeholderFormat?: "default" | "jwt"
}

/** `scro request-key` with the env file loaded: its exit code, after it printed why. */
export const requestKey = (preset: string, timeoutMillis: number, ask: RequestAsk = { permissions: [], env: [], flags: [] }) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const body = {
      preset,
      ...(ask.permissions.length === 0 ? {} : { secret_page: { permissions: ask.permissions } }),
      ...(ask.env.length === 0 ? {} : { env: ask.env }),
      ...(ask.placeholderFormat === "jwt" ? { placeholder_format: "jwt" } : {}),
    }
    const asked = yield* Effect.result(client.call("POST", keyPaths.requests, RequestReply, { noNonce: true, body }))
    if (Result.isFailure(asked)) {
      if (isOlderProxyStrictBody(asked.failure)) {
        yield* Console.error(
          ask.placeholderFormat === "jwt"
            ? "scro key request: this proxy process takes no --placeholder-format on credential requests yet. Ask the person to upgrade scro before requesting --placeholder-format jwt."
            : `scro key request: ${olderProxyMessage}`,
        )
        return 1
      }
      if (asked.failure.error === "name_taken" || asked.failure.error === "bad_request") {
        yield* Console.error(e(sentence(asked.failure.message)))
        return 1
      }
      if (asked.failure.error !== "has_credential") return yield* asked.failure
      const name = railwayNames.get(preset)
      if (name !== undefined && asked.failure.message.includes(oneRailway)) {
        const setup = yield* client.call("GET", keyPaths.setupLines, SetupLinesReply, { noNonce: true, headers: setupLinesHeaders })
        if (!setup.lines.some((line) => line.startsWith(`export ${name}=`))) return yield* new UsageError({ message: olderRailway(preset) })
      }
      yield* say(e(sentence(asked.failure.message)))
      return 0
    }
    const under = ask.env.length === 0 ? "" : ` under ${ask.env.map(e).join(", ")}`
    const title = asked.success.title || preset
    yield* say(`Asked the person for ${withArticle(e(title))} key${under}. Waiting up to ${Math.round(timeoutMillis / 1000)} s.`)
    if (preset === "google-workspace") {
      yield* say("It is a Google sign-in the person makes on their own computer: tell them to run scro key add google-workspace --client FILE there, with their OAuth client's JSON file.")
    } else {
      yield* say(ipFilterStep)
    }
    const result = yield* waitAnswered(asked.success, timeoutMillis, (until) =>
      `Not stored yet. The request stays open until ${until}. Run scro key request ${[preset, ...ask.flags].map(e).join(" ")} again to keep waiting.`,
    )
    return typeof result === "number" ? result : yield* answered(result)
  })

/**
 * `scro request-key <credential id>... [--release <credential id|preset>...]`
 * (`docs/design/credential-prompts.md` §5): asks to add stored credentials and
 * optionally release others at one tap. Exit 0 as asked, 2 pending, 3 decided
 * otherwise, 1 closed or error.
 */
export const requestCredentials = (
  ids: ReadonlyArray<string>,
  release: ReadonlyArray<string>,
  timeoutMillis: number,
) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const body = { credentials: ids, ...(release.length === 0 ? {} : { release }) }
    const asked = yield* Effect.result(client.call("POST", keyPaths.requests, RequestReply, { noNonce: true, body }))
    if (Result.isFailure(asked)) {
      if (asked.failure.error === "has_credential") {
        yield* say(e(sentence(asked.failure.message)))
        return 0
      }
      if (
        asked.failure.error === "unknown_credential" ||
        asked.failure.error === "action_off" ||
        asked.failure.error === "bad_request"
      ) {
        yield* Console.error(e(sentence(asked.failure.message)))
        return 1
      }
      return yield* asked.failure
    }
    const wantAdd = asked.success.credentials ?? ids
    const wantRelease = asked.success.release ?? release
    const addLabel = `${wantAdd.length} ${wantAdd.length === 1 ? "credential" : "credentials"}`
    const relLabel = wantRelease.length === 0 ? "" : ` and remove ${wantRelease.length}`
    yield* say(`Asked the person to add ${addLabel}${relLabel}. Waiting up to ${Math.round(timeoutMillis / 1000)} s.`)
    const result = yield* waitAnswered(
      asked.success,
      timeoutMillis,
      (until) => `Not decided yet. The request stays open until ${until}. Run the same command again to keep waiting.`,
    )
    if (typeof result === "number") return result
    if (result.rejected === true) {
      yield* say("The person rejected the change. Nothing changed.")
      return 3
    }
    const list = result.credentials ?? []
    const agent = e(result.agent_id ?? "this token")
    const done = yield* setupEnv()
    if (done.rewrite._tag === "Refused") return yield* new UsageError({ message: done.rewrite.reason })
    if (result.matched === false) {
      const missing = wantAdd.filter((id) => !list.includes(id))
      const kept = wantRelease.filter((id) => list.includes(id))
      const diff = [
        ...(missing.length === 0 ? [] : [`${agent} does not use ${missing.map(e).join(", ")}`]),
        ...(kept.length === 0 ? [] : [`${agent} still uses ${kept.map(e).join(", ")}`]),
      ]
      yield* say(
        `The person changed it otherwise${diff.length === 0 ? "." : `: ${diff.join("; ")}.`}`,
        `Credentials now: ${list.length === 0 ? "none" : list.map(e).join(", ")}.`,
      )
      return 3
    }
    const noLonger = wantRelease.length === 0 ? "" : `, and no longer ${wantRelease.map(e).join(", ")}`
    yield* say(
      `${agent} now uses ${wantAdd.map(e).join(", ")}${noLonger}.`,
      `${e(done.shown)}: placeholders updated.`,
      "Run commands that need them as scro run -- <command>.",
    )
    return 0
  })

/**
 * Reads a request's result every 2 s until it is answered, decided or rejected, `timeoutMillis` passes (exit 2, after
 * `notYet` with the request's end) or it closes (exit 1).
 */
export const waitAnswered = (
  asked: { readonly request_id: string; readonly expires_at: string },
  timeoutMillis: number,
  notYet: (until: string) => string,
) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const deadline = (yield* Clock.currentTimeMillis) + timeoutMillis
    let expiresAt = asked.expires_at
    while (true) {
      if ((yield* Clock.currentTimeMillis) + pollMillis > deadline) {
        yield* say(notYet(clockTime(expiresAt)))
        return 2
      }
      yield* Effect.sleep(pollMillis)
      const answer = yield* Effect.result(
        client.call("POST", keyPaths.requestResult, RequestResult, { noNonce: true, body: { request_id: asked.request_id } }),
      )
      if (Result.isSuccess(answer)) {
        if (answer.success.state !== "asked") return answer.success
        expiresAt = answer.success.expires_at
      } else if (answer.failure.error === "vault_locked") {
        yield* say("The request closed: the vault locked. Ask again once it is unlocked.")
        return 1
      } else if (!transient(answer.failure)) {
        return yield* answer.failure
      }
    }
  })
