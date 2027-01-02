/**
 * `scro key request custom` (`docs/design/credential-prompts.md` §5.6): asks
 * the person for a key of a service with no preset. The command proposes the
 * hosts, rules, injections and placeholder names, which the vault page shows
 * in red; the person pastes the key there and signs it with a passkey.
 */
import { Console, Effect, Result } from "effect"
import { ScroClient } from "../client"
import { UsageError } from "../operations"
import { escapeTerminal as e } from "../terminal"
import { isOlderProxyStrictBody, olderProxyMessage } from "./add-key"
import { type HostRules, validateHostForm, validateHostRules, validateHosts } from "./propose-rules"
import { answered, ipFilterStep, reviewLink, sentence, waitAnswered } from "./request-key"
import { keyPaths, listed, RequestReply } from "./wire"

const say = (...lines: ReadonlyArray<string>) => Effect.forEach(lines, (line) => Console.log(line), { discard: true })

const envNamePattern = /^[A-Za-z_][A-Za-z0-9_]*$/

export interface CustomRequestInput {
  readonly host: ReadonlyArray<string>
  readonly allow: ReadonlyArray<string>
  readonly ask: ReadonlyArray<string>
  readonly deny: ReadonlyArray<string>
  readonly inject: ReadonlyArray<string>
  readonly env: ReadonlyArray<string>
  readonly label: string
  readonly placeholderFormat?: "default" | "jwt"
}

export interface CustomRequest extends HostRules {
  readonly env: ReadonlyArray<string>
  readonly label: string
  readonly placeholderFormat?: "default" | "jwt"
}

/** Checks every flag of `scro key request custom` before any network call. */
export const validateCustomRequest = (input: CustomRequestInput): Effect.Effect<CustomRequest, UsageError> =>
  Effect.gen(function* () {
    const usage = (message: string) => new UsageError({ message })
    if (input.host.length === 0 || (input.allow.length === 0 && input.ask.length === 0) || input.inject.length === 0 || input.env.length === 0) {
      return yield* usage(
        "scro key request custom needs --host, --allow or --ask, --inject and --env: the hosts the key reaches, what it may do there, how it is sent, and the name you read it from",
      )
    }
    const label = input.label.trim()
    if (label === "" || [...label].length > 100 || /[\p{Cc}\p{Cf}\u2028\u2029]/u.test(label)) return yield* usage("--label takes 1 to 100 visible characters on one line, such as the service's name")
    const badName = input.env.find((name) => !envNamePattern.test(name))
    if (badName !== undefined) return yield* usage(`--env takes a variable name, such as EXAMPLE_API_KEY; got ${JSON.stringify(badName)}`)
    const hosts = yield* validateHosts(input.host)
    const checked = yield* validateHostRules({ hosts, allow: input.allow, ask: input.ask, deny: input.deny, inject: input.inject })
    const several = checked.inject.find((inj) => inj.scheme === "fields")
    if (several !== undefined) {
      return yield* usage("scro key request custom takes one key, not one with several values: ask the person to run scro key add custom with --field")
    }
    const canonicalOf = (host: string) => {
      const form = validateHostForm(host)
      return form.ok ? form.canonical : host
    }
    const named = new Set(hosts.map(canonicalOf))
    const outside = [...checked.allow, ...checked.ask, ...checked.deny, ...checked.inject].find((x) => !named.has(canonicalOf(x.host)))
    if (outside !== undefined) return yield* usage(`${outside.host} is in a rule or an injection but not in --host; add --host ${outside.host}`)
    const injected = new Set(checked.inject.map((inj) => canonicalOf(inj.host)))
    const bare = hosts.find((host) => !injected.has(canonicalOf(host)))
    if (bare !== undefined) return yield* usage(`--host ${bare} needs an --inject that says how the key is sent there, such as "${bare} bearer"`)
    const placeholderFormat: "jwt" | undefined = input.placeholderFormat === "jwt" ? "jwt" : undefined
    return {
      ...checked,
      env: [...new Set(input.env)].sort(),
      label,
      ...(placeholderFormat === undefined ? {} : { placeholderFormat }),
    }
  })

/** `scro key request custom` with the env file loaded: its exit code, after it printed why. */
export const requestCustom = (request: CustomRequest, timeoutMillis: number) =>
  Effect.gen(function* () {
    const client = yield* ScroClient
    const body = {
      custom: {
        hosts: request.hosts,
        ...(request.allow.length === 0 ? {} : { allow: request.allow }),
        ...(request.ask.length === 0 ? {} : { ask: request.ask }),
        ...(request.deny.length === 0 ? {} : { deny: request.deny }),
        inject: request.inject,
        label: request.label,
      },
      env: request.env,
      ...(request.placeholderFormat === "jwt" ? { placeholder_format: "jwt" } : {}),
    }
    const asked = yield* Effect.result(client.call("POST", keyPaths.requests, RequestReply, { noNonce: true, body }))
    if (Result.isFailure(asked)) {
      const { error, message } = asked.failure
      if (error === "has_credential") {
        yield* say(e(sentence(message)))
        return 0
      }
      if (isOlderProxyStrictBody(asked.failure)) {
        yield* Console.error(
          request.placeholderFormat === "jwt"
            ? "scro key request: this proxy process takes no --placeholder-format on credential requests yet. Ask the person to upgrade scro before requesting --placeholder-format jwt."
            : `scro key request: ${olderProxyMessage}`,
        )
        return 1
      }
      if (error === "bad_request" || error === "name_taken") {
        yield* Console.error(e(sentence(message)))
        return 1
      }
      return yield* asked.failure
    }
    yield* say(
      `Asked the person for a key for ${listed(request.hosts.map(e))} under ${request.env.map(e).join(", ")}. ${reviewLink(asked.success.url)}`,
      `They review the hosts and rules, then paste the key there. ${ipFilterStep} Waiting up to ${Math.round(timeoutMillis / 1000)} s.`,
    )
    const result = yield* waitAnswered(
      asked.success,
      timeoutMillis,
      (until) => `Not stored yet. The request stays open until ${until}. Run the same command again to keep waiting.`,
    )
    if (typeof result === "number") return result
    if (result.state === "rejected") {
      yield* say("The person rejected the request. Nothing was stored.")
      return 3
    }
    if (result.state === "decided") {
      yield* say("The person stored the key without adding it to this machine's token.")
      return 3
    }
    return yield* answered(result)
  })
