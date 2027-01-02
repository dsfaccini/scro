/**
 * The Slack gate's live resolver: `auth.test`, `conversations.info`,
 * `users.info` and `files.info` through the proxy process's fetch listener,
 * with the calling credential.
 *
 * The lookups share the app's own Slack limits, so an answer serves other
 * calls for up to a minute. An approval reads its facts afresh, and again
 * right before the request goes out.
 */
import type { AuthorizeRequest } from "@scro/core"
import { SlackLookupFailed, type SlackFetched, SlackResolver, unavailableSlackResolver } from "@scro/core/slack"
import { Clock, Effect, Option, Schema } from "effect"
import { WebConfig } from "../config"
import { fetchListenerTarget } from "../fetch-listener"
import { brokerFetchBytes, type FetchListener } from "../github/read-through/broker-fetch"
import { defaultFetchTimeout } from "../github/read-through/config"

/** How long one answer serves other calls. */
export const slackAnswerMillis = 60_000
const maxAnswers = 2000

interface KeptAnswer {
  readonly at: number
  readonly answer: SlackFetched
}

export type SlackAnswers = Map<string, KeptAnswer>
const processAnswers: SlackAnswers = new Map()

const decodeOk = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Struct({ ok: Schema.Literal(true) })))

/** `always`: every lookup reads Slack again, unless this resolver already did. */
export const brokerSlackResolver = (listener: FetchListener, call: Pick<AuthorizeRequest, "credential_stamps">, always: boolean, answers: SlackAnswers = processAnswers) =>
  Effect.map(Clock.currentTimeMillis, (began) =>
    SlackResolver.of({
      fetch: (credentialId, url, { fresh }) =>
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          // A replaced token has another stamp, so it never reads the old one's answers.
          const key = `${credentialId} ${call.credential_stamps[credentialId] ?? ""} ${url}`
          const kept = answers.get(key)
          if (kept !== undefined && now - kept.at < slackAnswerMillis && (kept.at > began || !(fresh || always))) return kept.answer
          const { status, body } = yield* brokerFetchBytes(listener, credentialId, { method: "GET", url }).pipe(
            Effect.mapError((failed) => new SlackLookupFailed({ detail: failed.detail })),
          )
          const answer = { status, body }
          answers.delete(key)
          if (status === 200 && Option.isSome(decodeOk(new TextDecoder().decode(body)))) {
            answers.set(key, { at: yield* Clock.currentTimeMillis, answer })
            const [oldest] = answers.keys()
            if (answers.size > maxAnswers && oldest !== undefined) answers.delete(oldest)
          }
          return answer
        }),
    }),
  )

const resolverFor = (call: AuthorizeRequest, always: boolean) =>
  Effect.gen(function* () {
    const { brokerFetch, seamSecret } = yield* WebConfig
    if (brokerFetch === undefined || seamSecret === undefined) return unavailableSlackResolver
    const target = yield* Effect.option(fetchListenerTarget(brokerFetch, "/v1/fetch"))
    return Option.isNone(target) ? unavailableSlackResolver : yield* brokerSlackResolver({ target: target.value, secret: seamSecret, timeout: defaultFetchTimeout }, call, always)
  })

export const withSlackLookups = <A, E, R>(effect: Effect.Effect<A, E, R>, call: AuthorizeRequest) =>
  Effect.provideServiceEffect(effect, SlackResolver, resolverFor(call, false))

export const withFreshSlackLookups = <A, E, R>(effect: Effect.Effect<A, E, R>, call: AuthorizeRequest) =>
  Effect.provideServiceEffect(effect, SlackResolver, resolverFor(call, true))
