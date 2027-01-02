/**
 * The HTTP client for the scro agent API. It calls `SCRO_GATE_URL`
 * (default `https://scro.agent`) with the platform `fetch`. On the agent
 * machine that request goes through the proxy process: Bun's `fetch` reads
 * `HTTPS_PROXY` and trusts the CAs in `SSL_CERT_FILE` and
 * `NODE_EXTRA_CA_CERTS`, and the proxy process adds the signed agent id.
 * When the proxy listener refuses the tunnel with `407`, the error carries the
 * listener's own reason (`proxy-refusal.ts`), which `fetch` does not report.
 */
import { homedir } from "node:os"
import { AgentError } from "@scro/core/github"
import { Config, Context, Effect, Layer, Option, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import packageJson from "../package.json" with { type: "json" }
import { CONFINEMENT_ACTIVE_ENV, CONFINEMENT_PROFILE_ENV } from "./confinement/env-extract"
import { proxyRefusal } from "./proxy-refusal"
import { detectActiveConfinedSession } from "./confinement/detect"

export const defaultUrl = "https://scro.agent"

/** How long one call may take, unless the caller says otherwise. */
const callTimeoutMillis = 30_000

/** A call failed: scro was unreachable, refused the call, or sent a reply the CLI cannot read. */
export class ClientError extends Schema.TaggedError<ClientError>()("ClientError", {
  message: Schema.String,
  /** The HTTP status scro answered with, or the proxy listener's refusal of the tunnel, such as `407`. */
  status: Schema.optionalKey(Schema.Int),
  /** The refusal's `error` code, when the answer was a proxy process refusal `{error, message}`. */
  error: Schema.optionalKey(Schema.String),
  /** The clashing stored credential id, when a refusal names one. */
  credentialId: Schema.optionalKey(Schema.String),
  /** No answer came: the proxy host refused or dropped the connection, or the reply broke off. */
  unanswered: Schema.optionalKey(Schema.Boolean),
}) {}

/**
 * Whether `error` means scro is out of reach for now, as while it restarts:
 * no answer, or a `502` or `503` from the proxy process, such as "the gate
 * process did not answer" or "vault locked". `scro wait` waits through it.
 */
export const outage = (error: ClientError): boolean => error.unanswered === true || error.status === 502 || error.status === 503

export const isUpdateNotice = (error: ClientError): boolean => error.status === 503 && error.error === "updating"

/** A refusal the proxy process answers itself, such as the intake routes' (`proxy/docs/intake.md` §3). */
const ProxyRefusal = Schema.Struct({
  error: Schema.String,
  message: Schema.String,
  credential_id: Schema.optionalKey(Schema.String),
})

/** A refusal the proxy process answers on any other route of the agent host, such as "vault locked". */
const ProxyMessage = Schema.Struct({ message: Schema.String })

const proxyHint =
  "Set HTTPS_PROXY to the proxy process (with your machine token) and SSL_CERT_FILE or NODE_EXTRA_CA_CERTS to the proxy CA."

/** Error codes of a proxy host that never answered: refused, reset, no address or no route. */
const noAnswerCodes = new Set(["ECONNREFUSED", "ECONNRESET", "ENOTFOUND", "EAI_AGAIN", "EHOSTUNREACH", "ENETUNREACH", "ETIMEDOUT"])

/** Whether `fetch` failed for want of any answer, not on the proxy's certificate or its refusal of the tunnel. */
const noAnswer = (error: unknown): boolean =>
  error instanceof Error &&
  (error.name === "TimeoutError" || ("code" in error && typeof error.code === "string" && noAnswerCodes.has(error.code)))

/** What to do when the proxy host gave no answer. Names the host alone: `HTTPS_PROXY` carries the capability token. */
const unansweredHint = (host: string) =>
  `The proxy process at ${host} did not answer: it may be restarting, or this computer cannot reach ${host}. scro vault wait waits for it.`

/** What to do about a 401: scro got the call without the proxy process's signature. */
const unsignedHint = (url: string) =>
  url === defaultUrl
    ? `scro trusts only calls the proxy process signs. ${proxyHint}`
    : `scro trusts only calls the proxy process signs. SCRO_GATE_URL is set to ${url}, which skips the proxy process: unset it, and the CLI calls ${defaultUrl} through the proxy process.`

const statusHints: Record<number, string> = {
  403: "The proxy process refused the call. Check that your machine token is valid and the vault is unlocked.",
  503: "The gate process or the proxy process is not ready. Ask the person to check the scro setup.",
}

export interface CallOptions {
  readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: unknown
  readonly timeoutMillis?: number
  /** Leave out the `nonce` query parameter, for routes the proxy process serves itself and signs nothing for. */
  readonly noNonce?: boolean
}

const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error))

/** The status of the proxy listener's answer to the CONNECT, when Bun's `fetch` failed on it, such as `407`. */
const tunnelStatus = (error: unknown): number | undefined => {
  if (!(error instanceof Error) || !("code" in error) || error.code !== "ERR_PROXY_TUNNEL") return undefined
  const status = /\b([1-5]\d\d)\b/.exec(error.message)?.[1]
  return status === undefined ? undefined : Number(status)
}

/** A fresh query parameter per call, so two equal calls in one second carry different broker signatures. */
const nonce = () => Base64Url.encode(crypto.getRandomValues(new Uint8Array(12)))

const errorMessage = (status: number, text: string, url: string): string => {
  const refusal = Schema.decodeUnknownOption(Schema.fromJsonString(ProxyRefusal))(text)
  const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(AgentError))(text)
  const message = Schema.decodeUnknownOption(Schema.fromJsonString(ProxyMessage))(text)
  const reason = Option.isSome(refusal)
    ? refusal.value.message
    : Option.isSome(decoded)
      ? decoded.value.error
      : Option.isSome(message)
        ? message.value.message
        : (text.split("\n")[0] ?? "").slice(0, 300)
  // A refusal with its own `error` code is the intake routes', and their caller says what to do; one with a
  // message of its own says it, as does the gate's answer to a call signed before it restarted.
  const saysWhat = Option.isSome(refusal) || Option.isSome(message) || reason.startsWith("scro restarted")
  const hint = status === 401 ? unsignedHint(url) : saysWhat ? undefined : statusHints[status]
  // scro's own message names itself already.
  const first = /^scro\b/.test(reason) ? reason : `scro answered ${status}${reason === "" ? "" : `: ${reason}`}`
  return [first, ...(hint === undefined ? [] : [hint])].join("\n")
}

export class ScroClient extends Context.Service<
  ScroClient,
  {
    readonly url: string
    call<A>(
      method: "GET" | "POST",
      path: string,
      schema: Schema.Decoder<A>,
      options?: CallOptions,
    ): Effect.Effect<A, ClientError>
  }
>()("@scro/cli/client/ScroClient") {
  static readonly layer = Layer.effect(
    ScroClient,
    Effect.gen(function* () {
      const confinementActiveEnv = (yield* Config.String(CONFINEMENT_ACTIVE_ENV).pipe(Config.withDefault(""))).trim()
      const confinementProfileEnv = (yield* Config.String(CONFINEMENT_PROFILE_ENV).pipe(Config.withDefault(""))).trim()
      const home = yield* Config.String("HOME").pipe(Config.withDefault(homedir()))
      const httpsProxy = yield* Config.String("HTTPS_PROXY").pipe(Config.withDefault(""))
      const httpsProxyLower = yield* Config.String("https_proxy").pipe(Config.withDefault(""))
      const nodeExtraCaCerts = yield* Config.String("NODE_EXTRA_CA_CERTS").pipe(Config.withDefault(""))
      const sslCertFile = yield* Config.String("SSL_CERT_FILE").pipe(Config.withDefault(""))
      const requestsCaBundle = yield* Config.String("REQUESTS_CA_BUNDLE").pipe(Config.withDefault(""))
      const probeEnv: Record<string, string> = {}
      if (confinementActiveEnv !== "") probeEnv[CONFINEMENT_ACTIVE_ENV] = confinementActiveEnv
      if (confinementProfileEnv !== "") probeEnv[CONFINEMENT_PROFILE_ENV] = confinementProfileEnv
      if (httpsProxy !== "") probeEnv["HTTPS_PROXY"] = httpsProxy
      if (httpsProxyLower !== "") probeEnv["https_proxy"] = httpsProxyLower
      if (nodeExtraCaCerts !== "") probeEnv["NODE_EXTRA_CA_CERTS"] = nodeExtraCaCerts
      if (sslCertFile !== "") probeEnv["SSL_CERT_FILE"] = sslCertFile
      if (requestsCaBundle !== "") probeEnv["REQUESTS_CA_BUNDLE"] = requestsCaBundle
      const confinementActive = yield* Effect.promise(() =>
        detectActiveConfinedSession({ home, env: probeEnv }).catch(() => true),
      )
      const rawUrl = (yield* Config.String("SCRO_GATE_URL").pipe(Config.withDefault(defaultUrl))).trim()
      const parsedGateUrl = URL.parse(rawUrl)
      const isCanonicalDefaultUrl =
        parsedGateUrl !== null &&
        parsedGateUrl.protocol === "https:" &&
        parsedGateUrl.hostname.toLowerCase() === "scro.agent" &&
        (parsedGateUrl.port === "" || parsedGateUrl.port === "443") &&
        parsedGateUrl.username === "" &&
        parsedGateUrl.password === "" &&
        parsedGateUrl.search === "" &&
        parsedGateUrl.hash === "" &&
        (parsedGateUrl.pathname === "" || parsedGateUrl.pathname === "/")
      if (confinementActive && !isCanonicalDefaultUrl) {
        return yield* Effect.fail(
          new ClientError({
            message: `scro: refusing non-default SCRO_GATE_URL (${rawUrl}) while local confinement is active; unset SCRO_GATE_URL so the CLI calls ${defaultUrl} through the proxy process.`,
          }),
        )
      }
      const url = isCanonicalDefaultUrl ? defaultUrl : rawUrl.replace(/\/+$/, "")
      const proxy = yield* Config.option(Config.String("HTTPS_PROXY").pipe(Config.orElse(() => Config.String("https_proxy"))))
      // Only the default URL surely goes through the proxy: NO_PROXY may exempt another.
      const proxyUrl = url === defaultUrl ? Option.getOrUndefined(Option.flatMap(proxy, (p) => Option.fromNullishOr(URL.parse(p)))) : undefined
      const proxyHost = proxyUrl?.host

      const call = <A>(method: "GET" | "POST", path: string, schema: Schema.Decoder<A>, options: CallOptions = {}) =>
        Effect.gen(function* () {
          const target = new URL(`${url}${path}`)
          for (const [key, value] of Object.entries(options.query ?? {})) target.searchParams.set(key, value)
          if (options.noNonce !== true) target.searchParams.set("nonce", nonce())
          const response = yield* Effect.tryPromise({
            try: (signal) =>
              fetch(target, {
                method,
                headers: {
                  accept: "application/json",
                  "user-agent": `scro-cli/${packageJson.version}`,
                  ...(options.body === undefined ? {} : { "content-type": "application/json" }),
                  ...options.headers,
                },
                ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
                signal: AbortSignal.any([signal, AbortSignal.timeout(options.timeoutMillis ?? callTimeoutMillis)]),
              }),
            catch: (error) => {
              const status = tunnelStatus(error)
              // Without HTTPS_PROXY the call never reaches the proxy process: a setup error, not an outage.
              const unanswered = proxyHost !== undefined && status === undefined && noAnswer(error)
              return new ClientError({
                message: `Could not reach scro at ${url}: ${messageOf(error)}\n${unanswered ? unansweredHint(proxyHost) : proxyHint}`,
                ...(status === undefined ? {} : { status }),
                ...(unanswered ? { unanswered } : {}),
              })
            },
          }).pipe(
            Effect.catchTag("ClientError", (error) =>
              Effect.flatMap(
                error.status === 407 && proxyUrl !== undefined
                  ? proxyRefusal(proxyUrl, `${target.hostname}:${target.port === "" ? "443" : target.port}`)
                  : Effect.succeed(undefined),
                (reason) => Effect.fail(reason === undefined ? error : new ClientError({ message: `${reason}\n${error.message}`, status: 407 })),
              ),
            ),
          )
          const text = yield* Effect.tryPromise({
            try: () => response.text(),
            catch: (error) => new ClientError({ message: `The reply from scro broke off: ${messageOf(error)}`, unanswered: true }),
          })
          if (!response.ok) {
            const refusal = Schema.decodeUnknownOption(Schema.fromJsonString(ProxyRefusal))(text)
            return yield* new ClientError({
              message: errorMessage(response.status, text, url),
              status: response.status,
              ...(Option.isSome(refusal)
                ? {
                    error: refusal.value.error,
                    ...(refusal.value.credential_id === undefined ? {} : { credentialId: refusal.value.credential_id }),
                  }
                : {}),
            })
          }
          return yield* Schema.decodeUnknownEffect(Schema.fromJsonString(schema))(text).pipe(
            Effect.mapError(
              () =>
                new ClientError({
                  message: `scro sent a reply this CLI cannot read. Is ${url} scro, and is this CLI current?`,
                }),
            ),
          )
        })

      return ScroClient.of({ url, call })
    }),
  )
}
