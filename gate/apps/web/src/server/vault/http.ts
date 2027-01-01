/**
 * The transport of `/v1/vault/{name}` (`proxy/docs/vault-relay.md` §1,
 * `proxy/docs/seam.md` §5): the proxy process relays the vault page's
 * ceremony calls here with the seam secret and `X-Scro-Vault-Origin`. Every
 * body is strict JSON of at most 64 KiB, and every refusal is
 * `{"error", "message"}`. Anything unexpected is `500 internal`: a failure
 * never applies a change.
 */
import { Clock, Effect, Option, Redacted, Schema, type SchemaAST } from "effect"
import { SqlClient } from "effect/sql"
import { AuthenticationResponseJSON } from "../../lib/webauthn-json"
import { bearerMatches } from "../authorize/authorize"
import { WebConfig } from "../config"
import { RelayAuthContext } from "../fence"
import { readAtMost } from "../http"
import { parseStrictJson, sha256Hex } from "../proxy-devices"
import { boundText } from "@scro/core"
import { countUsage } from "../telemetry/usage"
import { verifyRelayDeviceAuthHeader, verifyScopedDenyAuthHeader } from "./device-auth"

export const vaultErrorCodes = {
  bad_request: 400,
  unauthorized: 401,
  device_proof_required: 401,
  assertion_refused: 403,
  unlocks_required: 403,
  device_proof_invalid: 403,
  device_confirmation_required: 403,
  device_not_known: 403,
  passkey_removed: 403,
  ceremony_mac_invalid: 403,
  ui_key_bind_required: 403,
  ui_bind_nonce_mismatch: 403,
  gate_key_mismatch: 403,
  permit_purpose_mismatch: 403,
  permit_commit_mismatch: 403,
  not_found: 404,
  not_pending: 409,
  intent_version: 409,
  intent_changed: 409,
  not_one_group: 409,
  grant_refused: 409,
  stale_policy: 409,
  stale_proposal: 409,
  closed_proposal: 409,
  standing_deny: 409,
  loosening_unconfirmed: 409,
  high_impact_unconfirmed: 409,
  escalation_unconfirmed: 409,
  approval_in_flight: 409,
  replacement_conflict: 409,
  stale_bundle: 409,
  template_stale: 409,
  policy_floor_failed: 409,
  policy_changed: 409,
  already_allowed: 409,
  not_blocked: 409,
  not_frozen: 409,
  device_revoked: 409,
  enforcement_generation_mismatch: 409,
  fence_mismatch: 409,
  staged_row_superseded: 409,
  ceremony_gone: 410,
  passkeys_unavailable: 503,
  fence_uncertain: 503,
  internal: 500,
} as const

export type VaultErrorCode = keyof typeof vaultErrorCodes

const isCode = (code: string): code is VaultErrorCode => Object.hasOwn(vaultErrorCodes, code)

/** A refusal the vault page shows: the code and a message for the person, as text. */
export class VaultError extends Schema.TaggedError<VaultError>()("VaultError", {
  code: Schema.String.check(Schema.makeFilter((code: string) => (isCode(code) ? undefined : "not a vault error code"))),
  message: Schema.String,
}) {}

export const vaultError = (code: VaultErrorCode, message: string) => new VaultError({ code, message })

export const ceremonyGone = vaultError("ceremony_gone", "This step has expired, was used, or began before scro was updated. Start again from the scro page.")

/** The gate takes at most this much request body (`server/http.ts`). */
export const vaultBodyBytes = 64 * 1024

const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

/** The assertion of a finish call: WebAuthn JSON of at most 16 KiB. */
/**
 * The assertion shape `proxy/docs/vault-relay.md` §2 fixes: `id` equal to
 * `rawId` and an empty `clientExtensionResults`, at most 16 KiB. The gate
 * stores it as signed, and the proxy process's `/v1/verify-assertion` takes
 * only this shape back.
 */
export const VaultAssertion = AuthenticationResponseJSON.check(
  Schema.makeFilter((a) =>
    a.id !== a.rawId ? "the assertion's id differs from its rawId" : JSON.stringify(a).length <= 16 * 1024 ? undefined : "the assertion is over 16 KiB",
  ),
)

/** base64url of 16 random bytes: a ceremony id, a draft id, a sign-in nonce or code. */
export const Id128 = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9_-]{21}[AQgw]$/))

/** Request metadata forwarded to R21 relay handlers (for X-Scro-Device-Auth / X-Scro-Scoped-Deny-Auth). */
export interface VaultCallContext {
  readonly rawBodyBytes: Uint8Array
  readonly rawBodyText: string
  readonly headers: Headers
  /** Internal seam response headers emitted ONLY on `/v1/vault/{name}` responses (never public origins). */
  readonly responseHeaders: Headers
  readonly relayName: string
}

/** One relay name: its body's schema and what it does with the body. */
export interface VaultCall<R> {
  readonly run: (body: unknown, ctx?: VaultCallContext) => Effect.Effect<unknown, VaultError, R>
}

const fallbackVaultCallContext = (): VaultCallContext => ({
  rawBodyBytes: new Uint8Array(),
  rawBodyText: "",
  headers: new Headers(),
  responseHeaders: new Headers(),
  relayName: "",
})

/** A relay name whose body decodes strictly with `schema`. */
export const vaultCall = <A, R>(
  schema: Schema.Decoder<A>,
  run: (body: A, ctx: VaultCallContext) => Effect.Effect<unknown, VaultError, R>,
): VaultCall<R> => ({
  run: (body, ctx) =>
    Schema.decodeUnknownEffect(schema, strict)(body).pipe(
      Effect.mapError(() => vaultError("bad_request", "The request body is not what this step takes.")),
      Effect.flatMap((decoded) => run(decoded, ctx ?? fallbackVaultCallContext())),
    ),
})

const answer = (status: number, body: unknown, headers?: Headers) =>
  headers === undefined ? Response.json(body, { status }) : Response.json(body, { status, headers })

const GateMetaLightRow = Schema.Struct({
  vault_id: Schema.NullOr(Schema.String),
  enforcement_mode: Schema.String,
  enforcement_generation: Schema.Number,
})

const ApprovalIdEnvelope = Schema.Struct({
  approval_id: Schema.String,
})

const readVaultRouteMeta = Effect.gen(function* () {
  const sqlOpt = yield* Effect.serviceOption(SqlClient.SqlClient)
  if (Option.isNone(sqlOpt)) return Option.none<typeof GateMetaLightRow.Type>()
  const sql = sqlOpt.value
  const rows = yield* sql`
    SELECT vault_id, enforcement_mode, enforcement_generation FROM gate_meta WHERE id = 1
  `.pipe(
    Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(GateMetaLightRow))),
    Effect.option,
  )
  return Option.flatMap(rows, (list) => Option.fromNullishOr(list[0]))
})

const refusal = (error: VaultError) => {
  const code = isCode(error.code) ? error.code : "internal"
  return countUsage("ceremony_refusals", code).pipe(
    Effect.as(answer(vaultErrorCodes[code], { error: code, message: boundText(error.message, 500) })),
  )
}

const readBody = (request: Request) =>
  Effect.gen(function* () {
    const type = request.headers.get("content-type") ?? ""
    if (!/^application\/json\s*(;|$)/i.test(type)) return yield* vaultError("bad_request", "Send application/json.")
    if (Number(request.headers.get("content-length") ?? 0) > vaultBodyBytes) {
      return yield* vaultError("bad_request", "The request body is over 64 KiB.")
    }
    const rawBodyBytes = yield* Effect.tryPromise({
      try: () => readAtMost(request.body, vaultBodyBytes),
      catch: () => vaultError("bad_request", "The request body could not be read."),
    })
    if (rawBodyBytes === undefined) return yield* vaultError("bad_request", "The request body is over 64 KiB.")
    const text = yield* Effect.try({
      try: () => new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(rawBodyBytes),
      catch: () => vaultError("bad_request", "The request body is not valid UTF-8."),
    })
    const parsed = yield* Effect.try({
      try: (): unknown => parseStrictJson(text),
      catch: () => vaultError("bad_request", "The request body is not valid strict JSON."),
    })
    return { parsed, rawBodyBytes, rawBodyText: text }
  })

/**
 * `POST /v1/vault/{name}`: checks the seam secret, then the vault origin the
 * proxy process names against `SCRO_GATE_VAULT_URL`, then runs the name.
 */
export const vaultRoute =
  <R>(calls: Readonly<Record<string, VaultCall<R>>>) =>
  (request: Request) =>
    Effect.gen(function* () {
      const config = yield* WebConfig
      if (config.seamSecret === undefined || !bearerMatches(request.headers.get("authorization"), config.seamSecret)) {
        return yield* vaultError("unauthorized", "The seam secret is missing or wrong.")
      }
      const origin = request.headers.get("x-scro-vault-origin")
      if (origin === null) return yield* vaultError("bad_request", "X-Scro-Vault-Origin is missing.")
      if (config.vault === undefined || origin !== config.vault.origin) {
        return yield* vaultError("bad_request", "X-Scro-Vault-Origin is not the vault origin the gate process is configured with.")
      }
      const name = new URL(request.url).pathname.replace(/^\/v1\/vault\//, "")
      const call = Object.hasOwn(calls, name) ? calls[name] : undefined
      if (call === undefined) return yield* vaultError("not_found", "The gate process serves no such step.")
      const { parsed, rawBodyBytes, rawBodyText } = yield* readBody(request)
      const responseHeaders = new Headers()
      const ctx: VaultCallContext = {
        rawBodyBytes,
        rawBodyText,
        headers: request.headers,
        responseHeaders,
        relayName: name,
      }
      const metaOpt = yield* readVaultRouteMeta
      if (Option.isSome(metaOpt) && name.endsWith(".finish") && metaOpt.value.enforcement_generation >= 1) {
        const meta = metaOpt.value
        if (
          meta.vault_id === null ||
          meta.enforcement_mode === "fenced" ||
          meta.enforcement_mode === "reset_pending" ||
          meta.enforcement_mode === "uninitialized"
        ) {
          return yield* vaultError("unauthorized", `Gate is in ${meta.enforcement_mode} mode.`)
        }
        const nowSeconds = Math.floor((yield* Clock.currentTimeMillis) / 1000)
        const seamSecret = Redacted.value(config.seamSecret)
        const rawBodySha256 = sha256Hex(rawBodyBytes)
        if (name === "approval.deny_scoped.finish") {
          const decodedApproval = Schema.decodeUnknownOption(ApprovalIdEnvelope)(parsed)
          if (Option.isNone(decodedApproval)) {
            return yield* vaultError("bad_request", "The request body is not what this step takes.")
          }
          const verified = yield* verifyScopedDenyAuthHeader({
            headerValue: request.headers.get("x-scro-scoped-deny-auth"),
            seamSecret,
            expectedApprovalId: decodedApproval.value.approval_id,
            expectedVaultId: meta.vault_id,
            expectedEnforcementGeneration: String(meta.enforcement_generation),
            expectedUiOrigin: config.origin,
            expectedVaultOrigin: config.vault.origin,
            rawBodyBytes,
            nowSeconds,
          })
          const result = yield* call
            .run(parsed, ctx)
            .pipe(
              Effect.provideService(RelayAuthContext, {
                kind: "scoped_deny_auth",
                payload: verified,
                rawBodySha256,
              }),
            )
          return answer(200, result, responseHeaders)
        }
        const verified = yield* verifyRelayDeviceAuthHeader({
          headerValue: request.headers.get("x-scro-device-auth"),
          seamSecret,
          expectedRelayName: name,
          expectedVaultId: meta.vault_id,
          expectedEnforcementGeneration: String(meta.enforcement_generation),
          expectedUiOrigin: config.origin,
          expectedVaultOrigin: config.vault.origin,
          rawBodyBytes,
          nowSeconds,
        })
        const result = yield* call
          .run(parsed, ctx)
          .pipe(
            Effect.provideService(RelayAuthContext, {
              kind: "device_auth",
              payload: verified,
              rawBodySha256,
            }),
          )
        return answer(200, result, responseHeaders)
      }
      return answer(200, yield* call.run(parsed, ctx), responseHeaders)
    }).pipe(
      Effect.catchTag("VaultError", (error) => refusal(error)),
      Effect.catchCause((cause) =>
        Effect.logError("vault call failed", cause).pipe(
          Effect.andThen(countUsage("ceremony_refusals", "internal")),
          Effect.as(answer(500, { error: "internal", message: "The gate process failed. Start again from the scro page." })),
        ),
      ),
    )
