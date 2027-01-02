import {
  clampAgentNoteMaxChars,
  clampReplyTimeoutSeconds,
  defaultAgentNoteMaxChars,
  defaultOrgMaxReplyTimeoutSeconds,
  defaultPrincipalId,
  defaultReplyTimeoutSeconds,
  effectivePrincipalId,
  hardMaxReplyTimeoutSeconds,
  PrincipalId,
} from "@scro/core"
import { Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { AfterDecision, SettingsRequest, SettingsResponse } from "../lib/approval-api"
import { ApiError, respond } from "./http"
import { protectedRead, readAuthenticatedJson } from "./sessions"
import { vaultCall, vaultError } from "./vault/http"

/** Standard unsigned approval duration shortcuts returned when a principal has not customized them. */
export const defaultPersonGrantDurations: ReadonlyArray<number> = [5, 15, 60, 240]

const StoredGrantDurations = Schema.fromJsonString(Schema.Array(Schema.Int))

/** Normalize unsigned duration shortcuts: positive integer minutes `1..1440`, deduped, sorted ascending, max 12. */
export const normalizePersonGrantDurations = (values: ReadonlyArray<number>): ReadonlyArray<number> => {
  const unique = new Set<number>()
  for (const raw of values) {
    if (!Number.isInteger(raw) || raw < 1 || raw > 1440) continue
    unique.add(raw)
  }
  return [...unique].sort((a, b) => a - b).slice(0, 12)
}

export interface ScopedPersonSettings {
  /** Where the gate app goes once the person decides a request: `next` until they pick another. */
  readonly afterDecision: Effect.Effect<AfterDecision>
  /** Whether approval passkey taps skip the vault confirmation screen and return straight to scro. */
  readonly skipApprovalDone: Effect.Effect<boolean>
  /** Effective unsigned approval duration shortcuts (falls back to `[5, 15, 60, 240]` when NULL). */
  readonly grantDurations: Effect.Effect<ReadonlyArray<number>>
  /** Explicitly saved duration shortcuts, or `null` when the principal still uses defaults. */
  readonly customGrantDurations: Effect.Effect<ReadonlyArray<number> | null>
  /** Max characters for creation-time agent notes (`0..2000`, default `500`). */
  readonly agentNoteMaxChars: Effect.Effect<number>
  /** Default `Ask agent` reply timeout in seconds (`0..900`, default `45`). */
  readonly defaultReplyTimeoutSeconds: Effect.Effect<number>
  /** Max `Ask agent` reply timeout ceiling in seconds (`0..900`, default `300`). */
  readonly orgMaxReplyTimeoutSeconds: Effect.Effect<number>
  setAfterDecision(value: AfterDecision): Effect.Effect<void>
  setSkipApprovalDone(value: boolean): Effect.Effect<void>
  setGrantDurations(values: ReadonlyArray<number> | null): Effect.Effect<void>
  setAgentNoteMaxChars(value: number): Effect.Effect<void>
  setDefaultReplyTimeoutSeconds(value: number): Effect.Effect<void>
  setOrgMaxReplyTimeoutSeconds(value: number): Effect.Effect<void>
}

/**
 * Per-principal settings for the gate app (C217), keyed by `principal_id`.
 * Solo-mode callers read and write the default `"owner"` principal; session
 * routes scope reads and writes to `effectivePrincipalId(session.principalId)`.
 * None widens access, so a session changes its own settings without a passkey.
 */
export class PersonSettings extends Context.Service<
  PersonSettings,
  ScopedPersonSettings & {
    forPrincipal(principalId: string): ScopedPersonSettings
  }
>()("@scro/web/server/person-settings/PersonSettings") {
  static readonly layer = Layer.effect(
    PersonSettings,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const find = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: Schema.Struct({
          after_decision: AfterDecision,
          skip_approval_done: Schema.Literals([0, 1]),
          grant_durations_json: Schema.NullOr(Schema.String),
          agent_note_max_chars: Schema.Number,
          default_reply_timeout_seconds: Schema.Number,
          org_max_reply_timeout_seconds: Schema.Number,
        }),
        execute: (principalId) =>
          sql`SELECT after_decision, skip_approval_done, grant_durations_json, agent_note_max_chars, default_reply_timeout_seconds, org_max_reply_timeout_seconds
              FROM person_settings WHERE principal_id = ${principalId}`,
      })
      const makeScoped = (rawPrincipalId: string): ScopedPersonSettings => {
        const principalId = effectivePrincipalId(rawPrincipalId)
        const ensureRow = sql`
          INSERT INTO person_settings (principal_id, after_decision, skip_approval_done, agent_note_max_chars, default_reply_timeout_seconds, org_max_reply_timeout_seconds)
          VALUES (${principalId}, 'next', 0, ${defaultAgentNoteMaxChars}, ${defaultReplyTimeoutSeconds}, ${defaultOrgMaxReplyTimeoutSeconds})
          ON CONFLICT (principal_id) DO NOTHING
        `.pipe(Effect.asVoid, Effect.orDie)
        return {
          afterDecision: find(principalId).pipe(
            Effect.map(Option.match({ onNone: (): AfterDecision => "next", onSome: (row) => row.after_decision })),
            Effect.orDie,
          ),
          skipApprovalDone: find(principalId).pipe(
            Effect.map(Option.match({ onNone: () => false, onSome: (row) => row.skip_approval_done === 1 })),
            Effect.orDie,
          ),
          customGrantDurations: find(principalId).pipe(
            Effect.map(
              Option.match({
                onNone: () => null,
                onSome: (row) => {
                  if (row.grant_durations_json === null) return null
                  const parsed = Schema.decodeUnknownOption(StoredGrantDurations)(row.grant_durations_json)
                  if (Option.isNone(parsed)) return null
                  const normalized = normalizePersonGrantDurations(parsed.value)
                  return normalized.length === 0 ? null : normalized
                },
              }),
            ),
            Effect.orDie,
          ),
          grantDurations: find(principalId).pipe(
            Effect.map(
              Option.match({
                onNone: () => defaultPersonGrantDurations,
                onSome: (row) => {
                  if (row.grant_durations_json === null) return defaultPersonGrantDurations
                  const parsed = Schema.decodeUnknownOption(StoredGrantDurations)(row.grant_durations_json)
                  if (Option.isNone(parsed)) return defaultPersonGrantDurations
                  const normalized = normalizePersonGrantDurations(parsed.value)
                  return normalized.length === 0 ? defaultPersonGrantDurations : normalized
                },
              }),
            ),
            Effect.orDie,
          ),
          agentNoteMaxChars: find(principalId).pipe(
            Effect.map(
              Option.match({
                onNone: () => defaultAgentNoteMaxChars,
                onSome: (row) => row.agent_note_max_chars,
              }),
            ),
            Effect.orDie,
          ),
          defaultReplyTimeoutSeconds: find(principalId).pipe(
            Effect.map(
              Option.match({
                onNone: () => defaultReplyTimeoutSeconds,
                onSome: (row) => row.default_reply_timeout_seconds,
              }),
            ),
            Effect.orDie,
          ),
          orgMaxReplyTimeoutSeconds: find(principalId).pipe(
            Effect.map(
              Option.match({
                onNone: () => defaultOrgMaxReplyTimeoutSeconds,
                onSome: (row) => row.org_max_reply_timeout_seconds,
              }),
            ),
            Effect.orDie,
          ),
          setAfterDecision: (value) =>
            Effect.gen(function* () {
              yield* ensureRow
              yield* sql`UPDATE person_settings SET after_decision = ${value} WHERE principal_id = ${principalId}`.pipe(
                Effect.asVoid,
                Effect.orDie,
              )
            }),
          setSkipApprovalDone: (value) =>
            Effect.gen(function* () {
              yield* ensureRow
              yield* sql`UPDATE person_settings SET skip_approval_done = ${value ? 1 : 0} WHERE principal_id = ${principalId}`.pipe(
                Effect.asVoid,
                Effect.orDie,
              )
            }),
          setGrantDurations: (values) =>
            Effect.gen(function* () {
              yield* ensureRow
              const normalized = values === null ? null : normalizePersonGrantDurations(values)
              const encoded = normalized === null || normalized.length === 0 ? null : JSON.stringify(normalized)
              yield* sql`UPDATE person_settings SET grant_durations_json = ${encoded} WHERE principal_id = ${principalId}`.pipe(
                Effect.asVoid,
                Effect.orDie,
              )
            }),
          setAgentNoteMaxChars: (value) =>
            Effect.gen(function* () {
              const clamped = clampAgentNoteMaxChars(value)
              yield* ensureRow
              yield* sql`UPDATE person_settings SET agent_note_max_chars = ${clamped} WHERE principal_id = ${principalId}`.pipe(
                Effect.asVoid,
                Effect.orDie,
              )
            }),
          setDefaultReplyTimeoutSeconds: (value) =>
            Effect.gen(function* () {
              const max = yield* find(principalId).pipe(
                Effect.map(
                  Option.match({
                    onNone: () => defaultOrgMaxReplyTimeoutSeconds,
                    onSome: (row) => row.org_max_reply_timeout_seconds,
                  }),
                ),
                Effect.orDie,
              )
              const clamped = clampReplyTimeoutSeconds(value, defaultReplyTimeoutSeconds, max)
              yield* ensureRow
              yield* sql`UPDATE person_settings SET default_reply_timeout_seconds = ${clamped} WHERE principal_id = ${principalId}`.pipe(
                Effect.asVoid,
                Effect.orDie,
              )
            }),
          setOrgMaxReplyTimeoutSeconds: (value) =>
            Effect.gen(function* () {
              const clampedMax = Math.max(0, Math.min(hardMaxReplyTimeoutSeconds, Math.trunc(value)))
              yield* ensureRow
              yield* sql`UPDATE person_settings SET org_max_reply_timeout_seconds = ${clampedMax}, default_reply_timeout_seconds = min(default_reply_timeout_seconds, ${clampedMax}) WHERE principal_id = ${principalId}`.pipe(
                Effect.asVoid,
                Effect.orDie,
              )
            }),
        }
      }
      const owner = makeScoped(defaultPrincipalId)
      return PersonSettings.of({
        ...owner,
        forPrincipal: makeScoped,
      })
    }),
  )
}

/** GET /api/settings: per-principal ergonomics scoped to the caller, plus vault-wide comms limits from `'owner'`. */
export const getSettings = (request: Request) =>
  respond(
    protectedRead(request, (session) =>
      Effect.gen(function* () {
        const root = yield* PersonSettings
        const personal = root.forPrincipal(effectivePrincipalId(session.principalId))
        const vault = root.forPrincipal(defaultPrincipalId)
        const customGrantDurations = yield* personal.customGrantDurations
        const settings: SettingsResponse = {
          afterDecision: yield* personal.afterDecision,
          skipApprovalDone: yield* personal.skipApprovalDone,
          ...(customGrantDurations === null ? {} : { grantDurations: [...customGrantDurations] }),
          agentNoteMaxChars: yield* vault.agentNoteMaxChars,
          defaultReplyTimeoutSeconds: yield* vault.defaultReplyTimeoutSeconds,
          orgMaxReplyTimeoutSeconds: yield* vault.orgMaxReplyTimeoutSeconds,
        }
        return Response.json(settings)
      }),
    ),
  )

/** POST /api/settings: updates per-principal ergonomics for the caller; gates org-wide comms limits to owner/admin. */
export const settingsRoute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(SettingsRequest, request)
      if (
        body.afterDecision === undefined &&
        body.skipApprovalDone === undefined &&
        body.grantDurations === undefined &&
        body.agentNoteMaxChars === undefined &&
        body.defaultReplyTimeoutSeconds === undefined &&
        body.orgMaxReplyTimeoutSeconds === undefined
      ) {
        return yield* new ApiError({ status: 400, message: "No setting provided." })
      }
      const principalId = effectivePrincipalId(session.principalId)
      const mutatesOrgComms =
        body.agentNoteMaxChars !== undefined ||
        body.defaultReplyTimeoutSeconds !== undefined ||
        body.orgMaxReplyTimeoutSeconds !== undefined
      if (mutatesOrgComms && principalId !== defaultPrincipalId) {
        return yield* new ApiError({
          status: 403,
          message: "Only vault owners can change organization communication limits.",
        })
      }
      const root = yield* PersonSettings
      const personal = root.forPrincipal(principalId)
      if (body.afterDecision !== undefined) yield* personal.setAfterDecision(body.afterDecision)
      if (body.skipApprovalDone !== undefined) yield* personal.setSkipApprovalDone(body.skipApprovalDone)
      if (body.grantDurations !== undefined) yield* personal.setGrantDurations(body.grantDurations)
      if (mutatesOrgComms) {
        const vault = root.forPrincipal(defaultPrincipalId)
        if (body.agentNoteMaxChars !== undefined) yield* vault.setAgentNoteMaxChars(body.agentNoteMaxChars)
        if (body.orgMaxReplyTimeoutSeconds !== undefined) {
          yield* vault.setOrgMaxReplyTimeoutSeconds(body.orgMaxReplyTimeoutSeconds)
        }
        if (body.defaultReplyTimeoutSeconds !== undefined) {
          yield* vault.setDefaultReplyTimeoutSeconds(body.defaultReplyTimeoutSeconds)
        }
      }
      return Response.json({ ok: true })
    }),
  )

/**
 * `POST /v1/vault/settings.skip_approval_done`: toggled from the vault page's
 * approval confirmation screen ("Skip this screen next time"). Proxy enforces
 * vault read auth (`allowPrivatePeer = false`) + R21 device proof in enforced
 * mode and forwards the authenticated passkey's principal in
 * `X-Scro-Vault-Principal` (absent defaults to `"owner"` for older proxies).
 */
export const vaultSkipApprovalDone = vaultCall(
  Schema.Struct({ skip_approval_done: Schema.Boolean }),
  (body, ctx) =>
    Effect.gen(function* () {
      const rawPrincipal = ctx.headers.get("x-scro-vault-principal")
      let principalId: string = defaultPrincipalId
      if (rawPrincipal !== null) {
        const decoded = Schema.decodeUnknownOption(PrincipalId)(rawPrincipal)
        if (Option.isNone(decoded)) {
          return yield* vaultError("bad_request", "X-Scro-Vault-Principal is invalid.")
        }
        principalId = decoded.value
      }
      yield* (yield* PersonSettings).forPrincipal(principalId).setSkipApprovalDone(body.skip_approval_done)
      return { ok: true as const, skip_approval_done: body.skip_approval_done }
    }),
)
