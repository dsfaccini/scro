/**
 * Remembered picks (`docs/design/approval-scopes.md` §5, Q3, Q5, Q6 — Q4 = No):
 * remembers the person's newest signed grant per kind `(agent, action, repo,
 * width, kept targets excluding PR/commit/exclusions)` for 7 days so the
 * approval page offers that width, duration and count again under its
 * sentence, clamped to the active width's cap, while "just once" stays picked
 * on every open.
 *
 * Rows come only from grants a passkey assertion signed at `approval.finish`.
 * The agent API has no route here. Rows expire after 7 days and are forgotten
 * immediately on End (`person`), a deny covering that width, a machine block,
 * or the person tapping Forget.
 */
import { canonicalJson, effectivePrincipalId } from "@scro/core"
import { Context, Effect, Layer, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { Clock } from "effect"
import { ApiError, respond } from "../http"
import { protectedRead, readAuthenticatedJson } from "../sessions"
import { Gates } from "../gate-registry"
import { ForgetRememberedPickRequest } from "../../lib/approval-api"

/** Remembered picks fade after 7 days (approval-scopes Q6). */
export const rememberedPickMaxAgeMs = 7 * 24 * 60 * 60 * 1000

const RememberedRow = Schema.Struct({
  gate: Schema.String,
  agent_id: Schema.String,
  kind: Schema.String,
  grant_id: Schema.String,
  signed_at: Schema.Number,
  scope: Schema.String,
})
export type RememberedRow = typeof RememberedRow.Type

/**
 * Canonical kind string for a GitHub grant scope: `(agent, action, repo,
 * width, kept targets excluding pr/headSha/sha and exclusions)`.
 * Exclusions the person let through are never remembered.
 */
export const githubRememberedKind = (scope: {
  readonly agentId: string
  readonly action: string
  readonly repo: string
  readonly wholeRepo: boolean
  readonly anyCommit?: true | undefined
  readonly anyWorkflow?: true | undefined
  readonly anyRef?: true | undefined
  readonly targets: Readonly<Record<string, unknown>>
}): string | null => {
  const width = scope.wholeRepo
    ? "wholeRepo"
    : scope.anyCommit === true
      ? "anyCommit"
      : scope.anyWorkflow === true
        ? "anyWorkflow"
        : scope.anyRef === true
          ? "anyRef"
          : scope.targets.pr === undefined &&
              (scope.action === "pr.merge" || scope.action === "pr.auto_merge" || scope.action === "label.add" || scope.action === "label.remove")
            ? "anyPr"
            : "exact"
  const kept: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(scope.targets)) {
    if (value === undefined) continue
    if (key === "pr" || key === "headSha" || key === "sha") continue
    if (key === "forced" || key === "sensitive" || key === "fork" || key === "tagRun") continue
    kept[key] = value
  }
  const encoded = canonicalJson({
    agent: scope.agentId.toLowerCase(),
    action: scope.action,
    repo: scope.repo,
    width,
    targets: kept,
  })
  return Result.isSuccess(encoded) ? encoded.success : null
}

/** In-transaction SQL helper to delete every remembered pick of `agentId` (on machine block). */
export const forgetAgentRememberedPicksInTx = (agentId: string) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* sql`DELETE FROM remembered_picks WHERE agent_id = ${agentId.toLowerCase()}`.pipe(Effect.orDie)
  })

/** In-transaction SQL helper to delete the remembered pick tied to `grantId` (on End). */
export const forgetGrantRememberedPicksInTx = (grantId: string) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    yield* sql`DELETE FROM remembered_picks WHERE grant_id = ${grantId}`.pipe(Effect.orDie)
  })

export class RememberedPicks extends Context.Service<
  RememberedPicks,
  {
    /** Stores or replaces the newest remembered grant for `(principalId, gate, agentId, kind)`. */
    remember(input: {
      readonly principalId?: string | undefined
      readonly gate: string
      readonly agentId: string
      readonly kind: string
      readonly grantId: string
      readonly signedAt: number
    }): Effect.Effect<void>
    /** Deletes rows older than 7 days for the principal/gate/agent, then returns active rows for the agent joined with `grants`. */
    activeForAgent(gate: string, agentId: string, now: number, principalId?: string): Effect.Effect<ReadonlyArray<RememberedRow>>
    /** Purges expired rows and returns every active remembered pick for `principalId` (default `"owner"`) joined with `grants`. */
    list(now: number, principalId?: string): Effect.Effect<ReadonlyArray<RememberedRow>>
    /** Forgets one remembered pick by `(principalId, gate, agentId, kind)`. Returns whether a row was removed. */
    forget(input: {
      readonly principalId?: string | undefined
      readonly gate: string
      readonly agentId: string
      readonly kind: string
    }): Effect.Effect<boolean>
    /** Forgets any remembered pick referencing `grantId`, optionally scoped to one `principalId`. */
    forgetForGrant(grantId: string, principalId?: string): Effect.Effect<void>
    /** Forgets all remembered picks for `agentId` across every gate and principal. */
    forgetAgent(agentId: string): Effect.Effect<void>
    /** Forgets the given kinds for `(principalId, gate, agentId)`. */
    forgetKinds(gate: string, agentId: string, kinds: ReadonlyArray<string>, principalId?: string): Effect.Effect<void>
  }
>()("@scro/web/server/approvals/remembered-picks/RememberedPicks") {
  static readonly layer = Layer.effect(
    RememberedPicks,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient

      const forAgentRows = SqlSchema.findAll({
        Request: Schema.Struct({ principalId: Schema.String, gate: Schema.String, agentId: Schema.String, cutoff: Schema.Number }),
        Result: RememberedRow,
        execute: ({ principalId, gate, agentId, cutoff }) =>
          sql`SELECT rp.gate, rp.agent_id, rp.kind, rp.grant_id, rp.signed_at, g.scope
              FROM remembered_picks rp
              JOIN grants g ON g.id = rp.grant_id
              WHERE rp.principal_id = ${principalId} AND rp.gate = ${gate} AND rp.agent_id = ${agentId} AND rp.signed_at > ${cutoff}
              ORDER BY rp.signed_at DESC`,
      })

      const allRows = SqlSchema.findAll({
        Request: Schema.Struct({ principalId: Schema.String, cutoff: Schema.Number }),
        Result: RememberedRow,
        execute: ({ principalId, cutoff }) =>
          sql`SELECT rp.gate, rp.agent_id, rp.kind, rp.grant_id, rp.signed_at, g.scope
              FROM remembered_picks rp
              JOIN grants g ON g.id = rp.grant_id
              WHERE rp.principal_id = ${principalId} AND rp.signed_at > ${cutoff}
              ORDER BY rp.signed_at DESC`,
      })

      return RememberedPicks.of({
        remember: ({ principalId, gate, agentId, kind, grantId, signedAt }) =>
          sql`INSERT INTO remembered_picks (principal_id, gate, agent_id, kind, grant_id, signed_at)
              VALUES (${effectivePrincipalId(principalId)}, ${gate}, ${agentId.toLowerCase()}, ${kind}, ${grantId}, ${signedAt})
              ON CONFLICT (principal_id, gate, agent_id, kind) DO UPDATE SET
                grant_id = excluded.grant_id,
                signed_at = excluded.signed_at
              WHERE excluded.signed_at >= remembered_picks.signed_at`.pipe(Effect.asVoid, Effect.orDie),

        activeForAgent: (gate, agentId, now, principalId) => {
          const cutoff = now - rememberedPickMaxAgeMs
          const lower = agentId.toLowerCase()
          const pid = effectivePrincipalId(principalId)
          return sql`DELETE FROM remembered_picks WHERE principal_id = ${pid} AND gate = ${gate} AND agent_id = ${lower} AND signed_at <= ${cutoff}`.pipe(
            Effect.andThen(forAgentRows({ principalId: pid, gate, agentId: lower, cutoff })),
            Effect.orDie,
          )
        },

        list: (now, principalId) => {
          const cutoff = now - rememberedPickMaxAgeMs
          const pid = effectivePrincipalId(principalId)
          return sql`DELETE FROM remembered_picks WHERE principal_id = ${pid} AND signed_at <= ${cutoff}`.pipe(
            Effect.andThen(allRows({ principalId: pid, cutoff })),
            Effect.orDie,
          )
        },

        forget: ({ principalId, gate, agentId, kind }) =>
          sql`DELETE FROM remembered_picks
              WHERE principal_id = ${effectivePrincipalId(principalId)} AND gate = ${gate} AND agent_id = ${agentId.toLowerCase()} AND kind = ${kind}
              RETURNING grant_id`.pipe(
            Effect.map((rows) => rows.length > 0),
            Effect.orDie,
          ),

        forgetForGrant: (grantId, principalId) =>
          principalId === undefined
            ? sql`DELETE FROM remembered_picks WHERE grant_id = ${grantId}`.pipe(Effect.asVoid, Effect.orDie)
            : sql`DELETE FROM remembered_picks WHERE grant_id = ${grantId} AND principal_id = ${effectivePrincipalId(principalId)}`.pipe(
                Effect.asVoid,
                Effect.orDie,
              ),

        forgetAgent: (agentId) =>
          sql`DELETE FROM remembered_picks WHERE agent_id = ${agentId.toLowerCase()}`.pipe(Effect.asVoid, Effect.orDie),

        forgetKinds: (gate, agentId, kinds, principalId) => {
          if (kinds.length === 0) return Effect.void
          const lower = agentId.toLowerCase()
          const pid = effectivePrincipalId(principalId)
          return Effect.forEach(
            kinds,
            (kind) =>
              sql`DELETE FROM remembered_picks WHERE principal_id = ${pid} AND gate = ${gate} AND agent_id = ${lower} AND kind = ${kind}`,
            { discard: true },
          ).pipe(Effect.orDie)
        },
      })
    }),
  )
}

/** GET /api/remembered-picks: active remembered picks for the calling principal (session-only). */
export const listRememberedPicksRoute = (request: Request) =>
  respond(
    protectedRead(request, (session) =>
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        const rows = yield* (yield* RememberedPicks).list(now, effectivePrincipalId(session.principalId))
        const gateById = new Map((yield* Gates).map((g) => [g.id, g]))
        const picks = yield* Effect.forEach(rows, (row) => {
          const served = gateById.get(row.gate)
          if (served === undefined) return Effect.succeed(null)
          return served.use((gate) =>
            Schema.decodeEffect(gate.pages.grantScopeJson)(row.scope).pipe(
              Effect.map((scope) => ({
                gate: row.gate,
                agentId: row.agent_id,
                kind: row.kind,
                grantId: row.grant_id,
                signedAt: row.signed_at,
                minutes: scope.limit.minutes,
                uses: scope.limit.uses,
                reach: gate.pages.grantReach(scope),
              })),
              Effect.catch(() => Effect.succeed(null)),
            ),
          )
        })
        return Response.json({ picks: picks.filter((p) => p !== null) })
      }),
    ),
  )

/** POST /api/remembered-picks/forget: forgets one remembered pick (session-only; zero agent API route). */
export const forgetRememberedPickRoute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(ForgetRememberedPickRequest, request)
      const store = yield* RememberedPicks
      if ("grantId" in body) {
        yield* store.forgetForGrant(body.grantId, effectivePrincipalId(session.principalId))
        return Response.json({ ok: true })
      }
      if (body.gate === "" || body.agentId === "" || body.kind === "") {
        return yield* new ApiError({ status: 400, message: "Missing remembered pick identifier" })
      }
      yield* store.forget({
        principalId: effectivePrincipalId(session.principalId),
        gate: body.gate,
        agentId: body.agentId,
        kind: body.kind,
      })
      return Response.json({ ok: true })
    }),
  )
