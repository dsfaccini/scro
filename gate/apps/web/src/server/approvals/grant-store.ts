import { canonicalJson, type GrantOf, type GrantScopeShape, type GrantUse, grantExpiresAt } from "@scro/core"
import { GrantScope } from "@scro/core/github"
import { Array as Arr, Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { EndReason } from "../../lib/now-api"
import { randomBase64Url } from "../crypto"

class GrantUsedUp extends Schema.TaggedError<GrantUsedUp>()("GrantUsedUp", { id: Schema.String }) {}

const GrantRow = Schema.Struct({
  id: Schema.String,
  scope: Schema.String,
  created_at: Schema.Number,
  used: Schema.Number,
})

const LiveGrantRow = Schema.Struct({
  ...GrantRow.fields,
  approval_id: Schema.NullOr(Schema.String),
  bundle_activation_id: Schema.NullOr(Schema.String),
})

const EndedGrantRow = Schema.Struct({
  ...LiveGrantRow.fields,
  agent_id: Schema.String,
  expires_at: Schema.Number,
  uses: Schema.Number,
  revoked_at: Schema.NullOr(Schema.Number),
  revoke_reason: Schema.NullOr(EndReason),
})

/** A grant that no longer covers anything: why and when it ended (C226). */
export interface EndedGrantOf<S extends GrantScopeShape> extends LiveGrantOf<S> {
  /** `ran-out` at its end time, `used-up` once its uses were spent, else why it was ended early. */
  readonly ended: "ran-out" | "used-up" | EndReason
  readonly endedAt: number
}

/** A grant that still covers requests, with the approval or bundle activation that created it. */
export interface LiveGrantOf<S extends GrantScopeShape> {
  readonly grant: GrantOf<S>
  readonly approvalId: string | null
  readonly bundleActivationId?: string | null
}
export type LiveGrant = LiveGrantOf<GrantScope>

/** One gate's grants, over its grant scope `S`. */
export interface GrantStoreOf<S extends GrantScopeShape> {
  create(input: { readonly approvalId: string; readonly scope: S; readonly now: number; readonly used?: number }): Effect.Effect<GrantOf<S>>
  /** The agent's grants that have uses left, have not expired at `now` and were not revoked. When `groupId` is given, returns machine-wide grants and grants for that group; when omitted, returns machine-wide grants only. */
  active(agentId: string, now: number, groupId?: string): Effect.Effect<ReadonlyArray<GrantOf<S>>>
  /** Every agent's grants that are active at `now`, newest first. */
  live(now: number): Effect.Effect<ReadonlyArray<LiveGrantOf<S>>>
  /**
   * Ends a grant at `now`, if it is still active and this gate's, for
   * `reason`, and returns its agent. Revoking narrows access, so the caller
   * needs only a session.
   */
  revoke(id: string, now: number, reason: EndReason): Effect.Effect<Option.Option<string>>
  /** Ends every active grant of the agent at `now` for `reason` (optionally only grants created at or before `createdBefore`); the ids it ended. */
  revokeAgent(agentId: string, now: number, reason: EndReason, createdBefore?: number): Effect.Effect<ReadonlyArray<string>>
  /** Ends every active grant of one group of the agent at `now` for `reason` (optionally only grants created at or before `createdBefore`); the ids it ended. */
  revokeGroup(agentId: string, groupId: string, now: number, reason: EndReason, createdBefore?: number): Effect.Effect<ReadonlyArray<string>>
  /** Ends every active grant of every agent on this gate at `now` for `reason`. */
  revokeAll(now: number, reason: EndReason): Effect.Effect<ReadonlyArray<{ readonly id: string; readonly agentId: string }>>
  /** The grants that ended, the most recently ended first, at most `limit`. */
  ended(now: number, limit: number): Effect.Effect<ReadonlyArray<EndedGrantOf<S>>>
  /**
   * Spends each grant's `count` uses, all or none, in one transaction.
   * Returns false when any grant has too few uses left or expired first.
   */
  use(uses: ReadonlyArray<GrantUse>, now: number): Effect.Effect<boolean>
}

/**
 * The grants of gate `gate` in SQLite, one table for every gate, each scope
 * read with the gate's grant scope `scope` (JSON). A use is a conditional
 * increment, so concurrent requests never overspend (D27), and a revoked
 * grant is never spent.
 */
export const makeGrantStore = <S extends GrantScopeShape>(gate: string, scope: Schema.Codec<S, string>) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient

    /**
     * The grant a row holds, or none when its scope no longer decodes, such
     * as an AWS grant stored before C83 without facts: fail closed, it
     * covers nothing and lists nowhere (spar-14 §5).
     */
    const toGrant = (row: typeof GrantRow.Type) =>
      Schema.decodeEffect(scope)(row.scope).pipe(
        Effect.map((decoded): Option.Option<GrantOf<S>> => Option.some({ id: row.id, scope: decoded, createdAt: row.created_at, used: row.used })),
        Effect.catch(() => Effect.as(Effect.logWarning(`grant ${row.id} of gate ${gate} is ignored: its scope does not decode`), Option.none<GrantOf<S>>())),
      )

    const activeMachineRows = SqlSchema.findAll({
      Request: Schema.Struct({ agentId: Schema.String, now: Schema.Number }),
      Result: GrantRow,
      execute: ({ agentId, now }) =>
        sql`SELECT id, scope, created_at, used FROM grants
            WHERE gate = ${gate} AND agent_id = ${agentId} AND group_id IS NULL AND expires_at > ${now} AND used < uses AND revoked_at IS NULL
            ORDER BY created_at, rowid`,
    })

    const activeGroupRows = SqlSchema.findAll({
      Request: Schema.Struct({ agentId: Schema.String, groupId: Schema.String, now: Schema.Number }),
      Result: GrantRow,
      execute: ({ agentId, groupId, now }) =>
        sql`SELECT id, scope, created_at, used FROM grants
            WHERE gate = ${gate} AND agent_id = ${agentId} AND (group_id IS NULL OR group_id = ${groupId}) AND expires_at > ${now} AND used < uses AND revoked_at IS NULL
            ORDER BY created_at, rowid`,
    })

    const liveRows = SqlSchema.findAll({
      Request: Schema.Number,
      Result: LiveGrantRow,
      execute: (now) =>
        sql`SELECT id, approval_id, bundle_activation_id, scope, created_at, used FROM grants
            WHERE gate = ${gate} AND expires_at > ${now} AND revoked_at IS NULL
              AND (used < uses OR (gate = 'hetzner' AND EXISTS (
                SELECT 1 FROM hetzner_grant_servers s WHERE s.grant_id = grants.id AND s.status = 'tracked'
              )))
            ORDER BY created_at DESC, rowid DESC`,
    })

    const revokeRow = SqlSchema.findAll({
      Request: Schema.Struct({ id: Schema.String, now: Schema.Number, reason: Schema.String }),
      Result: Schema.Struct({ agent_id: Schema.String }),
      execute: ({ id, now, reason }) =>
        sql`UPDATE grants SET revoked_at = ${now}, revoke_reason = ${reason}
            WHERE id = ${id} AND gate = ${gate} AND expires_at > ${now} AND revoked_at IS NULL
              AND (used < uses OR (gate = 'hetzner' AND EXISTS (
                SELECT 1 FROM hetzner_grant_servers s WHERE s.grant_id = grants.id AND s.status = 'tracked'
              )))
            RETURNING agent_id`,
    })

    const revokeAgentRows = SqlSchema.findAll({
      Request: Schema.Struct({ agentId: Schema.String, now: Schema.Number, reason: Schema.String, createdBefore: Schema.NullOr(Schema.Number) }),
      Result: Schema.Struct({ id: Schema.String }),
      execute: ({ agentId, now, reason, createdBefore }) =>
        createdBefore === null
          ? sql`UPDATE grants SET revoked_at = ${now}, revoke_reason = ${reason}
                WHERE agent_id = ${agentId} AND gate = ${gate} AND expires_at > ${now} AND revoked_at IS NULL
                  AND (used < uses OR (gate = 'hetzner' AND EXISTS (
                    SELECT 1 FROM hetzner_grant_servers s WHERE s.grant_id = grants.id AND s.status = 'tracked'
                  )))
                RETURNING id`
          : sql`UPDATE grants SET revoked_at = ${now}, revoke_reason = ${reason}
                WHERE agent_id = ${agentId} AND gate = ${gate} AND created_at <= ${createdBefore} AND expires_at > ${now} AND revoked_at IS NULL
                  AND (used < uses OR (gate = 'hetzner' AND EXISTS (
                    SELECT 1 FROM hetzner_grant_servers s WHERE s.grant_id = grants.id AND s.status = 'tracked'
                  )))
                RETURNING id`,
    })

    const revokeGroupRows = SqlSchema.findAll({
      Request: Schema.Struct({
        agentId: Schema.String,
        groupId: Schema.String,
        now: Schema.Number,
        reason: Schema.String,
        createdBefore: Schema.NullOr(Schema.Number),
      }),
      Result: Schema.Struct({ id: Schema.String }),
      execute: ({ agentId, groupId, now, reason, createdBefore }) =>
        createdBefore === null
          ? sql`UPDATE grants SET revoked_at = ${now}, revoke_reason = ${reason}
                WHERE agent_id = ${agentId} AND group_id = ${groupId} AND gate = ${gate} AND expires_at > ${now} AND revoked_at IS NULL
                  AND (used < uses OR (gate = 'hetzner' AND EXISTS (
                    SELECT 1 FROM hetzner_grant_servers s WHERE s.grant_id = grants.id AND s.status = 'tracked'
                  )))
                RETURNING id`
          : sql`UPDATE grants SET revoked_at = ${now}, revoke_reason = ${reason}
                WHERE agent_id = ${agentId} AND group_id = ${groupId} AND gate = ${gate} AND created_at <= ${createdBefore} AND expires_at > ${now} AND revoked_at IS NULL
                  AND (used < uses OR (gate = 'hetzner' AND EXISTS (
                    SELECT 1 FROM hetzner_grant_servers s WHERE s.grant_id = grants.id AND s.status = 'tracked'
                  )))
                RETURNING id`,
    })

    const revokeAllRows = SqlSchema.findAll({
      Request: Schema.Struct({ now: Schema.Number, reason: Schema.String }),
      Result: Schema.Struct({ id: Schema.String, agent_id: Schema.String }),
      execute: ({ now, reason }) =>
        sql`UPDATE grants SET revoked_at = ${now}, revoke_reason = ${reason}
            WHERE gate = ${gate} AND expires_at > ${now} AND revoked_at IS NULL
              AND (used < uses OR (gate = 'hetzner' AND EXISTS (
                SELECT 1 FROM hetzner_grant_servers s WHERE s.grant_id = grants.id AND s.status = 'tracked'
              )))
            RETURNING id, agent_id`,
    })

    // When each grant ended: revoked, used up (its last use, the latest moment it can have been), or run out.
    const endedRows = SqlSchema.findAll({
      Request: Schema.Struct({ now: Schema.Number, limit: Schema.Number }),
      Result: EndedGrantRow,
      execute: ({ now, limit }) =>
        sql`SELECT id, approval_id, bundle_activation_id, agent_id, scope, created_at, used, uses, expires_at, revoked_at, revoke_reason FROM grants
            WHERE gate = ${gate} AND (
              revoked_at IS NOT NULL
              OR expires_at <= ${now}
              OR (used >= uses AND NOT (gate = 'hetzner' AND EXISTS (
                SELECT 1 FROM hetzner_grant_servers s WHERE s.grant_id = grants.id AND s.status = 'tracked'
              )))
            )
            ORDER BY coalesce(revoked_at, min(expires_at, ${now})) DESC, rowid DESC LIMIT ${limit}`,
    })

    const spend = ({ id, count }: GrantUse, now: number) =>
      sql`UPDATE grants SET used = used + ${count}
          WHERE id = ${id} AND gate = ${gate} AND used + ${count} <= uses AND expires_at > ${now} AND revoked_at IS NULL
          RETURNING id`.pipe(
        Effect.orDie,
        Effect.flatMap((rows) => (rows.length === 1 ? Effect.void : Effect.fail(new GrantUsedUp({ id })))),
      )

    const store: GrantStoreOf<S> = {
      create: ({ approvalId, scope, now, used }) =>
        Effect.gen(function* () {
          const initialUsed = used ?? 0
          const grant: GrantOf<S> = { id: `gr_${yield* randomBase64Url(12)}`, scope, createdAt: now, used: initialUsed }
          yield* sql`INSERT INTO grants ${sql.insert({
            id: grant.id,
            gate,
            approval_id: approvalId,
            agent_id: scope.agentId.toLowerCase(),
            group_id: scope.groupId ?? null,
            scope: yield* Effect.fromResult(canonicalJson(scope)),
            created_at: now,
            expires_at: grantExpiresAt(grant),
            uses: scope.limit.uses,
            used: initialUsed,
          })}`
          return grant
        }).pipe(Effect.orDie),

      active: (agentId, now, groupId) =>
        (groupId === undefined
          ? activeMachineRows({ agentId: agentId.toLowerCase(), now })
          : activeGroupRows({ agentId: agentId.toLowerCase(), groupId, now })
        ).pipe(
          Effect.orDie,
          Effect.flatMap((rows) => Effect.forEach(rows, toGrant)),
          Effect.map(Arr.getSomes),
        ),

      live: (now) =>
        liveRows(now).pipe(
          Effect.orDie,
          Effect.flatMap((rows) =>
            Effect.forEach(rows, (row) =>
              Effect.map(
                toGrant(row),
                Option.map(
                  (grant): LiveGrantOf<S> => ({
                    grant,
                    approvalId: row.approval_id,
                    bundleActivationId: row.bundle_activation_id,
                  }),
                ),
              ),
            ),
          ),
          Effect.map(Arr.getSomes),
        ),

      revoke: (id, now, reason) =>
        revokeRow({ id, now, reason }).pipe(
          Effect.map((rows) => Option.fromNullishOr(rows[0]?.agent_id)),
          Effect.orDie,
        ),

      revokeAgent: (agentId, now, reason, createdBefore) =>
        revokeAgentRows({ agentId: agentId.toLowerCase(), now, reason, createdBefore: createdBefore ?? null }).pipe(
          Effect.map((rows) => rows.map((row) => row.id)),
          Effect.orDie,
        ),

      revokeGroup: (agentId, groupId, now, reason, createdBefore) =>
        revokeGroupRows({ agentId: agentId.toLowerCase(), groupId, now, reason, createdBefore: createdBefore ?? null }).pipe(
          Effect.map((rows) => rows.map((row) => row.id)),
          Effect.orDie,
        ),

      revokeAll: (now, reason) =>
        revokeAllRows({ now, reason }).pipe(
          Effect.map((rows) => rows.map((row) => ({ id: row.id, agentId: row.agent_id }))),
          Effect.orDie,
        ),

      ended: (now, limit) =>
        endedRows({ now, limit }).pipe(
          Effect.orDie,
          Effect.flatMap((rows) =>
            Effect.forEach(rows, (row) =>
              Effect.map(
                toGrant(row),
                Option.map(
                  (grant): EndedGrantOf<S> => ({
                    grant,
                    approvalId: row.approval_id,
                    bundleActivationId: row.bundle_activation_id,
                    ended: row.revoked_at !== null ? (row.revoke_reason ?? "person") : row.used >= row.uses ? "used-up" : "ran-out",
                    endedAt: row.revoked_at ?? Math.min(row.expires_at, now),
                  }),
                ),
              ),
            ),
          ),
          Effect.map(Arr.getSomes),
        ),

      use: (uses, now) =>
        Effect.forEach(uses, (use) => spend(use, now), { discard: true }).pipe(
          sql.withTransaction,
          Effect.as(true),
          Effect.catchTag("GrantUsedUp", () => Effect.succeed(false)),
          Effect.catchTag("SqlError", (error) => Effect.die(error)),
        ),
    }
    return store
  })

/** GitHub's grants (`makeGrantStore` for the gate `github`). */
export class GrantStore extends Context.Service<GrantStore, GrantStoreOf<GrantScope>>()(
  "@scro/web/server/approvals/grant-store/GrantStore",
) {
  static readonly layer = Layer.effect(GrantStore, makeGrantStore("github", Schema.fromJsonString(GrantScope)))
}
