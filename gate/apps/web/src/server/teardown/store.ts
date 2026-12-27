/**
 * What each approved create with a teardown grant made, and the one delete
 * the grant then lets through (C-tracked-create-teardown). It names no
 * service: a gate says which requests it can track (`ServedGate.teardown`).
 *
 * A row goes `pending` as its create is allowed, then `tracked` once the
 * proxy process reports the id the service gave the resource, then `deleted`
 * as the delete is allowed. Any other report makes it `untracked` for good,
 * and a lost report leaves it `pending`; neither lets a delete through, which
 * then asks the person.
 */
import { GrantLimit, fitsCap, type GrantCap, teardownCap, type TeardownCreate, type TeardownTarget, teardownWidth } from "@scro/core"
import { Clock, Effect, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { AgentBlocks } from "../approvals/agent-blocks"
import { Audit } from "../audit"

/** How far a service's clock may stand behind the gate's when it says when a resource was created. */
const createdAtSkewMillis = 60_000

/** An id a service hands out, as a delete's URL or arguments name it. */
const createdId = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/

const TeardownScope = Schema.fromJsonString(Schema.Struct({ width: Schema.Literal(teardownWidth), deletes: Schema.NonEmptyString, limit: GrantLimit }))
const decodeScope = Schema.decodeUnknownOption(TeardownScope)

const GrantRow = Schema.Struct({ id: Schema.String, scope: Schema.String })

const TrackedRow = Schema.Struct({
  request_id: Schema.String,
  grant_id: Schema.String,
  approval_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  name: Schema.NullOr(Schema.String),
  authorized_at: Schema.Number,
  scope: Schema.String,
})

const PendingRow = Schema.Struct({
  gate: Schema.String,
  grant_id: Schema.String,
  approval_id: Schema.String,
  agent_id: Schema.String,
  kind: Schema.String,
  partition: Schema.String,
  credential_id: Schema.String,
  grant_live: Schema.Number,
})

/** The request a create or delete came in, as far as a teardown grant binds it. */
export interface TeardownCall {
  readonly gate: string
  readonly requestId: string
  readonly agentId: string
  readonly instanceId: string | undefined
  readonly credentialId: string
  /** The credential stamp the proxy process sent: replacing the credential ends the match. */
  readonly credentialStamp: string
}

/**
 * Notes that an approved create goes out, inside the transaction that allows
 * it, when its approval created a teardown grant. Returns where the service's
 * answer holds the new id, which the allow answer carries to the proxy
 * process; none when the approval created no such grant.
 */
export const recordTeardownCreate = (call: TeardownCall, create: TeardownCreate, approvalId: string, now: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const [grant] = yield* SqlSchema.findAll({
      Request: Schema.Struct({ gate: Schema.String, approvalId: Schema.String, now: Schema.Number }),
      Result: GrantRow,
      execute: (r) =>
        sql`SELECT id, scope FROM grants
            WHERE approval_id = ${r.approvalId} AND gate = ${r.gate} AND revoked_at IS NULL AND expires_at > ${r.now} AND used < uses`,
    })({ gate: call.gate, approvalId, now })
    if (grant === undefined) return Option.none<ReadonlyArray<string>>()
    const scope = decodeScope(grant.scope)
    if (Option.isNone(scope) || scope.value.deletes !== create.deletes) return Option.none<ReadonlyArray<string>>()
    const agentId = call.agentId.toLowerCase()
    yield* sql`INSERT INTO teardown_resources ${sql.insert({
      request_id: call.requestId,
      gate: call.gate,
      grant_id: grant.id,
      approval_id: approvalId,
      agent_id: agentId,
      instance_id: call.instanceId ?? null,
      credential_id: call.credentialId,
      credential_stamp: call.credentialStamp,
      kind: create.kind,
      partition: create.partition,
      name: create.name ?? null,
      authorized_at: now,
      status: "pending",
    })}`
    yield* (yield* Audit).record({
      kind: "teardown.pending",
      gate: call.gate,
      agentId,
      approvalId,
      grantId: grant.id,
      data: { requestId: call.requestId, resourceKind: create.kind },
    })
    return Option.some(create.idPath)
  }).pipe(Effect.orDie)

/** What the proxy process reports of a create whose allow answer named `created_id_path`. */
export const CreateOutcome = Schema.Struct({
  request_id: Schema.NonEmptyString,
  /** The service's status; 0 when no answer arrived. */
  status: Schema.Int,
  /** The id at the path, when the answer is one scro can trust to name it. */
  resource_id: Schema.optionalKey(Schema.String),
  /** The proxy process could not tell what the create made. */
  ambiguous: Schema.optionalKey(Schema.Boolean),
})
export type CreateOutcome = typeof CreateOutcome.Type

const untrackedReason = (outcome: CreateOutcome, row: typeof PendingRow.Type): string | undefined => {
  if (outcome.status !== 200 && outcome.status !== 201) return outcome.status === 0 ? "no answer arrived" : `the service answered ${outcome.status}`
  if (outcome.ambiguous === true) return "the answer did not say what was created"
  if (outcome.resource_id === undefined || !createdId.test(outcome.resource_id)) return "the answer named no id"
  return row.grant_live === 1 ? undefined : "the grant ended first"
}

/** Stores what the create made, or that scro cannot tell. Only the first report of a create counts. */
export const recordCreateOutcome = (outcome: CreateOutcome) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const now = yield* Clock.currentTimeMillis
    const [row] = yield* SqlSchema.findAll({
      Request: Schema.Struct({ requestId: Schema.String, now: Schema.Number }),
      Result: PendingRow,
      execute: (r) =>
        sql`SELECT t.gate, t.grant_id, t.approval_id, t.agent_id, t.kind, t.partition, t.credential_id,
                   (g.revoked_at IS NULL AND g.expires_at > ${r.now} AND g.used < g.uses) AS grant_live
            FROM teardown_resources t JOIN grants g ON g.id = t.grant_id
            WHERE t.request_id = ${r.requestId} AND t.status = 'pending'`,
    })({ requestId: outcome.request_id, now })
    if (row === undefined) return "unknown" as const
    const id = outcome.resource_id ?? ""
    const seen = yield* sql`
      SELECT 1 FROM teardown_resources
      WHERE gate = ${row.gate} AND kind = ${row.kind} AND credential_id = ${row.credential_id} AND partition = ${row.partition} AND resource_id = ${id}
    `
    const reason = untrackedReason(outcome, row) ?? (seen.length === 0 ? undefined : "scro saw this id created before")
    const audit = yield* Audit
    const entry = { gate: row.gate, agentId: row.agent_id, approvalId: row.approval_id, grantId: row.grant_id }
    if (reason !== undefined) {
      yield* sql`UPDATE teardown_resources SET status = 'untracked', outcome_reason = ${reason}, observed_at = ${now} WHERE request_id = ${outcome.request_id}`
      yield* audit.record({ ...entry, kind: "teardown.untracked", data: { requestId: outcome.request_id, resourceKind: row.kind, reason } })
      return "untracked" as const
    }
    yield* sql`UPDATE teardown_resources SET status = 'tracked', resource_id = ${id}, observed_at = ${now} WHERE request_id = ${outcome.request_id}`
    yield* audit.record({ ...entry, kind: "teardown.tracked", data: { requestId: outcome.request_id, resourceKind: row.kind, resourceId: id } })
    return "tracked" as const
  }).pipe((effect) => Effect.flatMap(SqlClient.SqlClient, (sql) => sql.withTransaction(effect)), Effect.orDie)

/** A tracked resource a delete names, under a teardown grant that is in force. */
export interface TeardownMatch {
  readonly createRequestId: string
  readonly grantId: string
  readonly approvalId: string
}

/**
 * The tracked resource this delete names, when its grant lets the delete
 * through now: the same gate, machine, instance, credential, kind and
 * partition as the create, the exact id, and a grant in force within the cap
 * the policy sets on the delete. It spends nothing.
 */
export const findTeardown = (call: TeardownCall, target: TeardownTarget, deletes: string, deleteCap: GrantCap, now: number) =>
  Effect.gen(function* () {
    const none = Option.none<TeardownMatch>()
    const agentId = call.agentId.toLowerCase()
    const blocks = yield* AgentBlocks
    if (Option.isSome(yield* blocks.blockedUntil(agentId, now))) return none
    if (call.instanceId !== undefined && Option.isSome(yield* blocks.instanceBlockedUntil(agentId, call.instanceId, now))) return none
    const sql = yield* SqlClient.SqlClient
    const [row] = yield* SqlSchema.findAll({
      Request: Schema.Number,
      Result: TrackedRow,
      execute: (at) =>
        sql`SELECT t.request_id, t.grant_id, t.approval_id, t.instance_id, t.name, t.authorized_at, g.scope
            FROM teardown_resources t JOIN grants g ON g.id = t.grant_id AND g.gate = t.gate
            WHERE t.status = 'tracked' AND t.gate = ${call.gate} AND t.kind = ${target.kind} AND t.partition = ${target.partition}
              AND t.resource_id = ${target.id} AND t.agent_id = ${agentId}
              AND t.credential_id = ${call.credentialId} AND t.credential_stamp = ${call.credentialStamp}
              AND g.revoked_at IS NULL AND g.expires_at > ${at} AND g.used < g.uses`,
    })(now)
    if (row === undefined || row.instance_id !== (call.instanceId ?? null)) return none
    if (row.name !== null && row.name !== target.name) return none
    if (target.createdAt !== undefined && target.createdAt < row.authorized_at - createdAtSkewMillis) return none
    const scope = decodeScope(row.scope)
    if (Option.isNone(scope) || scope.value.deletes !== deletes || !fitsCap(scope.value.limit, teardownCap(deleteCap))) return none
    return Option.some<TeardownMatch>({ createRequestId: row.request_id, grantId: row.grant_id, approvalId: row.approval_id })
  }).pipe(Effect.orDie)

/** Spends the grant on this delete, inside the transaction that found the match and allows the delete. */
export const spendTeardown = (call: TeardownCall, target: TeardownTarget, match: TeardownMatch, now: number) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const deleted = yield* sql`
      UPDATE teardown_resources SET status = 'deleted', delete_request_id = ${call.requestId}, deleted_at = ${now}
      WHERE request_id = ${match.createRequestId} AND status = 'tracked' RETURNING request_id`
    const used = yield* sql`
      UPDATE grants SET used = used + 1
      WHERE id = ${match.grantId} AND used < uses AND expires_at > ${now} AND revoked_at IS NULL RETURNING id`
    if (deleted.length !== 1 || used.length !== 1) return yield* Effect.die("a teardown grant changed inside its transaction")
    yield* (yield* Audit).record({
      kind: "teardown.delete",
      gate: call.gate,
      agentId: call.agentId.toLowerCase(),
      approvalId: match.approvalId,
      grantId: match.grantId,
      data: { createRequestId: match.createRequestId, requestId: call.requestId, resourceKind: target.kind, resourceId: target.id },
    })
  }).pipe(Effect.orDie)
