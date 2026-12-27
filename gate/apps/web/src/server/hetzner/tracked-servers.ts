/**
 * Tracked-ID storage and verification for Hetzner `namePrefix` paired deletes.
 *
 * Security invariants enforced here:
 * - Only server IDs positively observed created under a `namePrefix` grant AND
 *   independently confirmed by `GET /v1/servers/{id}` become `status = 'tracked'`.
 * - Any ambiguous, failed, mismatched, or late (post-expiry/revoke) create
 *   outcome fails closed as `status = 'ambiguous'` (never deletable).
 * - Paired delete verifies atomically inside a SQLite write transaction:
 *   1. Server ID is `status = 'tracked'` under an active, unrevoked, unexpired
 *      `namePrefix` grant (zero grace period on `expires_at > now`).
 *   2. Asking `agent_id` (case-insensitive) and `instance_id` match the create
 *      call strictly.
 *   3. Neither the machine nor the instance is currently blocked.
 *   4. The server's current live name still matches the grant prefix.
 *   5. The server's current live `server_type` and `location`/`datacenter` still
 *      match the pinned values recorded at create time.
 *   6. The policy in force does not deny `server.create` or `server.delete`.
 *   7. Transitions `status: 'tracked' -> 'deleted'` so deletable count is always
 *      strictly <= creates actually tracked under this grant, independent of
 *      the grant's create `used` counter.
 */
import {
  hetznerNameMatchesPrefix,
  HetznerGrantScope,
  HetznerResolver,
  type HetznerCallAction,
  type HetznerPolicy,
  evaluateHetzner,
} from "@scro/core/hetzner"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { AgentBlocks } from "../approvals/agent-blocks"
import { Audit } from "../audit"

/** Maximum allowed backward clock skew when checking Hetzner's `server.created` timestamp. */
const createdAtSkewMillis = 60_000

const PendingRow = Schema.Struct({
  request_id: Schema.String,
  grant_id: Schema.String,
  approval_id: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  credential_id: Schema.String,
  prefix: Schema.String,
  requested_name: Schema.String,
  pinned_server_type: Schema.NullOr(Schema.String),
  pinned_location: Schema.NullOr(Schema.String),
  pinned_location_kind: Schema.NullOr(Schema.Literals(["location", "datacenter"])),
  authorized_at: Schema.Number,
  policy_version: Schema.NullOr(Schema.Number),
  status: Schema.Literals(["pending", "tracked", "ambiguous", "deleted"]),
})

const ActiveGrantJoinRow = Schema.Struct({
  request_id: Schema.String,
  grant_id: Schema.String,
  approval_id: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  prefix: Schema.String,
  requested_name: Schema.String,
  pinned_server_type: Schema.NullOr(Schema.String),
  pinned_location: Schema.NullOr(Schema.String),
  pinned_location_kind: Schema.NullOr(Schema.Literals(["location", "datacenter"])),
  server_id: Schema.String,
  grant_created_at: Schema.Number,
  grant_expires_at: Schema.Number,
  grant_revoked_at: Schema.NullOr(Schema.Number),
  grant_scope: Schema.String,
})

const GrantLookupRow = Schema.Struct({
  id: Schema.String,
  approval_id: Schema.String,
  scope: Schema.String,
  created_at: Schema.Number,
  expires_at: Schema.Number,
  revoked_at: Schema.NullOr(Schema.Number),
})

const HetznerServerLookupShape = Schema.Struct({
  server: Schema.Struct({
    id: Schema.Number,
    name: Schema.String,
    created: Schema.optionalKey(Schema.String),
    server_type: Schema.optionalKey(Schema.Struct({ name: Schema.String })),
    location: Schema.optionalKey(Schema.Struct({ name: Schema.String })),
    datacenter: Schema.optionalKey(
      Schema.Struct({
        name: Schema.String,
        location: Schema.optionalKey(Schema.Struct({ name: Schema.String })),
      }),
    ),
  }),
})

export const HetznerCreateOutcomeInput = Schema.Struct({
  request_id: Schema.NonEmptyString,
  status: Schema.Int,
  server_id: Schema.optionalKey(Schema.String),
  server_name: Schema.optionalKey(Schema.String),
  server_type: Schema.optionalKey(Schema.String),
  location: Schema.optionalKey(Schema.String),
  datacenter: Schema.optionalKey(Schema.String),
  ambiguous: Schema.optionalKey(Schema.Boolean),
})
export type HetznerCreateOutcomeInput = typeof HetznerCreateOutcomeInput.Type

export type HetznerCreateOutcomeResult =
  | { readonly state: "tracked"; readonly grantId: string; readonly serverId: string }
  | { readonly state: "ambiguous"; readonly grantId: string; readonly reason: string }
  | { readonly state: "unknown" }
  | { readonly state: "already_resolved" }

const decodeScope = Schema.decodeUnknownOption(Schema.fromJsonString(HetznerGrantScope))
const decoder = new TextDecoder()

const locationMatches = (
  pinnedLocation: string | null,
  pinnedKind: "location" | "datacenter" | null,
  observed: { readonly location?: string | undefined; readonly datacenter?: string | undefined },
): boolean => {
  if (pinnedLocation === null) return true
  if (pinnedKind === "datacenter") return observed.datacenter === pinnedLocation
  return observed.location === pinnedLocation
}

const findGrantForPrefixCreate = (input: {
  readonly grantIds?: ReadonlyArray<string> | undefined
  readonly approvalId?: string | undefined
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const firstGrantId = input.grantIds?.[0]
    const rows =
      firstGrantId !== undefined
        ? yield* SqlSchema.findAll({
            Request: Schema.String,
            Result: GrantLookupRow,
            execute: (grantId) =>
              sql`SELECT id, approval_id, scope, created_at, expires_at, revoked_at
                  FROM grants WHERE id = ${grantId} AND gate = 'hetzner' LIMIT 1`,
          })(firstGrantId).pipe(Effect.orDie)
        : input.approvalId !== undefined
          ? yield* SqlSchema.findAll({
              Request: Schema.String,
              Result: GrantLookupRow,
              execute: (approvalId) =>
                sql`SELECT id, approval_id, scope, created_at, expires_at, revoked_at
                    FROM grants WHERE approval_id = ${approvalId} AND gate = 'hetzner' LIMIT 1`,
            })(input.approvalId).pipe(Effect.orDie)
          : []
    const row = rows[0]
    if (row === undefined) return Option.none()
    const scope = decodeScope(row.scope)
    if (Option.isNone(scope) || scope.value.width !== "namePrefix" || scope.value.pairedDelete !== true || scope.value.prefix === undefined) {
      return Option.none()
    }
    return Option.some({ row, scope: scope.value })
  })

/**
 * Records a pending server-create row inside the authorize `allow` transaction
 * when a `POST /v1/servers` call is authorized under a `namePrefix` grant
 * (either via the initial approval that minted the grant or via spending the grant).
 */
export const recordPendingHetznerCreate = (input: {
  readonly requestId: string
  readonly agentId: string
  readonly instanceId: string | undefined
  readonly credentialId: string
  readonly action: HetznerCallAction
  readonly approvalId?: string | undefined
  readonly grantIds?: ReadonlyArray<string> | undefined
  readonly now: number
  readonly policyVersion: number | null
}) =>
  Effect.gen(function* () {
    if (input.action.action !== "server.create" || input.action.server === undefined) return
    const found = yield* findGrantForPrefixCreate({ grantIds: input.grantIds, approvalId: input.approvalId })
    if (Option.isNone(found)) return
    const { row, scope } = found.value
    if (scope.prefix === undefined) return
    if (!hetznerNameMatchesPrefix(input.action.server, scope.prefix)) return
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    yield* sql`
      INSERT INTO hetzner_grant_servers (
        request_id, grant_id, approval_id, agent_id, instance_id, credential_id,
        prefix, requested_name, pinned_server_type, pinned_location, pinned_location_kind,
        authorized_at, policy_version, status
      ) VALUES (
        ${input.requestId}, ${row.id}, ${row.approval_id}, ${input.agentId.toLowerCase()},
        ${input.instanceId ?? null}, ${input.credentialId}, ${scope.prefix}, ${input.action.server},
        ${scope.serverType ?? null}, ${scope.location ?? null}, ${scope.locationKind ?? null},
        ${input.now}, ${input.policyVersion}, 'pending'
      )
      ON CONFLICT (request_id) DO NOTHING
    `.pipe(Effect.orDie)
    yield* audit.record({
      kind: "hetzner.create_pending",
      gate: "hetzner",
      agentId: input.agentId.toLowerCase(),
      approvalId: row.approval_id,
      grantId: row.id,
      data: {
        requestId: input.requestId,
        prefix: scope.prefix,
        server: input.action.server,
        ...(input.instanceId === undefined ? {} : { instanceId: input.instanceId }),
      },
    })
  })

const markAmbiguous = (input: {
  readonly row: typeof PendingRow.Type
  readonly status: number
  readonly reason: string
  readonly now: number
  readonly serverId?: string | undefined
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    const updated = yield* sql`
      UPDATE hetzner_grant_servers
      SET status = 'ambiguous',
          outcome_status = ${input.status},
          outcome_reason = ${input.reason},
          server_id = ${input.serverId ?? null},
          observed_at = ${input.now}
      WHERE request_id = ${input.row.request_id} AND status = 'pending'
      RETURNING request_id
    `.pipe(Effect.orDie)
    if (updated.length === 0) return { state: "already_resolved" as const }
    yield* audit.record({
      kind: "hetzner.create_untracked",
      gate: "hetzner",
      agentId: input.row.agent_id,
      approvalId: input.row.approval_id,
      grantId: input.row.grant_id,
      data: {
        requestId: input.row.request_id,
        reason: input.reason,
        status: input.status,
        ...(input.serverId === undefined ? {} : { serverId: input.serverId }),
      },
    })
    return { state: "ambiguous" as const, grantId: input.row.grant_id, reason: input.reason }
  })

/**
 * Processes a proxy-reported `POST /v1/servers` outcome for a pending row,
 * performing an independent `GET /v1/servers/{id}` lookup via `HetznerResolver`
 * before marking the server ID `tracked` (deletable).
 */
export const recordHetznerCreateOutcome = (input: HetznerCreateOutcomeInput) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    const now = yield* Clock.currentTimeMillis
    const rows = yield* SqlSchema.findAll({
      Request: Schema.String,
      Result: PendingRow,
      execute: (requestId) =>
        sql`SELECT request_id, grant_id, approval_id, agent_id, instance_id, credential_id,
                   prefix, requested_name, pinned_server_type, pinned_location, pinned_location_kind,
                   authorized_at, policy_version, status
            FROM hetzner_grant_servers WHERE request_id = ${requestId} LIMIT 1`,
    })(input.request_id).pipe(Effect.orDie)
    const row = rows[0]
    if (row === undefined) return { state: "unknown" as const }
    if (row.status !== "pending") return { state: "already_resolved" as const }

    // Fail closed if outcome is ambiguous, non-200/201, or lacks a valid positive numeric server id.
    if (input.ambiguous === true) {
      return yield* markAmbiguous({ row, status: input.status, reason: "ambiguous outcome reported", now })
    }
    if (input.status !== 200 && input.status !== 201) {
      return yield* markAmbiguous({ row, status: input.status, reason: `upstream status ${input.status}`, now })
    }
    if (input.server_id === undefined || !/^\d+$/.test(input.server_id) || input.server_id === "0") {
      return yield* markAmbiguous({ row, status: input.status, reason: "missing or invalid server id", now })
    }
    if (input.server_name !== undefined && input.server_name !== row.requested_name) {
      return yield* markAmbiguous({
        row,
        status: input.status,
        reason: `reported name ${input.server_name} does not match requested name ${row.requested_name}`,
        now,
        serverId: input.server_id,
      })
    }

    // Fail closed if the grant expired or was revoked while create was in flight.
    const grantRows = yield* SqlSchema.findAll({
      Request: Schema.String,
      Result: GrantLookupRow,
      execute: (grantId) =>
        sql`SELECT id, approval_id, scope, created_at, expires_at, revoked_at FROM grants WHERE id = ${grantId} LIMIT 1`,
    })(row.grant_id).pipe(Effect.orDie)
    const grant = grantRows[0]
    if (grant === undefined || grant.revoked_at !== null || grant.expires_at <= now) {
      return yield* markAmbiguous({ row, status: input.status, reason: "grant ended before server was tracked", now, serverId: input.server_id })
    }

    // Independent validated lookup against Hetzner Cloud.
    const resolver = yield* HetznerResolver
    const fetched = yield* Effect.result(resolver.fetch(row.credential_id, `https://api.hetzner.cloud/v1/servers/${input.server_id}`))
    if (Result.isFailure(fetched)) {
      return yield* markAmbiguous({
        row,
        status: input.status,
        reason: `validation lookup failed: ${fetched.failure.detail}`,
        now,
        serverId: input.server_id,
      })
    }
    if (fetched.success.status !== 200) {
      return yield* markAmbiguous({
        row,
        status: input.status,
        reason: `validation lookup answered ${fetched.success.status}`,
        now,
        serverId: input.server_id,
      })
    }
    const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(HetznerServerLookupShape))(decoder.decode(fetched.success.body))
    if (Result.isFailure(decoded)) {
      return yield* markAmbiguous({ row, status: input.status, reason: "validation lookup returned unexpected shape", now, serverId: input.server_id })
    }
    const srv = decoded.success.server
    if (String(srv.id) !== input.server_id) {
      return yield* markAmbiguous({ row, status: input.status, reason: "validation lookup server id mismatch", now, serverId: input.server_id })
    }
    if (srv.name !== row.requested_name || !hetznerNameMatchesPrefix(srv.name, row.prefix)) {
      return yield* markAmbiguous({ row, status: input.status, reason: "validation lookup name or prefix mismatch", now, serverId: input.server_id })
    }
    const observedType = srv.server_type?.name
    if (row.pinned_server_type !== null && observedType !== row.pinned_server_type) {
      return yield* markAmbiguous({ row, status: input.status, reason: "validation lookup server type mismatch", now, serverId: input.server_id })
    }
    const observedLocation = srv.location?.name ?? srv.datacenter?.location?.name ?? srv.datacenter?.name
    const observedDatacenter = srv.datacenter?.name
    if (!locationMatches(row.pinned_location, row.pinned_location_kind, { location: observedLocation, datacenter: observedDatacenter })) {
      return yield* markAmbiguous({ row, status: input.status, reason: "validation lookup location mismatch", now, serverId: input.server_id })
    }
    const observedCreatedAt = srv.created !== undefined ? Date.parse(srv.created) : undefined
    if (observedCreatedAt !== undefined && Number.isFinite(observedCreatedAt) && observedCreatedAt < grant.created_at - createdAtSkewMillis) {
      return yield* markAmbiguous({
        row,
        status: input.status,
        reason: "server created timestamp predates grant",
        now,
        serverId: input.server_id,
      })
    }

    // Re-check grant active status and mark tracked atomically.
    const serverId = input.server_id
    return yield* Effect.gen(function* () {
      const freshGrants = yield* SqlSchema.findAll({
        Request: Schema.String,
        Result: GrantLookupRow,
        execute: (grantId) =>
          sql`SELECT id, approval_id, scope, created_at, expires_at, revoked_at FROM grants WHERE id = ${grantId} LIMIT 1`,
      })(row.grant_id)
      const freshGrant = freshGrants[0]
      if (freshGrant === undefined || freshGrant.revoked_at !== null || freshGrant.expires_at <= now) {
        return yield* markAmbiguous({ row, status: input.status, reason: "grant ended before commit", now, serverId })
      }
      const updated = yield* sql`
        UPDATE hetzner_grant_servers
        SET status = 'tracked',
            server_id = ${serverId},
            observed_name = ${srv.name},
            observed_server_type = ${observedType ?? null},
            observed_location = ${(row.pinned_location_kind === "datacenter" ? observedDatacenter : observedLocation) ?? null},
            observed_created_at = ${observedCreatedAt !== undefined && Number.isFinite(observedCreatedAt) ? observedCreatedAt : null},
            observed_at = ${now},
            outcome_status = ${input.status},
            outcome_reason = NULL
        WHERE request_id = ${row.request_id} AND status = 'pending'
        RETURNING request_id
      `.pipe(Effect.result)
      if (Result.isFailure(updated)) {
        return yield* markAmbiguous({ row, status: input.status, reason: "server id already tracked", now, serverId })
      }
      if (updated.success.length === 0) return { state: "already_resolved" as const }
      yield* audit.record({
        kind: "hetzner.server_tracked",
        gate: "hetzner",
        agentId: row.agent_id,
        approvalId: row.approval_id,
        grantId: row.grant_id,
        data: {
          requestId: row.request_id,
          serverId,
          server: srv.name,
          prefix: row.prefix,
          ...(observedType === undefined ? {} : { serverType: observedType }),
          ...(observedLocation === undefined ? {} : { location: observedLocation }),
        },
      })
      return { state: "tracked" as const, grantId: row.grant_id, serverId }
    }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
  })

/**
 * Attempts to authorize and atomically consume a tracked-ID paired delete for
 * `DELETE /v1/servers/{id}`. Must be called inside the authorize SQLite write
 * transaction after policy evaluation has confirmed `server.delete` is NOT denied.
 */
export const consumeTrackedHetznerDelete = (input: {
  readonly policy: HetznerPolicy
  readonly agentId: string
  readonly instanceId: string | undefined
  readonly credentialId: string
  readonly deleteRequestId: string
  readonly action: HetznerCallAction
  readonly now: number
}) =>
  Effect.gen(function* () {
    const { action, now } = input
    if (action.action !== "server.delete" || action.serverId === undefined || action.server === undefined || action.lookupFailed !== undefined) {
      return Option.none<{ readonly grantId: string; readonly approvalId: string }>()
    }
    const info = action.serverInfo
    if (info === undefined) return Option.none<{ readonly grantId: string; readonly approvalId: string }>()

    const agentId = input.agentId.toLowerCase()
    const blocks = yield* AgentBlocks
    if (Option.isSome(yield* blocks.blockedUntil(agentId, now))) return Option.none<{ readonly grantId: string; readonly approvalId: string }>()
    if (input.instanceId !== undefined && Option.isSome(yield* blocks.instanceBlockedUntil(agentId, input.instanceId, now))) {
      return Option.none<{ readonly grantId: string; readonly approvalId: string }>()
    }

    const sql = yield* SqlClient.SqlClient
    const rows = yield* SqlSchema.findAll({
      Request: Schema.Struct({ serverId: Schema.String, agentId: Schema.String, credentialId: Schema.String, now: Schema.Number }),
      Result: ActiveGrantJoinRow,
      execute: ({ serverId, agentId, credentialId, now }) =>
        sql`SELECT s.request_id, s.grant_id, s.approval_id, s.agent_id, s.instance_id,
                   s.prefix, s.requested_name, s.pinned_server_type, s.pinned_location, s.pinned_location_kind,
                   s.server_id, g.created_at AS grant_created_at, g.expires_at AS grant_expires_at,
                   g.revoked_at AS grant_revoked_at, g.scope AS grant_scope
            FROM hetzner_grant_servers s
            JOIN grants g ON g.id = s.grant_id
            WHERE s.server_id = ${serverId}
              AND s.status = 'tracked'
              AND s.agent_id = ${agentId}
              AND s.credential_id = ${credentialId}
              AND g.gate = 'hetzner'
              AND g.revoked_at IS NULL
              AND g.expires_at > ${now}
            LIMIT 1`,
    })({ serverId: action.serverId, agentId, credentialId: input.credentialId, now }).pipe(Effect.orDie)
    const row = rows[0]
    if (row === undefined) return Option.none<{ readonly grantId: string; readonly approvalId: string }>()

    // Strict instance binding: if create had an instance_id (or none), delete must match exactly.
    if (row.instance_id !== (input.instanceId ?? null)) return Option.none<{ readonly grantId: string; readonly approvalId: string }>()

    // Verify grant scope still says pairedDelete + namePrefix.
    const scope = decodeScope(row.grant_scope)
    if (Option.isNone(scope) || scope.value.width !== "namePrefix" || scope.value.pairedDelete !== true) {
      return Option.none<{ readonly grantId: string; readonly approvalId: string }>()
    }

    // Policy always wins: deny rule on `server.create` for the prefix also kills paired delete.
    const createDecision = evaluateHetzner(input.policy, {
      agentId,
      actions: [{ action: "server.create", targets: { server: row.requested_name }, unresolved: [], server: row.requested_name }],
    })
    if (createDecision.mode === "deny") return Option.none<{ readonly grantId: string; readonly approvalId: string }>()

    // Delete-time recheck by ID: current live name must still match prefix; created_at, type & location must match.
    if (!hetznerNameMatchesPrefix(info.name, row.prefix)) return Option.none<{ readonly grantId: string; readonly approvalId: string }>()
    if (info.createdAt !== undefined && info.createdAt < row.grant_created_at - createdAtSkewMillis) {
      return Option.none<{ readonly grantId: string; readonly approvalId: string }>()
    }
    if (row.pinned_server_type !== null && info.serverType !== row.pinned_server_type) return Option.none<{ readonly grantId: string; readonly approvalId: string }>()
    if (!locationMatches(row.pinned_location, row.pinned_location_kind, { location: info.location, datacenter: info.datacenter })) {
      return Option.none<{ readonly grantId: string; readonly approvalId: string }>()
    }

    // Zero grace period + atomic consumption so concurrent deletes cannot double-consume.
    const updated = yield* sql`
      UPDATE hetzner_grant_servers
      SET status = 'deleted',
          delete_request_id = ${input.deleteRequestId},
          deleted_at = ${now}
      WHERE request_id = ${row.request_id} AND status = 'tracked'
        AND EXISTS (
          SELECT 1 FROM grants g WHERE g.id = ${row.grant_id} AND g.revoked_at IS NULL AND g.expires_at > ${now}
        )
      RETURNING request_id
    `.pipe(Effect.orDie)
    if (updated.length !== 1) return Option.none<{ readonly grantId: string; readonly approvalId: string }>()

    const audit = yield* Audit
    yield* audit.record({
      kind: "hetzner.paired_delete",
      gate: "hetzner",
      agentId,
      approvalId: row.approval_id,
      grantId: row.grant_id,
      data: {
        createRequestId: row.request_id,
        deleteRequestId: input.deleteRequestId,
        serverId: row.server_id,
        server: info.name,
        prefix: row.prefix,
      },
    })
    return Option.some({ grantId: row.grant_id, approvalId: row.approval_id })
  })
