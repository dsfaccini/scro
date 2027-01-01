import { createHash } from "node:crypto"
import { canonicalJson } from "@scro/core"
import { Clock, Context, Effect, Layer, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import { type Signer, signerRecord } from "./assertion"

/**
 * What an audit record says happened:
 *
 * - `decision`: the authorizer answered the proxy process.
 * - `approval.create`, `.approve`, `.deny`, `.expire`, `.consume`, `.settle`: an approval moved.
 *   `.approve` carries the passkey signature; `.settle` names the grant or
 *   policy version that let the request through (approval-options §6.7).
 * - `grant.create` (with the signature of the approval that created it), `grant.use`,
 *   `grant.revoke` (the person ended it early from a session).
 * - `agent.block`, `instance.block`: the person blocked an agent, or one run of
 *   a cloud job, for a while, as a vault state read said.
 * - `branch.freeze`, `branch.unfreeze`: an allowed auto-merge or bot merge
 *   froze its PR's head branch; a later check found the merge over (D176), or
 *   the person lifted the freeze, with the passkey signature.
 * - `branch.unfreeze_ask`: an agent asked the person to unfreeze a branch (C229).
 * - `agent.unblock`, `instance.unblock`: the person lifted a block early. The
 *   proxy process's audit log holds the passkey signature.
 * - `session.start`: the person signed in on the vault page, with the passkey signature (C18).
 * - `session.end_all`: the person signed out everywhere.
 * - `push.stop`: the person stopped one device's notifications from the passkeys page.
 *
 * A record a passkey signed keeps the assertion and the signer's public key,
 * so it verifies again after the passkey left the proxy process's list.
 */
export type AuditKind =
  | "decision"
  | "approval.create"
  | "approval.approve"
  | "approval.deny"
  | "approval.expire"
  | "approval.extend"
  | "approval.consume"
  | "approval.settle"
  | "approval.withdraw"
  | "proposal.withdraw"
  | "approval.end"
  | "approval.repeat"
  | "approval.ask_again"
  | "grant.create"
  | "grant.use"
  | "grant.revoke"
  | "agent.block"
  | "branch.freeze"
  | "branch.unfreeze"
  | "branch.unfreeze_ask"
  | "agent.unblock"
  | "instance.block"
  | "instance.unblock"
  | "session.start"
  | "session.end_all"
  | "push.stop"
  | "vault.start_over_authorize"
  | "hetzner.create_pending"
  | "hetzner.server_tracked"
  | "hetzner.create_untracked"
  | "hetzner.paired_delete"
  | "teardown.pending"
  | "teardown.tracked"
  | "teardown.untracked"
  | "teardown.delete"
  | "audit_export.request"
  | "audit_export.approve"
  | "audit_export.deny"
  | "audit_export.withdraw"
  | "audit_export.collect"
  | "bundle.propose"
  | "bundle.proposal_withdraw"
  | "bundle.proposal_reject"
  | "bundle.template_sign"
  | "bundle.template_remove"
  | "bundle.removal_request"
  | "bundle.removal_withdraw"
  | "bundle.removal_reject"
  | "bundle.request"
  | "bundle.activation_withdraw"
  | "bundle.activation_deny"
  | "bundle.activate"
  | "bundle.revoke"
  | "action.outcome"
  | "action.outcome_unknown"

export interface AuditEntry {
  readonly kind: AuditKind
  /** The gate id when this record is scoped to one gate. `undefined` for older rows and gate-less events. */
  readonly gate?: string
  readonly agentId?: string
  readonly approvalId?: string
  readonly grantId?: string
  /** The passkey whose session acted. A signed record names its signer instead. */
  readonly passkeyId?: string
  /** The passkey that signed, with its public key. */
  readonly signer?: Signer
  /** Optional durable principal identifier for multi-user attribution. */
  readonly principalId?: string
  /** Optional logical workspace identifier for scoped tenancy attribution. */
  readonly workspaceId?: string
  /** Optional verified actor metadata stored as canonical JSON. */
  readonly actor?: Record<string, unknown>
  /** Stored as canonical JSON. Never a request body, a header value or a query string. */
  readonly data: Record<string, unknown>
  /** The assertion JSON when a passkey signed. */
  readonly signature?: string
}

/** `prev_hash` anchor for the first hash-chained row in Gate's `audit` table. */
export const auditChainGenesis = "genesis"

export interface AuditChainFields {
  readonly seq: number
  readonly prev_hash: string
  readonly at: number
  readonly kind: string
  readonly gate: string | null
  readonly agent_id: string | null
  readonly approval_id: string | null
  readonly grant_id: string | null
  readonly passkey_id: string | null
  readonly detail: string
  readonly signature: string | null
  readonly signer_key: string | null
  readonly principal_id: string | null
  readonly workspace_id: string | null
  readonly actor_json: string | null
}

/** Computes the lowercase hex SHA-256 over the canonical JSON of a chained audit row. */
export const computeAuditEntryHash = (fields: AuditChainFields) =>
  Effect.fromResult(canonicalJson(fields)).pipe(
    Effect.map((payload) => createHash("sha256").update(payload).digest("hex")),
  )

export type AuditChainVerification =
  | { readonly ok: true; readonly count: number; readonly tipHash: string | null }
  | { readonly ok: false; readonly reason: string; readonly seq: number | null; readonly id: number | null; readonly checked?: number }

const auditChainChunkSize = 500

const AuditChainTipRow = Schema.Struct({
  seq: Schema.Number,
  entry_hash: Schema.String,
})

const AuditChainPartialRow = Schema.Struct({
  id: Schema.Number,
  seq: Schema.NullOr(Schema.Number),
})

const AuditChainRow = Schema.Struct({
  id: Schema.Number,
  seq: Schema.Number,
  prev_hash: Schema.String,
  entry_hash: Schema.String,
  at: Schema.Number,
  kind: Schema.String,
  gate: Schema.NullOr(Schema.String),
  agent_id: Schema.NullOr(Schema.String),
  approval_id: Schema.NullOr(Schema.String),
  grant_id: Schema.NullOr(Schema.String),
  passkey_id: Schema.NullOr(Schema.String),
  data: Schema.String,
  signature: Schema.NullOr(Schema.String),
  signer_key: Schema.NullOr(Schema.String),
  principal_id: Schema.NullOr(Schema.String),
  workspace_id: Schema.NullOr(Schema.String),
  actor_json: Schema.NullOr(Schema.String),
})

/**
 * Walks all hash-chained rows in Gate's `audit` table in bounded keyset chunks
 * (`seq > lastSeq`, yielding between chunks for bounded event-loop slices) and
 * detects modified fields (including attribution and signature columns),
 * deleted middle rows, tail nulling, post-genesis unchained insertions,
 * reordered rows, partial chain metadata, or broken `prev_hash` links.
 */
export const verifyAuditChain = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const partialRows = yield* Schema.decodeUnknownEffect(Schema.Array(AuditChainPartialRow))(
    yield* sql`
      SELECT id, seq FROM audit
      WHERE (seq IS NULL AND (prev_hash IS NOT NULL OR entry_hash IS NOT NULL))
         OR (seq IS NOT NULL AND (prev_hash IS NULL OR entry_hash IS NULL))
      ORDER BY id ASC
      LIMIT 1
    `,
  )
  if (partialRows[0] !== undefined) {
    return {
      ok: false,
      reason: "partial hash-chain metadata on audit row",
      seq: partialRows[0].seq,
      id: partialRows[0].id,
      checked: 0,
    } satisfies AuditChainVerification
  }
  const nonPositiveRows = yield* Schema.decodeUnknownEffect(Schema.Array(AuditChainPartialRow))(
    yield* sql`
      SELECT id, seq FROM audit
      WHERE seq IS NOT NULL AND seq <= 0
      ORDER BY id ASC
      LIMIT 1
    `,
  )
  if (nonPositiveRows[0] !== undefined) {
    return {
      ok: false,
      reason: `invalid non-positive seq ${nonPositiveRows[0].seq} on audit row`,
      seq: nonPositiveRows[0].seq,
      id: nonPositiveRows[0].id,
      checked: 0,
    } satisfies AuditChainVerification
  }
  const minRows = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ min_id: Schema.NullOr(Schema.Number) })))(
    yield* sql`SELECT MIN(id) AS min_id FROM audit WHERE seq IS NOT NULL`,
  )
  const minChainedId = minRows[0]?.min_id ?? null
  if (minChainedId !== null) {
    const postGenesisUnchained = yield* Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.Number })))(
      yield* sql`
        SELECT id FROM audit
        WHERE seq IS NULL AND id > ${minChainedId}
        ORDER BY id ASC
        LIMIT 1
      `,
    )
    if (postGenesisUnchained[0] !== undefined) {
      return {
        ok: false,
        reason: "unchained audit row found after hash-chain genesis (possible tail nulling or unchained insert)",
        seq: null,
        id: postGenesisUnchained[0].id,
        checked: 0,
      } satisfies AuditChainVerification
    }
  }
  let expectedSeq = 1
  let expectedPrevHash = auditChainGenesis
  let prevId = -1
  let lastSeq = 0
  let checked = 0
  while (true) {
    const chunk = yield* Schema.decodeUnknownEffect(Schema.Array(AuditChainRow))(
      yield* sql`
        SELECT id, seq, prev_hash, entry_hash, at, kind, gate, agent_id, approval_id, grant_id,
               passkey_id, data, signature, signer_key, principal_id, workspace_id, actor_json
        FROM audit
        WHERE seq IS NOT NULL AND seq > ${lastSeq}
        ORDER BY seq ASC
        LIMIT ${auditChainChunkSize}
      `,
    )
    if (chunk.length === 0) break
    for (const row of chunk) {
      if (row.seq !== expectedSeq) {
        return {
          ok: false,
          reason: `expected seq ${expectedSeq} but found ${row.seq} (missing or reordered audit row)`,
          seq: row.seq,
          id: row.id,
          checked,
        } satisfies AuditChainVerification
      }
      if (row.id <= prevId) {
        return {
          ok: false,
          reason: `audit row id ${row.id} is out of order relative to previous chained row id ${prevId}`,
          seq: row.seq,
          id: row.id,
          checked,
        } satisfies AuditChainVerification
      }
      if (row.prev_hash !== expectedPrevHash) {
        return {
          ok: false,
          reason: `broken prev_hash link at seq ${row.seq}`,
          seq: row.seq,
          id: row.id,
          checked,
        } satisfies AuditChainVerification
      }
      const recomputed = yield* computeAuditEntryHash({
        seq: row.seq,
        prev_hash: row.prev_hash,
        at: row.at,
        kind: row.kind,
        gate: row.gate,
        agent_id: row.agent_id,
        approval_id: row.approval_id,
        grant_id: row.grant_id,
        passkey_id: row.passkey_id,
        detail: row.data,
        signature: row.signature,
        signer_key: row.signer_key,
        principal_id: row.principal_id,
        workspace_id: row.workspace_id,
        actor_json: row.actor_json,
      })
      if (row.entry_hash !== recomputed) {
        return {
          ok: false,
          reason: `entry_hash mismatch at seq ${row.seq}`,
          seq: row.seq,
          id: row.id,
          checked,
        } satisfies AuditChainVerification
      }
      expectedSeq += 1
      expectedPrevHash = row.entry_hash
      prevId = row.id
      lastSeq = row.seq
      checked += 1
    }
    if (chunk.length < auditChainChunkSize) break
    yield* Effect.yieldNow
  }
  return {
    ok: true,
    count: checked,
    tipHash: checked === 0 ? null : expectedPrevHash,
  } satisfies AuditChainVerification
}).pipe(Effect.orDie)

/** Cheaply reads the current chained audit tip `(seq, entry_hash)` for cache validation. */
export const readAuditChainTip = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient
  const rows = yield* Schema.decodeUnknownEffect(Schema.Array(AuditChainTipRow))(
    yield* sql`SELECT seq, entry_hash FROM audit WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1`,
  )
  return rows[0] ?? null
}).pipe(Effect.orDie)

const AuditChainSummaryRow = Schema.Struct({
  id: Schema.Number,
  seq: Schema.Number,
  at: Schema.Number,
  kind: Schema.String,
  gate: Schema.NullOr(Schema.String),
  agent_id: Schema.NullOr(Schema.String),
  prev_hash: Schema.String,
  entry_hash: Schema.String,
  principal_id: Schema.NullOr(Schema.String),
  workspace_id: Schema.NullOr(Schema.String),
})

/** Returns the newest hash-chained audit rows with safe summary metadata for chain inspection. */
export const recentChainedAuditRows = (limit = 12) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const safeLimit = Math.max(1, Math.min(50, Math.trunc(limit)))
    return yield* Schema.decodeUnknownEffect(Schema.Array(AuditChainSummaryRow))(
      yield* sql`
        SELECT id, seq, at, kind, gate, agent_id, prev_hash, entry_hash, principal_id, workspace_id
        FROM audit
        WHERE seq IS NOT NULL AND prev_hash IS NOT NULL AND entry_hash IS NOT NULL
        ORDER BY seq DESC
        LIMIT ${safeLimit}
      `,
    )
  }).pipe(Effect.orDie)

/** Which records `Audit.list` returns: kinds by prefix (`grant.` for every grant kind), an agent, a gate, time window, search, older than a record. */
export interface AuditQuery {
  /** Kinds equal to one of these, or starting with one that ends in `.`; empty for every kind. */
  readonly kinds: ReadonlyArray<string>
  /** Only `decision` records with this decision. */
  readonly decision?: "allow" | "deny"
  readonly agentId?: string
  readonly gate?: string
  /** Only records at or after this unix millisecond timestamp. */
  readonly since?: number
  /** Only records at or before this unix millisecond timestamp. */
  readonly until?: number
  /** Case-insensitive substring match (already escaped for LIKE with ESCAPE '\') against kind, approval_id, grant_id, agent_id, data. */
  readonly qPattern?: string
  /** Only records with a smaller id. */
  readonly before?: number
  readonly limit: number
}

/** One stored record. `data` is the canonical JSON it was stored as; the signature stays in the table. */
export const AuditRecord = Schema.Struct({
  id: Schema.Number,
  at: Schema.Number,
  kind: Schema.String,
  gate: Schema.NullOr(Schema.String),
  agent_id: Schema.NullOr(Schema.String),
  approval_id: Schema.NullOr(Schema.String),
  grant_id: Schema.NullOr(Schema.String),
  data: Schema.String,
})
export type AuditRecord = typeof AuditRecord.Type

/** The append-only audit log with transactional SHA-256 hash chaining for new rows. */
export class Audit extends Context.Service<
  Audit,
  {
    record(entry: AuditEntry): Effect.Effect<void>
    /** Records matching `query`, newest first. */
    list(query: AuditQuery): Effect.Effect<ReadonlyArray<AuditRecord>>
    /** Every agent id the log names, sorted. */
    readonly agents: Effect.Effect<ReadonlyArray<string>>
    /** Every gate id the log names, sorted. */
    readonly gates: Effect.Effect<ReadonlyArray<string>>
  }
>()("@scro/web/server/audit/Audit") {
  static readonly layer = Layer.effect(
    Audit,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const agents = SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ agent_id: Schema.String }),
        execute: () => sql`SELECT DISTINCT agent_id FROM audit WHERE agent_id IS NOT NULL ORDER BY agent_id`,
      })
      const gates = SqlSchema.findAll({
        Request: Schema.Void,
        Result: Schema.Struct({ gate: Schema.String }),
        execute: () => sql`SELECT DISTINCT gate FROM audit WHERE gate IS NOT NULL ORDER BY gate`,
      })
      return Audit.of({
        list: (query) =>
          Effect.gen(function* () {
            const kinds =
              query.kinds.length === 0
                ? sql`1`
                : sql.or(
                    query.kinds.map((kind) =>
                      kind.endsWith(".") ? sql`substr(kind, 1, ${kind.length}) = ${kind}` : sql`kind = ${kind}`,
                    ),
                  )
            const qFilter =
              query.qPattern === undefined
                ? sql`1`
                : sql`(lower(kind) LIKE ${query.qPattern} ESCAPE '\\'
                    OR lower(coalesce(approval_id, '')) LIKE ${query.qPattern} ESCAPE '\\'
                    OR lower(coalesce(grant_id, '')) LIKE ${query.qPattern} ESCAPE '\\'
                    OR lower(coalesce(agent_id, '')) LIKE ${query.qPattern} ESCAPE '\\'
                    OR lower(coalesce(json_extract(data, '$.displayHint'), '')) LIKE ${query.qPattern} ESCAPE '\\'
                    OR lower(data) LIKE ${query.qPattern} ESCAPE '\\')`
            const rows = yield* sql`
              SELECT id, at, kind, gate, agent_id, approval_id, grant_id, data FROM audit
              WHERE ${kinds}
                AND (${query.decision ?? null} IS NULL OR (kind = 'decision' AND json_extract(data, '$.decision') = ${query.decision ?? null}))
                AND (${query.agentId?.toLowerCase() ?? null} IS NULL OR agent_id = ${query.agentId?.toLowerCase() ?? null})
                AND (${query.gate ?? null} IS NULL OR gate = ${query.gate ?? null})
                AND (${query.since ?? null} IS NULL OR at >= ${query.since ?? null})
                AND (${query.until ?? null} IS NULL OR at <= ${query.until ?? null})
                AND ${qFilter}
                AND (${query.before ?? null} IS NULL OR id < ${query.before ?? null})
              ORDER BY id DESC LIMIT ${query.limit}`
            return yield* Schema.decodeUnknownEffect(Schema.Array(AuditRecord))(rows)
          }).pipe(Effect.orDie),
        agents: agents().pipe(
          Effect.map((rows) => rows.map((row) => row.agent_id)),
          Effect.orDie,
        ),
        gates: gates().pipe(
          Effect.map((rows) => rows.map((row) => row.gate)),
          Effect.orDie,
        ),
        record: (entry) =>
          Effect.gen(function* () {
            const detail = yield* Effect.fromResult(canonicalJson(entry.data))
            const actorJson = entry.actor === undefined ? null : yield* Effect.fromResult(canonicalJson(entry.actor))
            const gate = entry.gate ?? null
            const agentId = entry.agentId?.toLowerCase() ?? null
            const approvalId = entry.approvalId ?? null
            const grantId = entry.grantId ?? null
            const passkeyId = entry.signer?.credentialId ?? entry.passkeyId ?? null
            const signature = entry.signature ?? null
            const signerKey = entry.signer === undefined ? null : signerRecord(entry.signer)
            const principalId = entry.principalId ?? null
            const workspaceId = entry.workspaceId ?? null
            yield* sql.withTransaction(
              Effect.gen(function* () {
                const at = yield* Clock.currentTimeMillis
                const tips = yield* Schema.decodeUnknownEffect(Schema.Array(AuditChainTipRow))(
                  yield* sql`SELECT seq, entry_hash FROM audit WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1`,
                )
                const tip = tips[0]
                const seq = tip === undefined ? 1 : tip.seq + 1
                const prevHash = tip === undefined ? auditChainGenesis : tip.entry_hash
                const entryHash = yield* computeAuditEntryHash({
                  seq,
                  prev_hash: prevHash,
                  at,
                  kind: entry.kind,
                  gate,
                  agent_id: agentId,
                  approval_id: approvalId,
                  grant_id: grantId,
                  passkey_id: passkeyId,
                  detail,
                  signature,
                  signer_key: signerKey,
                  principal_id: principalId,
                  workspace_id: workspaceId,
                  actor_json: actorJson,
                })
                yield* sql`INSERT INTO audit ${sql.insert({
                  at,
                  kind: entry.kind,
                  gate,
                  agent_id: agentId,
                  approval_id: approvalId,
                  grant_id: grantId,
                  passkey_id: passkeyId,
                  data: detail,
                  signature,
                  signer_key: signerKey,
                  seq,
                  prev_hash: prevHash,
                  entry_hash: entryHash,
                  principal_id: principalId,
                  workspace_id: workspaceId,
                  actor_json: actorJson,
                })}`
              }),
            )
          }).pipe(Effect.orDie),
      })
    }),
  )
}
