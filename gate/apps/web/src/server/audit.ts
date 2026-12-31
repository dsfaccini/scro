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
  /** Stored as canonical JSON. Never a request body, a header value or a query string. */
  readonly data: Record<string, unknown>
  /** The assertion JSON when a passkey signed. */
  readonly signature?: string
}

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

/** The append-only audit log (D30: signatures stored, no hash chain). */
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
            const data = yield* Effect.fromResult(canonicalJson(entry.data))
            yield* sql`INSERT INTO audit ${sql.insert({
              at: yield* Clock.currentTimeMillis,
              kind: entry.kind,
              gate: entry.gate ?? null,
              agent_id: entry.agentId?.toLowerCase() ?? null,
              approval_id: entry.approvalId ?? null,
              grant_id: entry.grantId ?? null,
              passkey_id: entry.signer?.credentialId ?? entry.passkeyId ?? null,
              data,
              signature: entry.signature ?? null,
              signer_key: entry.signer === undefined ? null : signerRecord(entry.signer),
            })}`
          }).pipe(Effect.orDie),
      })
    }),
  )
}
