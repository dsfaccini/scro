/**
 * SQLite store and lifecycle operations for grant bundles
 * (`docs/design/grant-bundles.md`, `decisions/grant-bundles.md`).
 *
 * Manages:
 * - `grant_bundle_templates`: passkey-signed reusable templates
 * - `grant_bundle_proposals`: agent-submitted template proposals
 * - `grant_bundle_activations`: 1-tap activations that mint real `grants` rows
 * - `grant_bundle_removals`: agent requests to remove a template
 *
 * Every narrowing operation (person End, agent self-revoke, template removal,
 * block, instance-block, start-over) ends remaining live member grants
 * atomically inside SQLite.
 */
import {
  type BundleActivationMember,
  type BundleActivationStatus,
  type BundleProposalStatus,
  type BundleRemovalStatus,
  type BundleTemplateMember,
  type BundleTemplateStatus,
  ScopeDelta,
  bundleActivationTtlMs,
  bundleProposalTtlMs,
  bundleRemovalTtlMs,
  maxPendingBundleRemovalsPerAgent,
  canonicalJson,
  grantExpiresAt,
} from "@scro/core"
import { Clock, Context, Effect, Layer, Option, Schema } from "effect"
import { SqlClient, SqlSchema } from "effect/sql"
import type { EndReason } from "../../lib/now-api"
import { type Signer, signerRecord } from "../assertion"
import { Audit } from "../audit"
import { randomBase64Url } from "../crypto"

/**
 * Non-agent owner marker stored in `grant_bundle_proposals.instance_id` for
 * proposals created by the person from the Allowed view. Contains a space,
 * which proxy-verified `InstanceId` values (`/^[\\x21-\\x7e]{1,256}$/`) can
 * never match, isolating UI-created proposals from agent `sameOwner`, listing,
 * withdrawal, and per-agent proposal quotas.
 */
export const uiProposalInstanceId = "person ui"

export interface BundleTemplateRecord {
  readonly name: string
  readonly version: number
  readonly baseVersion: number | null
  readonly templateDigest: string
  readonly description: string | null
  readonly allowedAgents: ReadonlyArray<string>
  readonly members: ReadonlyArray<BundleTemplateMember>
  readonly highImpact: boolean
  readonly status: BundleTemplateStatus
  readonly change: string
  readonly signedBy: string
  readonly signerKey: string
  readonly nonce: string
  readonly signature: string
  readonly createdAt: number
  readonly removedAt: number | null
  readonly removedBy: string | null
}

export interface BundleProposalRecord {
  readonly id: string
  readonly name: string
  readonly baseVersion: number | null
  readonly agentId: string
  readonly instanceId: string | null
  readonly displayHint: string | null
  readonly description: string | null
  readonly allowedAgents: ReadonlyArray<string>
  readonly members: ReadonlyArray<BundleTemplateMember>
  readonly highImpact: boolean
  readonly status: BundleProposalStatus
  readonly createdAt: number
  readonly deadline: number
  readonly decidedAt: number | null
  readonly resultVersion: number | null
  readonly resultDigest: string | null
  readonly replacesApprovalIds: ReadonlyArray<string>
  readonly scopeDelta: ScopeDelta | null
}

export interface BundleActivationRecord {
  readonly id: string
  readonly templateName: string
  readonly templateVersion: number
  readonly templateDigest: string
  readonly agentId: string
  readonly instanceId: string | null
  readonly groupId: string | null
  readonly displayHint: string | null
  readonly members: ReadonlyArray<BundleActivationMember>
  readonly highImpact: boolean
  readonly status: BundleActivationStatus
  readonly createdAt: number
  readonly deadline: number
  readonly decidedAt: number | null
  readonly endedAt: number | null
  readonly endReason: string | null
  readonly signedBy: string | null
  readonly signerKey: string | null
  readonly nonce: string | null
  readonly signature: string | null
  readonly replacesApprovalIds: ReadonlyArray<string>
  readonly scopeDelta: ScopeDelta | null
}

/** An agent's request to remove one template version. */
export interface BundleRemovalRecord {
  readonly id: string
  readonly templateName: string
  readonly templateVersion: number
  readonly templateDigest: string
  readonly agentId: string
  readonly instanceId: string | null
  readonly displayHint: string | null
  readonly reason: string
  readonly status: BundleRemovalStatus
  readonly createdAt: number
  readonly deadline: number
  readonly decidedAt: number | null
}

const TemplateDbRow = Schema.Struct({
  name: Schema.String,
  version: Schema.Number,
  base_version: Schema.NullOr(Schema.Number),
  template_digest: Schema.String,
  description: Schema.NullOr(Schema.String),
  allowed_agents: Schema.String,
  members: Schema.String,
  high_impact: Schema.Number,
  status: Schema.Literals(["active", "superseded", "removed"]),
  change: Schema.String,
  signed_by: Schema.String,
  signer_key: Schema.String,
  nonce: Schema.String,
  signature: Schema.String,
  created_at: Schema.Number,
  removed_at: Schema.NullOr(Schema.Number),
  removed_by: Schema.NullOr(Schema.String),
})

const ProposalDbRow = Schema.Struct({
  id: Schema.String,
  name: Schema.String,
  base_version: Schema.NullOr(Schema.Number),
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  display_hint: Schema.NullOr(Schema.String),
  description: Schema.NullOr(Schema.String),
  allowed_agents: Schema.String,
  members: Schema.String,
  high_impact: Schema.Number,
  status: Schema.Literals(["pending", "signed", "rejected", "expired", "withdrawn"]),
  created_at: Schema.Number,
  deadline: Schema.Number,
  decided_at: Schema.NullOr(Schema.Number),
  result_version: Schema.NullOr(Schema.Number),
  result_digest: Schema.NullOr(Schema.String),
  replaces_approval_ids: Schema.NullOr(Schema.String),
  scope_delta_json: Schema.NullOr(Schema.String),
})

const ActivationDbRow = Schema.Struct({
  id: Schema.String,
  template_name: Schema.String,
  template_version: Schema.Number,
  template_digest: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  group_id: Schema.NullOr(Schema.String),
  display_hint: Schema.NullOr(Schema.String),
  members: Schema.String,
  high_impact: Schema.Number,
  status: Schema.Literals(["pending", "active", "denied", "expired", "withdrawn", "ended"]),
  created_at: Schema.Number,
  deadline: Schema.Number,
  decided_at: Schema.NullOr(Schema.Number),
  ended_at: Schema.NullOr(Schema.Number),
  end_reason: Schema.NullOr(Schema.String),
  signed_by: Schema.NullOr(Schema.String),
  signer_key: Schema.NullOr(Schema.String),
  nonce: Schema.NullOr(Schema.String),
  signature: Schema.NullOr(Schema.String),
  replaces_approval_ids: Schema.NullOr(Schema.String),
  scope_delta_json: Schema.NullOr(Schema.String),
})

const RemovalDbRow = Schema.Struct({
  id: Schema.String,
  template_name: Schema.String,
  template_version: Schema.Number,
  template_digest: Schema.String,
  agent_id: Schema.String,
  instance_id: Schema.NullOr(Schema.String),
  display_hint: Schema.NullOr(Schema.String),
  reason: Schema.String,
  status: Schema.Literals(["pending", "removed", "rejected", "expired", "withdrawn"]),
  created_at: Schema.Number,
  deadline: Schema.Number,
  decided_at: Schema.NullOr(Schema.Number),
})

const BundleMemberGrantRow = Schema.Struct({
  id: Schema.String,
  gate: Schema.String,
  agent_id: Schema.String,
  group_id: Schema.NullOr(Schema.String),
  scope: Schema.String,
  created_at: Schema.Number,
  expires_at: Schema.Number,
  uses: Schema.Number,
  used: Schema.Number,
  revoked_at: Schema.NullOr(Schema.Number),
  revoke_reason: Schema.NullOr(Schema.String),
})

const decodeJsonArray = <A>(schema: Schema.Codec<A, unknown>, raw: string): ReadonlyArray<A> => {
  const parsed: unknown = JSON.parse(raw)
  return Schema.decodeUnknownSync(Schema.Array(schema))(parsed)
}

const decodeJsonStrings = (raw: string): ReadonlyArray<string> => decodeJsonArray(Schema.String, raw)

const TemplateMemberJson = Schema.Struct({
  memberKey: Schema.String,
  gate: Schema.String,
  action: Schema.String,
  scope: Schema.Record(Schema.String, Schema.Unknown),
  defaultLimit: Schema.Struct({ minutes: Schema.Int, uses: Schema.Int }),
  maxLimit: Schema.Struct({ minutes: Schema.Int, uses: Schema.Int }),
  highImpact: Schema.Boolean,
  loophole: Schema.optionalKey(
    Schema.Struct({
      risk: Schema.String,
      narrower: Schema.optionalKey(Schema.String),
    }),
  ),
})

const ActivationMemberJson = Schema.Struct({
  memberKey: Schema.String,
  gate: Schema.String,
  action: Schema.String,
  disposition: Schema.Literals(["mint", "already_allowed"]),
  scope: Schema.NullOr(Schema.Record(Schema.String, Schema.Unknown)),
  limit: Schema.Struct({ minutes: Schema.Int, uses: Schema.Int }),
  highImpact: Schema.Boolean,
  loophole: Schema.optionalKey(
    Schema.Struct({
      risk: Schema.String,
      narrower: Schema.optionalKey(Schema.String),
    }),
  ),
})

const toTemplate = (row: typeof TemplateDbRow.Type): BundleTemplateRecord => ({
  name: row.name,
  version: row.version,
  baseVersion: row.base_version,
  templateDigest: row.template_digest,
  description: row.description,
  allowedAgents: decodeJsonStrings(row.allowed_agents),
  members: decodeJsonArray(TemplateMemberJson, row.members),
  highImpact: row.high_impact === 1,
  status: row.status,
  change: row.change,
  signedBy: row.signed_by,
  signerKey: row.signer_key,
  nonce: row.nonce,
  signature: row.signature,
  createdAt: row.created_at,
  removedAt: row.removed_at,
  removedBy: row.removed_by,
})

const decodeReplacesIds = (raw: string | null): ReadonlyArray<string> =>
  raw === null ? [] : decodeJsonStrings(raw)

const decodeScopeDelta = (raw: string | null): ScopeDelta | null => {
  if (raw === null) return null
  const parsed: unknown = JSON.parse(raw)
  return Schema.decodeUnknownSync(ScopeDelta)(parsed)
}

const toProposal = (row: typeof ProposalDbRow.Type): BundleProposalRecord => ({
  id: row.id,
  name: row.name,
  baseVersion: row.base_version,
  agentId: row.agent_id,
  instanceId: row.instance_id,
  displayHint: row.display_hint,
  description: row.description,
  allowedAgents: decodeJsonStrings(row.allowed_agents),
  members: decodeJsonArray(TemplateMemberJson, row.members),
  highImpact: row.high_impact === 1,
  status: row.status,
  createdAt: row.created_at,
  deadline: row.deadline,
  decidedAt: row.decided_at,
  resultVersion: row.result_version,
  resultDigest: row.result_digest,
  replacesApprovalIds: decodeReplacesIds(row.replaces_approval_ids),
  scopeDelta: decodeScopeDelta(row.scope_delta_json),
})

const toActivation = (row: typeof ActivationDbRow.Type): BundleActivationRecord => ({
  id: row.id,
  templateName: row.template_name,
  templateVersion: row.template_version,
  templateDigest: row.template_digest,
  agentId: row.agent_id,
  instanceId: row.instance_id,
  groupId: row.group_id,
  displayHint: row.display_hint,
  members: decodeJsonArray(ActivationMemberJson, row.members),
  highImpact: row.high_impact === 1,
  status: row.status,
  createdAt: row.created_at,
  deadline: row.deadline,
  decidedAt: row.decided_at,
  endedAt: row.ended_at,
  endReason: row.end_reason,
  signedBy: row.signed_by,
  signerKey: row.signer_key,
  nonce: row.nonce,
  signature: row.signature,
  replacesApprovalIds: decodeReplacesIds(row.replaces_approval_ids),
  scopeDelta: decodeScopeDelta(row.scope_delta_json),
})

const toRemoval = (row: typeof RemovalDbRow.Type): BundleRemovalRecord => ({
  id: row.id,
  templateName: row.template_name,
  templateVersion: row.template_version,
  templateDigest: row.template_digest,
  agentId: row.agent_id,
  instanceId: row.instance_id,
  displayHint: row.display_hint,
  reason: row.reason,
  status: row.status,
  createdAt: row.created_at,
  deadline: row.deadline,
  decidedAt: row.decided_at,
})

export class BundleConflict extends Schema.TaggedError<BundleConflict>()("BundleConflict", {
  code: Schema.String,
  message: Schema.String,
}) {}

export class GrantBundles extends Context.Service<
  GrantBundles,
  {
    readonly expireOverdue: Effect.Effect<void>
    readonly findActiveTemplate: (name: string) => Effect.Effect<Option.Option<BundleTemplateRecord>>
    readonly findTemplateVersion: (name: string, version: number) => Effect.Effect<Option.Option<BundleTemplateRecord>>
    readonly listActiveTemplates: Effect.Effect<ReadonlyArray<BundleTemplateRecord>>
    readonly listTemplatesForAgent: (agentId: string) => Effect.Effect<ReadonlyArray<BundleTemplateRecord>>
    readonly countActiveActivationsForTemplate: (name: string, version: number, now: number) => Effect.Effect<number>
    readonly countPendingProposals: (agentId: string) => Effect.Effect<number>
    readonly countPendingUiProposals: Effect.Effect<number>
    readonly countPendingActivations: (agentId: string) => Effect.Effect<number>
    readonly createProposal: (input: {
      readonly name: string
      readonly baseVersion: number | null
      readonly agentId: string
      readonly instanceId: string | null
      readonly displayHint: string | null
      readonly description: string | null
      readonly allowedAgents: ReadonlyArray<string>
      readonly members: ReadonlyArray<BundleTemplateMember>
      readonly highImpact: boolean
      readonly replacesApprovalIds?: ReadonlyArray<string>
      readonly scopeDelta?: ScopeDelta | null
    }) => Effect.Effect<BundleProposalRecord>
    readonly findProposal: (id: string) => Effect.Effect<Option.Option<BundleProposalRecord>>
    readonly listPendingProposals: Effect.Effect<ReadonlyArray<BundleProposalRecord>>
    readonly listProposalsByAgent: (agentId: string, instanceId: string | null) => Effect.Effect<ReadonlyArray<BundleProposalRecord>>
    readonly hasActivePendingCommit: (targetScope: string) => Effect.Effect<boolean>
    readonly hasActiveReservationForTemplateVersion: (input: {
      readonly name: string
      readonly version: number
      readonly kind: "activation" | "removal" | "any"
    }) => Effect.Effect<boolean>
    readonly withdrawProposal: (id: string, agentId: string, instanceId: string | null) => Effect.Effect<Option.Option<BundleProposalRecord>, BundleConflict>
    readonly rejectProposal: (id: string) => Effect.Effect<boolean, BundleConflict>
    readonly commitSignedTemplate: (input: {
      readonly proposalId: string
      readonly name: string
      readonly version: number
      readonly baseVersion: number | null
      readonly templateDigest: string
      readonly description: string | null
      readonly allowedAgents: ReadonlyArray<string>
      readonly members: ReadonlyArray<BundleTemplateMember>
      readonly highImpact: boolean
      readonly changeJson: string
      readonly signer: Signer
      readonly nonce: string
      readonly signature: string
      readonly now: number
    }) => Effect.Effect<void, BundleConflict>
    readonly removeTemplate: (input: {
      readonly name: string
      readonly version: number
      readonly removedBy: string
      readonly now: number
    }) => Effect.Effect<{ readonly removed: boolean; readonly endedActivations: ReadonlyArray<string>; readonly revokedGrants: ReadonlyArray<string> }, BundleConflict>
    /**
     * Asks to remove a template version for a machine session, in one transaction. The same ask gives
     * the request still waiting, or the one the person rejected within its 24 h, so nobody is asked twice.
     * Another reason takes the waiting request back and opens a new one. None: the machine already has
     * the most requests that may wait.
     */
    readonly askRemoval: (input: {
      readonly template: BundleTemplateRecord
      readonly agentId: string
      readonly instanceId: string | null
      readonly displayHint: string | null
      readonly reason: string
    }) => Effect.Effect<Option.Option<{ readonly removal: BundleRemovalRecord; readonly created: boolean }>, BundleConflict>
    readonly findRemoval: (id: string) => Effect.Effect<Option.Option<BundleRemovalRecord>>
    /** The machine session's own request that ended in the removal of a template of this name, for 24 h after it asked. */
    readonly findDoneRemoval: (name: string, agentId: string, instanceId: string | null) => Effect.Effect<Option.Option<BundleRemovalRecord>>
    readonly listPendingRemovals: Effect.Effect<ReadonlyArray<BundleRemovalRecord>>
    readonly listRemovalsByAgent: (agentId: string, instanceId: string | null) => Effect.Effect<ReadonlyArray<BundleRemovalRecord>>
    readonly withdrawRemoval: (id: string, agentId: string, instanceId: string | null) => Effect.Effect<Option.Option<BundleRemovalRecord>, BundleConflict>
    readonly rejectRemoval: (id: string) => Effect.Effect<boolean, BundleConflict>
    /** Removes the template a signed `bundle.remove` names and settles its request, in the caller's transaction. */
    readonly commitRemoval: (input: {
      readonly removalId: string
      readonly signer: Signer
      readonly nonce: string
      readonly signature: string
      readonly now: number
      /** A redo of a removal the proxy process already committed: it applies even if the request has ended since. */
      readonly redo?: true
      /** When set, asserts the removal row targets this exact template identity. */
      readonly expected?: { readonly templateName: string; readonly templateVersion: number; readonly templateDigest: string }
    }) => Effect.Effect<{ readonly endedActivations: number; readonly revokedGrants: number }, BundleConflict>
    readonly createActivation: (input: {
      readonly templateName: string
      readonly templateVersion: number
      readonly templateDigest: string
      readonly agentId: string
      readonly instanceId: string | null
      readonly groupId: string | null
      readonly displayHint: string | null
      readonly members: ReadonlyArray<BundleActivationMember>
      readonly highImpact: boolean
      readonly replacesApprovalIds?: ReadonlyArray<string>
      readonly scopeDelta?: ScopeDelta | null
    }) => Effect.Effect<BundleActivationRecord>
    readonly findActivation: (id: string) => Effect.Effect<Option.Option<BundleActivationRecord>>
    readonly listPendingActivations: Effect.Effect<ReadonlyArray<BundleActivationRecord>>
    readonly listActiveActivations: (now: number) => Effect.Effect<ReadonlyArray<BundleActivationRecord>>
    readonly listActivationsByAgent: (agentId: string, instanceId: string | null) => Effect.Effect<ReadonlyArray<BundleActivationRecord>>
    readonly memberGrantsFor: (activationId: string) => Effect.Effect<ReadonlyArray<typeof BundleMemberGrantRow.Type>>
    readonly withdrawActivation: (id: string, agentId: string, instanceId: string | null) => Effect.Effect<Option.Option<BundleActivationRecord>, BundleConflict>
    readonly denyActivation: (id: string) => Effect.Effect<boolean, BundleConflict>
    readonly commitActivation: (input: {
      readonly activationId: string
      readonly members: ReadonlyArray<BundleActivationMember>
      readonly signer: Signer
      readonly nonce: string
      readonly signature: string
      readonly now: number
    }) => Effect.Effect<ReadonlyArray<string>, BundleConflict>
    readonly revokeActivation: (input: {
      readonly activationId: string
      readonly reason: EndReason
      readonly now: number
      readonly expectedAgentId?: string
      readonly expectedInstanceId?: string | null
    }) => Effect.Effect<{ readonly found: boolean; readonly agentId: string | null; readonly revokedGrantIds: ReadonlyArray<string> }>
    readonly revokeForBlockInTx: (input: {
      readonly agentId: string
      readonly instanceId: string | null
      readonly groupId: string | null
      readonly now: number
    }) => Effect.Effect<void>
    readonly expireForStartOverInTx: (now: number) => Effect.Effect<void>
  }
>()("@scro/web/server/bundles/store/GrantBundles") {
  static readonly layer = Layer.effect(
    GrantBundles,
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      const audit = yield* Audit

      const findActiveTemplateSql = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: TemplateDbRow,
        execute: (name) =>
          sql`SELECT * FROM grant_bundle_templates WHERE name = ${name} AND status = 'active' LIMIT 1`,
      })

      const findTemplateVersionSql = SqlSchema.findOneOption({
        Request: Schema.Struct({ name: Schema.String, version: Schema.Number }),
        Result: TemplateDbRow,
        execute: ({ name, version }) =>
          sql`SELECT * FROM grant_bundle_templates WHERE name = ${name} AND version = ${version} LIMIT 1`,
      })

      const listActiveTemplatesSql = SqlSchema.findAll({
        Request: Schema.Void,
        Result: TemplateDbRow,
        execute: () =>
          sql`SELECT * FROM grant_bundle_templates WHERE status = 'active' ORDER BY name ASC`,
      })

      const findProposalSql = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: ProposalDbRow,
        execute: (id) => sql`SELECT * FROM grant_bundle_proposals WHERE id = ${id} LIMIT 1`,
      })

      const findActivationSql = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: ActivationDbRow,
        execute: (id) => sql`SELECT * FROM grant_bundle_activations WHERE id = ${id} LIMIT 1`,
      })

      const RemovalRows = Schema.Array(RemovalDbRow)
      const findRemovalSql = SqlSchema.findOneOption({
        Request: Schema.String,
        Result: RemovalDbRow,
        execute: (id) => sql`SELECT * FROM grant_bundle_removals WHERE id = ${id} LIMIT 1`,
      })

      const listMemberGrantsSql = SqlSchema.findAll({
        Request: Schema.String,
        Result: BundleMemberGrantRow,
        execute: (activationId) =>
          sql`SELECT id, gate, agent_id, group_id, scope, created_at, expires_at, uses, used, revoked_at, revoke_reason
              FROM grants WHERE bundle_activation_id = ${activationId} ORDER BY id ASC`,
      })

      const hasActivePendingCommitSql = (targetScope: string): Effect.Effect<boolean> =>
        sql`SELECT 1 AS hit FROM pending_commits
            WHERE state IN ('prepared', 'staged_unpublished')
              AND target_scope = ${targetScope}
            LIMIT 1`.pipe(
          Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ hit: Schema.Number })))),
          Effect.map((rows) => rows.length > 0),
          Effect.orDie,
        )

      const hasActiveReservationForTemplateVersionSql = (input: {
        readonly name: string
        readonly version: number
        readonly kind: "activation" | "removal" | "any"
      }): Effect.Effect<boolean> =>
        Effect.gen(function* () {
          const name = input.name.toLowerCase()
          if (input.kind === "activation" || input.kind === "any") {
            const actRows = yield* sql`SELECT 1 AS hit FROM grant_bundle_activations a
              JOIN pending_commits pc ON pc.target_scope = 'bundle_activate:' || a.id
              WHERE a.template_name = ${name}
                AND a.template_version = ${input.version}
                AND a.status = 'pending'
                AND pc.state IN ('prepared', 'staged_unpublished')
              LIMIT 1`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ hit: Schema.Number })))),
              Effect.orDie,
            )
            if (actRows.length > 0) return true
          }
          if (input.kind === "removal" || input.kind === "any") {
            const rmRows = yield* sql`SELECT 1 AS hit FROM grant_bundle_removals r
              JOIN pending_commits pc ON pc.target_scope = 'bundle_remove:' || r.id
              WHERE r.template_name = ${name}
                AND r.template_version = ${input.version}
                AND r.status = 'pending'
                AND pc.state IN ('prepared', 'staged_unpublished')
              LIMIT 1`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ hit: Schema.Number })))),
              Effect.orDie,
            )
            if (rmRows.length > 0) return true
          }
          return false
        })

      const expireOverdue = Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        yield* sql`UPDATE grant_bundle_proposals SET status = 'expired', decided_at = ${now}
                   WHERE status = 'pending' AND deadline <= ${now}
                     AND NOT EXISTS (
                       SELECT 1 FROM pending_commits pc
                       WHERE pc.state IN ('prepared', 'staged_unpublished')
                         AND pc.target_scope = 'bundle_template:' || grant_bundle_proposals.name
                     )`
        yield* sql`UPDATE grant_bundle_activations SET status = 'expired', decided_at = ${now}
                   WHERE status = 'pending' AND (deadline <= ${now} OR NOT EXISTS (
                     SELECT 1 FROM grant_bundle_templates t
                     WHERE t.name = grant_bundle_activations.template_name
                       AND t.version = grant_bundle_activations.template_version AND t.status = 'active'
                   ))
                     AND NOT EXISTS (
                       SELECT 1 FROM pending_commits pc
                       WHERE pc.state IN ('prepared', 'staged_unpublished')
                         AND pc.target_scope = 'bundle_activate:' || grant_bundle_activations.id
                     )`
        // A request ends with the version it names: a newer version is another template.
        yield* sql`UPDATE grant_bundle_removals SET status = 'expired', decided_at = ${now}
                   WHERE status = 'pending' AND (deadline <= ${now} OR NOT EXISTS (
                     SELECT 1 FROM grant_bundle_templates t
                     WHERE t.name = grant_bundle_removals.template_name
                       AND t.version = grant_bundle_removals.template_version AND t.status = 'active'
                   ))
                     AND NOT EXISTS (
                       SELECT 1 FROM pending_commits pc
                       WHERE pc.state IN ('prepared', 'staged_unpublished')
                         AND pc.target_scope = 'bundle_remove:' || grant_bundle_removals.id
                     )`
        // Close active activations whose minted grants are all expired, used up, or revoked.
        yield* sql`UPDATE grant_bundle_activations SET status = 'ended', ended_at = ${now}, end_reason = COALESCE(end_reason, 'ran-out')
                   WHERE status = 'active' AND NOT EXISTS (
                     SELECT 1 FROM grants g
                     WHERE g.bundle_activation_id = grant_bundle_activations.id
                       AND g.revoked_at IS NULL AND g.expires_at > ${now} AND g.used < g.uses
                   )`
      }).pipe(Effect.orDie)

      const countActiveActivationsForTemplate = (name: string, version: number, now: number) =>
        sql`SELECT count(*) AS n FROM grant_bundle_activations a
            WHERE a.template_name = ${name} AND a.template_version = ${version} AND a.status = 'active'
              AND EXISTS (
                SELECT 1 FROM grants g
                WHERE g.bundle_activation_id = a.id AND g.revoked_at IS NULL AND g.expires_at > ${now} AND g.used < g.uses
              )`.pipe(
          Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))),
          Effect.map((rows) => rows[0]?.n ?? 0),
          Effect.orDie,
        )

      const revokeActivationInner = (
        activationId: string,
        reason: EndReason,
        now: number,
        expectedAgentId?: string,
        expectedInstanceId?: string | null,
      ) =>
        Effect.gen(function* () {
          const emptyIds: ReadonlyArray<string> = []
          const found = yield* findActivationSql(activationId).pipe(Effect.orDie)
          if (Option.isNone(found)) {
            return { found: false, agentId: null, revokedGrantIds: emptyIds }
          }
          const act = found.value
          if (expectedAgentId !== undefined && act.agent_id !== expectedAgentId.toLowerCase()) {
            return { found: false, agentId: null, revokedGrantIds: emptyIds }
          }
          if (expectedInstanceId !== undefined && act.instance_id !== expectedInstanceId) {
            return { found: false, agentId: null, revokedGrantIds: emptyIds }
          }
          if (act.status !== "active") {
            return { found: true, agentId: act.agent_id, revokedGrantIds: emptyIds }
          }
          const revokedRows = yield* sql`
            UPDATE grants SET revoked_at = ${now}, revoke_reason = ${reason}
            WHERE bundle_activation_id = ${activationId} AND revoked_at IS NULL AND expires_at > ${now} AND used < uses
            RETURNING id, gate, agent_id
          `.pipe(
            Effect.flatMap(
              Schema.decodeUnknownEffect(
                Schema.Array(Schema.Struct({ id: Schema.String, gate: Schema.String, agent_id: Schema.String })),
              ),
            ),
            Effect.orDie,
          )
          yield* sql`
            UPDATE grant_bundle_activations SET status = 'ended', ended_at = ${now}, end_reason = ${reason}
            WHERE id = ${activationId} AND status = 'active'
          `.pipe(Effect.orDie)
          for (const g of revokedRows) {
            yield* audit.record({
              kind: "grant.revoke",
              gate: g.gate,
              agentId: g.agent_id,
              grantId: g.id,
              data: { reason, bundleActivationId: activationId },
            })
          }
          yield* audit.record({
            kind: "bundle.revoke",
            agentId: act.agent_id,
            data: {
              activationId,
              templateName: act.template_name,
              templateVersion: act.template_version,
              reason,
              revokedGrants: revokedRows.map((g) => g.id),
            },
          })
          return { found: true, agentId: act.agent_id, revokedGrantIds: revokedRows.map((g) => g.id) }
        })

      const removeTemplateInner = (input: {
        readonly name: string
        readonly version: number
        readonly removedBy: string
        readonly now: number
        /** The signed removal request it answers, for the audit log. */
        readonly signed?: { readonly removalId: string; readonly signer: Signer; readonly signature: string }
      }) =>
        Effect.gen(function* () {
          const name = input.name.toLowerCase()
          const rows = yield* sql`UPDATE grant_bundle_templates
            SET status = 'removed', removed_at = ${input.now}, removed_by = ${input.removedBy}
            WHERE name = ${name} AND version = ${input.version} AND status = 'active'
            RETURNING name`.pipe(
            Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ name: Schema.String })))),
            Effect.orDie,
          )
          if (rows.length === 0) {
            const emptyIds: ReadonlyArray<string> = []
            return { removed: false, endedActivations: emptyIds, revokedGrants: emptyIds }
          }
          // Fail-closed Q4: end only active activations minted from THIS (name, version).
          const activeActs = yield* sql`SELECT id FROM grant_bundle_activations
            WHERE template_name = ${name} AND template_version = ${input.version} AND status = 'active'`.pipe(
            Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))),
            Effect.orDie,
          )
          const endedActivations: Array<string> = []
          const revokedGrants: Array<string> = []
          for (const act of activeActs) {
            const res = yield* revokeActivationInner(act.id, "person", input.now)
            endedActivations.push(act.id)
            revokedGrants.push(...res.revokedGrantIds)
          }
          // Expire unreserved pending activations for this version so stale rows leave Waiting.
          yield* sql`UPDATE grant_bundle_activations SET status = 'expired', decided_at = ${input.now}
                     WHERE template_name = ${name} AND template_version = ${input.version} AND status = 'pending'
                       AND NOT EXISTS (
                         SELECT 1 FROM pending_commits pc
                         WHERE pc.state IN ('prepared', 'staged_unpublished')
                           AND pc.target_scope = 'bundle_activate:' || grant_bundle_activations.id
                       )`.pipe(Effect.orDie)
          // The version is gone, so every unreserved request to remove it got what it asked for.
          yield* sql`UPDATE grant_bundle_removals SET status = 'removed', decided_at = ${input.now}
                     WHERE template_name = ${name} AND template_version = ${input.version} AND status = 'pending'
                       AND NOT EXISTS (
                         SELECT 1 FROM pending_commits pc
                         WHERE pc.state IN ('prepared', 'staged_unpublished')
                           AND pc.target_scope = 'bundle_remove:' || grant_bundle_removals.id
                       )`.pipe(Effect.orDie)
          yield* audit.record({
            kind: "bundle.template_remove",
            ...(input.signed === undefined
              ? { passkeyId: input.removedBy }
              : { signer: input.signed.signer, signature: input.signed.signature }),
            data: {
              name,
              version: input.version,
              endedActivations,
              revokedGrants,
              ...(input.signed === undefined ? {} : { removalId: input.signed.removalId }),
            },
          })
          return { removed: true, endedActivations, revokedGrants }
        })

      return GrantBundles.of({
        expireOverdue,
        hasActivePendingCommit: hasActivePendingCommitSql,
        hasActiveReservationForTemplateVersion: hasActiveReservationForTemplateVersionSql,
        findActiveTemplate: (name) =>
          findActiveTemplateSql(name.toLowerCase()).pipe(Effect.map(Option.map(toTemplate)), Effect.orDie),
        findTemplateVersion: (name, version) =>
          findTemplateVersionSql({ name: name.toLowerCase(), version }).pipe(Effect.map(Option.map(toTemplate)), Effect.orDie),
        listActiveTemplates: listActiveTemplatesSql().pipe(Effect.map((rows) => rows.map(toTemplate)), Effect.orDie),
        listTemplatesForAgent: (agentId) =>
          listActiveTemplatesSql().pipe(
            Effect.map((rows) =>
              rows.map(toTemplate).filter((t) => t.allowedAgents.includes(agentId.toLowerCase())),
            ),
            Effect.orDie,
          ),
        countActiveActivationsForTemplate,
        countPendingProposals: (agentId) =>
          sql`SELECT count(*) AS n FROM grant_bundle_proposals WHERE agent_id = ${agentId.toLowerCase()} AND (instance_id IS NULL OR instance_id != ${uiProposalInstanceId}) AND status = 'pending'`.pipe(
            Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))),
            Effect.map((rows) => rows[0]?.n ?? 0),
            Effect.orDie,
          ),
        countPendingUiProposals: sql`SELECT count(*) AS n FROM grant_bundle_proposals WHERE instance_id = ${uiProposalInstanceId} AND status = 'pending'`.pipe(
          Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))),
          Effect.map((rows) => rows[0]?.n ?? 0),
          Effect.orDie,
        ),
        countPendingActivations: (agentId) =>
          sql`SELECT count(*) AS n FROM grant_bundle_activations WHERE agent_id = ${agentId.toLowerCase()} AND status = 'pending'`.pipe(
            Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))),
            Effect.map((rows) => rows[0]?.n ?? 0),
            Effect.orDie,
          ),
        createProposal: (input) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const id = `bdp_${yield* randomBase64Url(16)}`
            const deadline = now + bundleProposalTtlMs
            const agentId = input.agentId.toLowerCase()
            const name = input.name.toLowerCase()
            const allowedAgents = yield* Effect.orDie(Effect.fromResult(canonicalJson(input.allowedAgents)))
            const members = yield* Effect.orDie(Effect.fromResult(canonicalJson(input.members)))
            const replacesIds = input.replacesApprovalIds ?? []
            const replacesJson = replacesIds.length === 0 ? null : yield* Effect.orDie(Effect.fromResult(canonicalJson(replacesIds)))
            const delta = input.scopeDelta ?? null
            const deltaJson = delta === null ? null : yield* Effect.orDie(Effect.fromResult(canonicalJson(delta)))
            yield* sql`INSERT INTO grant_bundle_proposals ${sql.insert({
              id,
              name,
              base_version: input.baseVersion,
              agent_id: agentId,
              instance_id: input.instanceId,
              display_hint: input.displayHint,
              description: input.description,
              allowed_agents: allowedAgents,
              members,
              high_impact: input.highImpact ? 1 : 0,
              status: "pending",
              created_at: now,
              deadline,
              decided_at: null,
              result_version: null,
              result_digest: null,
              replaces_approval_ids: replacesJson,
              scope_delta_json: deltaJson,
            })}`.pipe(Effect.orDie)
            yield* audit.record({
              kind: "bundle.propose",
              agentId,
              data: {
                proposalId: id,
                name,
                baseVersion: input.baseVersion,
                memberCount: input.members.length,
                ...(replacesIds.length === 0 ? {} : { replacesCount: replacesIds.length }),
              },
            })
            return {
              id,
              name,
              baseVersion: input.baseVersion,
              agentId,
              instanceId: input.instanceId,
              displayHint: input.displayHint,
              description: input.description,
              allowedAgents: input.allowedAgents,
              members: input.members,
              highImpact: input.highImpact,
              status: "pending" as const,
              createdAt: now,
              deadline,
              decidedAt: null,
              resultVersion: null,
              resultDigest: null,
              replacesApprovalIds: replacesIds,
              scopeDelta: delta,
            }
          }),
        findProposal: (id) => findProposalSql(id).pipe(Effect.map(Option.map(toProposal)), Effect.orDie),
        listPendingProposals: SqlSchema.findAll({
          Request: Schema.Void,
          Result: ProposalDbRow,
          execute: () => sql`SELECT * FROM grant_bundle_proposals WHERE status = 'pending' ORDER BY created_at ASC`,
        })().pipe(Effect.map((rows) => rows.map(toProposal)), Effect.orDie),
        listProposalsByAgent: (agentId, instanceId) =>
          (instanceId === uiProposalInstanceId
            ? sql`SELECT * FROM grant_bundle_proposals WHERE 0 = 1`
            : instanceId === null
              ? sql`SELECT * FROM grant_bundle_proposals WHERE agent_id = ${agentId.toLowerCase()} AND instance_id IS NULL ORDER BY created_at DESC LIMIT 50`
              : sql`SELECT * FROM grant_bundle_proposals WHERE agent_id = ${agentId.toLowerCase()} AND instance_id = ${instanceId} ORDER BY created_at DESC LIMIT 50`
          ).pipe(
            Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(ProposalDbRow))),
            Effect.map((rows) => rows.map(toProposal)),
            Effect.orDie,
          ),
        withdrawProposal: (id, agentId, instanceId) =>
          Effect.gen(function* () {
            const found = yield* findProposalSql(id).pipe(Effect.orDie)
            if (Option.isNone(found)) return Option.none()
            const row = found.value
            if (row.instance_id === uiProposalInstanceId) return Option.none()
            if (row.agent_id !== agentId.toLowerCase() || row.instance_id !== instanceId) return Option.none()
            if (row.status !== "pending") return Option.some(toProposal(row))
            if (yield* hasActivePendingCommitSql(`bundle_template:${row.name}`)) {
              return yield* new BundleConflict({
                code: "not_pending",
                message: "This bundle template proposal is waiting for a passkey commit to finish.",
              })
            }
            const now = yield* Clock.currentTimeMillis
            yield* sql`UPDATE grant_bundle_proposals SET status = 'withdrawn', decided_at = ${now} WHERE id = ${id} AND status = 'pending'`.pipe(Effect.orDie)
            yield* audit.record({ kind: "bundle.proposal_withdraw", agentId: row.agent_id, data: { proposalId: id, name: row.name } })
            return Option.some({ ...toProposal(row), status: "withdrawn" as const, decidedAt: now })
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e))),
        rejectProposal: (id) =>
          Effect.gen(function* () {
            const found = yield* findProposalSql(id).pipe(Effect.orDie)
            if (Option.isSome(found) && found.value.status === "pending" && (yield* hasActivePendingCommitSql(`bundle_template:${found.value.name}`))) {
              return yield* new BundleConflict({
                code: "not_pending",
                message: "This bundle template proposal is waiting for a passkey commit to finish.",
              })
            }
            const now = yield* Clock.currentTimeMillis
            const updated = yield* sql`UPDATE grant_bundle_proposals SET status = 'rejected', decided_at = ${now} WHERE id = ${id} AND status = 'pending' RETURNING agent_id, name`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ agent_id: Schema.String, name: Schema.String })))),
              Effect.orDie,
            )
            if (updated.length === 0) return false
            const agentId = updated[0]?.agent_id
            yield* audit.record({
              kind: "bundle.proposal_reject",
              ...(agentId === undefined ? {} : { agentId }),
              data: { proposalId: id, name: updated[0]?.name ?? "" },
            })
            return true
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e))),
        commitSignedTemplate: (input) =>
          Effect.gen(function* () {
            const existing = yield* findActiveTemplateSql(input.name).pipe(Effect.orDie)
            const currentVersion = Option.isSome(existing) ? existing.value.version : null
            if (currentVersion !== input.baseVersion) {
              return yield* new BundleConflict({
                code: "stale_bundle",
                message: `Bundle template ${input.name} changed since this proposal was opened.`,
              })
            }
            const propRows = yield* sql`UPDATE grant_bundle_proposals
              SET status = 'signed', decided_at = ${input.now}, result_version = ${input.version}, result_digest = ${input.templateDigest}
              WHERE id = ${input.proposalId} AND status = 'pending' RETURNING id`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))),
              Effect.orDie,
            )
            if (propRows.length !== 1) {
              return yield* new BundleConflict({
                code: "not_pending",
                message: "This bundle template proposal is no longer pending.",
              })
            }
            if (input.baseVersion !== null) {
              yield* sql`UPDATE grant_bundle_templates SET status = 'superseded'
                         WHERE name = ${input.name} AND version = ${input.baseVersion} AND status = 'active'`.pipe(Effect.orDie)
              yield* sql`UPDATE grant_bundle_removals SET status = 'expired', decided_at = ${input.now}
                         WHERE template_name = ${input.name} AND template_version = ${input.baseVersion} AND status = 'pending'
                           AND NOT EXISTS (
                             SELECT 1 FROM pending_commits pc
                             WHERE pc.state IN ('prepared', 'staged_unpublished')
                               AND pc.target_scope = 'bundle_remove:' || grant_bundle_removals.id
                           )`.pipe(Effect.orDie)
              yield* sql`UPDATE grant_bundle_activations SET status = 'expired', decided_at = ${input.now}
                         WHERE template_name = ${input.name} AND template_version = ${input.baseVersion} AND status = 'pending'
                           AND NOT EXISTS (
                             SELECT 1 FROM pending_commits pc
                             WHERE pc.state IN ('prepared', 'staged_unpublished')
                               AND pc.target_scope = 'bundle_activate:' || grant_bundle_activations.id
                           )`.pipe(Effect.orDie)
            }
            const allowedAgents = yield* Effect.orDie(Effect.fromResult(canonicalJson(input.allowedAgents)))
            const members = yield* Effect.orDie(Effect.fromResult(canonicalJson(input.members)))
            const signerKeyJson = signerRecord(input.signer)
            yield* sql`INSERT INTO grant_bundle_templates ${sql.insert({
              name: input.name,
              version: input.version,
              base_version: input.baseVersion,
              template_digest: input.templateDigest,
              description: input.description,
              allowed_agents: allowedAgents,
              members,
              high_impact: input.highImpact ? 1 : 0,
              status: "active",
              change: input.changeJson,
              signed_by: input.signer.credentialId,
              signer_key: signerKeyJson,
              nonce: input.nonce,
              signature: input.signature,
              created_at: input.now,
              removed_at: null,
              removed_by: null,
            })}`.pipe(Effect.orDie)
            yield* audit.record({
              kind: "bundle.template_sign",
              signer: input.signer,
              data: {
                proposalId: input.proposalId,
                name: input.name,
                version: input.version,
                baseVersion: input.baseVersion,
                templateDigest: input.templateDigest,
                memberCount: input.members.length,
              },
              signature: input.signature,
            })
          }),
        removeTemplate: (input) =>
          Effect.gen(function* () {
            const name = input.name.toLowerCase()
            if (
              (yield* hasActivePendingCommitSql(`bundle_template:${name}`)) ||
              (yield* hasActiveReservationForTemplateVersionSql({ name, version: input.version, kind: "any" }))
            ) {
              return yield* new BundleConflict({
                code: "not_pending",
                message: `Bundle template ${name} v${input.version} is waiting for a passkey commit to finish.`,
              })
            }
            return yield* removeTemplateInner(input)
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e))),
        askRemoval: (input) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const agentId = input.agentId.toLowerCase()
            // Expire overdue non-reserved requests for this session inside the same transaction
            // so crossing the deadline never trips grant_bundle_removals_one_pending.
            yield* sql`UPDATE grant_bundle_removals SET status = 'expired', decided_at = ${now}
                       WHERE template_name = ${input.template.name} AND template_version = ${input.template.version}
                         AND agent_id = ${agentId} AND instance_id IS ${input.instanceId}
                         AND status = 'pending' AND deadline <= ${now}
                         AND NOT EXISTS (
                           SELECT 1 FROM pending_commits pc
                           WHERE pc.state IN ('prepared', 'staged_unpublished')
                             AND pc.target_scope = 'bundle_remove:' || grant_bundle_removals.id
                         )`
            const own = yield* sql`SELECT * FROM grant_bundle_removals WHERE template_name = ${input.template.name}
                AND template_version = ${input.template.version} AND agent_id = ${agentId} AND instance_id IS ${input.instanceId}
                AND status IN ('pending', 'rejected')
                AND (
                  deadline > ${now}
                  OR (status = 'pending' AND EXISTS (
                    SELECT 1 FROM pending_commits pc
                    WHERE pc.state IN ('prepared', 'staged_unpublished')
                      AND pc.target_scope = 'bundle_remove:' || grant_bundle_removals.id
                  ))
                )
                ORDER BY created_at DESC`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(RemovalRows)),
              Effect.orDie,
            )
            const same = own.find((row) => row.reason === input.reason)
            if (same !== undefined) return Option.some({ removal: toRemoval(same), created: false })
            const replaced = own.find((row) => row.status === "pending")
            if (replaced !== undefined) {
              if (yield* hasActivePendingCommitSql(`bundle_remove:${replaced.id}`)) {
                return yield* new BundleConflict({
                  code: "not_pending",
                  message: "An existing request to remove this bundle template is waiting for a passkey commit to finish.",
                })
              }
              yield* sql`UPDATE grant_bundle_removals SET status = 'withdrawn', decided_at = ${now} WHERE id = ${replaced.id} AND status = 'pending'`
              yield* audit.record({ kind: "bundle.removal_withdraw", agentId, data: { removalId: replaced.id, name: replaced.template_name } })
            }
            const waiting = yield* sql`SELECT count(*) AS n FROM grant_bundle_removals WHERE agent_id = ${agentId} AND status = 'pending'`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ n: Schema.Number })))),
              Effect.orDie,
            )
            if ((waiting[0]?.n ?? 0) >= maxPendingBundleRemovalsPerAgent) return Option.none()
            const id = `bdr_${yield* randomBase64Url(16)}`
            const row: typeof RemovalDbRow.Type = {
              id,
              template_name: input.template.name,
              template_version: input.template.version,
              template_digest: input.template.templateDigest,
              agent_id: agentId,
              instance_id: input.instanceId,
              display_hint: input.displayHint,
              reason: input.reason,
              status: "pending",
              created_at: now,
              deadline: now + bundleRemovalTtlMs,
              decided_at: null,
            }
            yield* sql`INSERT INTO grant_bundle_removals ${sql.insert(row)}`
            yield* audit.record({
              kind: "bundle.removal_request",
              agentId: row.agent_id,
              data: { removalId: id, name: row.template_name, version: row.template_version, templateDigest: row.template_digest },
            })
            return Option.some({ removal: toRemoval(row), created: true })
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e))),
        findRemoval: (id) => findRemovalSql(id).pipe(Effect.map(Option.map(toRemoval)), Effect.orDie),
        findDoneRemoval: (name, agentId, instanceId) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const rows = yield* sql`SELECT * FROM grant_bundle_removals WHERE template_name = ${name}
                AND agent_id = ${agentId.toLowerCase()} AND instance_id IS ${instanceId} AND status = 'removed' AND deadline > ${now}
                ORDER BY created_at DESC LIMIT 1`.pipe(Effect.flatMap(Schema.decodeUnknownEffect(RemovalRows)))
            return Option.map(Option.fromUndefinedOr(rows[0]), toRemoval)
          }).pipe(Effect.orDie),
        listPendingRemovals: sql`SELECT * FROM grant_bundle_removals WHERE status = 'pending' ORDER BY created_at ASC`.pipe(
          Effect.flatMap(Schema.decodeUnknownEffect(RemovalRows)),
          Effect.map((rows) => rows.map(toRemoval)),
          Effect.orDie,
        ),
        listRemovalsByAgent: (agentId, instanceId) =>
          sql`SELECT * FROM grant_bundle_removals WHERE agent_id = ${agentId.toLowerCase()} AND instance_id IS ${instanceId}
              ORDER BY created_at DESC LIMIT 50`.pipe(
            Effect.flatMap(Schema.decodeUnknownEffect(RemovalRows)),
            Effect.map((rows) => rows.map(toRemoval)),
            Effect.orDie,
          ),
        withdrawRemoval: (id, agentId, instanceId) =>
          Effect.gen(function* () {
            const found = yield* findRemovalSql(id).pipe(Effect.orDie)
            if (Option.isNone(found)) return Option.none()
            const row = found.value
            if (row.agent_id !== agentId.toLowerCase() || row.instance_id !== instanceId) return Option.none()
            if (row.status !== "pending") return Option.some(toRemoval(row))
            if (yield* hasActivePendingCommitSql(`bundle_remove:${id}`)) {
              return yield* new BundleConflict({
                code: "not_pending",
                message: "This request to remove a bundle template is waiting for a passkey commit to finish.",
              })
            }
            const now = yield* Clock.currentTimeMillis
            yield* sql`UPDATE grant_bundle_removals SET status = 'withdrawn', decided_at = ${now} WHERE id = ${id} AND status = 'pending'`.pipe(Effect.orDie)
            yield* audit.record({ kind: "bundle.removal_withdraw", agentId: row.agent_id, data: { removalId: id, name: row.template_name } })
            return Option.some({ ...toRemoval(row), status: "withdrawn" as const, decidedAt: now })
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e))),
        rejectRemoval: (id) =>
          Effect.gen(function* () {
            if (yield* hasActivePendingCommitSql(`bundle_remove:${id}`)) {
              return yield* new BundleConflict({
                code: "not_pending",
                message: "This request to remove a bundle template is waiting for a passkey commit to finish.",
              })
            }
            const now = yield* Clock.currentTimeMillis
            const rows = yield* sql`UPDATE grant_bundle_removals SET status = 'rejected', decided_at = ${now}
                                    WHERE id = ${id} AND status = 'pending' RETURNING *`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(RemovalRows)),
              Effect.orDie,
            )
            const row = rows[0]
            if (row === undefined) return false
            yield* audit.record({ kind: "bundle.removal_reject", agentId: row.agent_id, data: { removalId: id, name: row.template_name } })
            return true
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e))),
        commitRemoval: (input) =>
          Effect.gen(function* () {
            const rows = yield* sql`UPDATE grant_bundle_removals
              SET status = 'removed', decided_at = ${input.now}, signed_by = ${input.signer.credentialId},
                  signer_key = ${signerRecord(input.signer)}, nonce = ${input.nonce}, signature = ${input.signature}
              WHERE id = ${input.removalId} AND (status = 'pending' OR ${input.redo === true ? 1 : 0} = 1) RETURNING *`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(RemovalRows)),
              Effect.orDie,
            )
            const row = rows[0]
            if (row === undefined) {
              const existing = yield* findRemovalSql(input.removalId).pipe(Effect.orDie)
              if (Option.isSome(existing) && existing.value.status === "expired") {
                const tmpl = yield* findTemplateVersionSql({
                  name: existing.value.template_name,
                  version: existing.value.template_version,
                }).pipe(Effect.orDie)
                if (
                  Option.isNone(tmpl) ||
                  tmpl.value.status !== "active" ||
                  tmpl.value.template_digest !== existing.value.template_digest
                ) {
                  return yield* new BundleConflict({
                    code: "template_stale",
                    message: `Bundle template ${existing.value.template_name} v${existing.value.template_version} was removed or replaced.`,
                  })
                }
              }
              return yield* new BundleConflict({ code: "not_pending", message: "This request to remove a bundle template is no longer pending." })
            }
            if (
              input.expected !== undefined &&
              (row.template_name !== input.expected.templateName ||
                row.template_version !== input.expected.templateVersion ||
                row.template_digest !== input.expected.templateDigest)
            ) {
              return yield* new BundleConflict({
                code: "template_stale",
                message: `Bundle removal ${row.id} does not match signed template ${input.expected.templateName} v${input.expected.templateVersion}.`,
              })
            }
            const template = yield* findTemplateVersionSql({ name: row.template_name, version: row.template_version }).pipe(Effect.orDie)
            if (Option.isNone(template) || template.value.status !== "active" || template.value.template_digest !== row.template_digest) {
              return yield* new BundleConflict({
                code: "template_stale",
                message: `Bundle template ${row.template_name} v${row.template_version} was removed or replaced.`,
              })
            }
            const res = yield* removeTemplateInner({
              name: row.template_name,
              version: row.template_version,
              removedBy: input.signer.credentialId,
              now: input.now,
              signed: { removalId: row.id, signer: input.signer, signature: input.signature },
            })
            return { endedActivations: res.endedActivations.length, revokedGrants: res.revokedGrants.length }
          }),
        createActivation: (input) =>
          Effect.gen(function* () {
            const now = yield* Clock.currentTimeMillis
            const id = `bda_${yield* randomBase64Url(16)}`
            const deadline = now + bundleActivationTtlMs
            const agentId = input.agentId.toLowerCase()
            const members = yield* Effect.orDie(Effect.fromResult(canonicalJson(input.members)))
            const replacesIds = input.replacesApprovalIds ?? []
            const replacesJson = replacesIds.length === 0 ? null : yield* Effect.orDie(Effect.fromResult(canonicalJson(replacesIds)))
            const delta = input.scopeDelta ?? null
            const deltaJson = delta === null ? null : yield* Effect.orDie(Effect.fromResult(canonicalJson(delta)))
            yield* sql`INSERT INTO grant_bundle_activations ${sql.insert({
              id,
              template_name: input.templateName,
              template_version: input.templateVersion,
              template_digest: input.templateDigest,
              agent_id: agentId,
              instance_id: input.instanceId,
              group_id: input.groupId,
              display_hint: input.displayHint,
              members,
              high_impact: input.highImpact ? 1 : 0,
              status: "pending",
              created_at: now,
              deadline,
              decided_at: null,
              ended_at: null,
              end_reason: null,
              signed_by: null,
              signer_key: null,
              nonce: null,
              signature: null,
              replaces_approval_ids: replacesJson,
              scope_delta_json: deltaJson,
            })}`.pipe(Effect.orDie)
            yield* audit.record({
              kind: "bundle.request",
              agentId,
              data: {
                activationId: id,
                templateName: input.templateName,
                templateVersion: input.templateVersion,
                templateDigest: input.templateDigest,
                groupId: input.groupId,
                ...(replacesIds.length === 0 ? {} : { replacesCount: replacesIds.length }),
              },
            })
            return {
              id,
              templateName: input.templateName,
              templateVersion: input.templateVersion,
              templateDigest: input.templateDigest,
              agentId,
              instanceId: input.instanceId,
              groupId: input.groupId,
              displayHint: input.displayHint,
              members: input.members,
              highImpact: input.highImpact,
              status: "pending" as const,
              createdAt: now,
              deadline,
              decidedAt: null,
              endedAt: null,
              endReason: null,
              signedBy: null,
              signerKey: null,
              nonce: null,
              signature: null,
              replacesApprovalIds: replacesIds,
              scopeDelta: delta,
            }
          }),
        findActivation: (id) => findActivationSql(id).pipe(Effect.map(Option.map(toActivation)), Effect.orDie),
        listPendingActivations: SqlSchema.findAll({
          Request: Schema.Void,
          Result: ActivationDbRow,
          execute: () => sql`SELECT * FROM grant_bundle_activations WHERE status = 'pending' ORDER BY created_at ASC`,
        })().pipe(Effect.map((rows) => rows.map(toActivation)), Effect.orDie),
        listActiveActivations: (now) =>
          sql`SELECT DISTINCT a.* FROM grant_bundle_activations a
              JOIN grants g ON g.bundle_activation_id = a.id
              WHERE a.status = 'active' AND g.revoked_at IS NULL AND g.expires_at > ${now} AND g.used < g.uses
              ORDER BY a.agent_id ASC, a.created_at DESC`.pipe(
            Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(ActivationDbRow))),
            Effect.map((rows) => rows.map(toActivation)),
            Effect.orDie,
          ),
        listActivationsByAgent: (agentId, instanceId) =>
          (instanceId === null
            ? sql`SELECT * FROM grant_bundle_activations WHERE agent_id = ${agentId.toLowerCase()} AND instance_id IS NULL ORDER BY created_at DESC LIMIT 50`
            : sql`SELECT * FROM grant_bundle_activations WHERE agent_id = ${agentId.toLowerCase()} AND instance_id = ${instanceId} ORDER BY created_at DESC LIMIT 50`
          ).pipe(
            Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(ActivationDbRow))),
            Effect.map((rows) => rows.map(toActivation)),
            Effect.orDie,
          ),
        memberGrantsFor: (activationId) => listMemberGrantsSql(activationId).pipe(Effect.orDie),
        withdrawActivation: (id, agentId, instanceId) =>
          Effect.gen(function* () {
            const found = yield* findActivationSql(id).pipe(Effect.orDie)
            if (Option.isNone(found)) return Option.none()
            const row = found.value
            if (row.agent_id !== agentId.toLowerCase() || row.instance_id !== instanceId) return Option.none()
            if (row.status !== "pending") return Option.some(toActivation(row))
            if (yield* hasActivePendingCommitSql(`bundle_activate:${id}`)) {
              return yield* new BundleConflict({
                code: "not_pending",
                message: "This bundle activation request is waiting for a passkey commit to finish.",
              })
            }
            const now = yield* Clock.currentTimeMillis
            yield* sql`UPDATE grant_bundle_activations SET status = 'withdrawn', decided_at = ${now} WHERE id = ${id} AND status = 'pending'`.pipe(Effect.orDie)
            yield* audit.record({ kind: "bundle.activation_withdraw", agentId: row.agent_id, data: { activationId: id } })
            return Option.some({ ...toActivation(row), status: "withdrawn" as const, decidedAt: now })
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e))),
        denyActivation: (id) =>
          Effect.gen(function* () {
            if (yield* hasActivePendingCommitSql(`bundle_activate:${id}`)) {
              return yield* new BundleConflict({
                code: "not_pending",
                message: "This bundle activation request is waiting for a passkey commit to finish.",
              })
            }
            const now = yield* Clock.currentTimeMillis
            const updated = yield* sql`UPDATE grant_bundle_activations SET status = 'denied', decided_at = ${now} WHERE id = ${id} AND status = 'pending' RETURNING agent_id, template_name`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ agent_id: Schema.String, template_name: Schema.String })))),
              Effect.orDie,
            )
            if (updated.length === 0) return false
            const agentId = updated[0]?.agent_id
            yield* audit.record({
              kind: "bundle.activation_deny",
              ...(agentId === undefined ? {} : { agentId }),
              data: { activationId: id, templateName: updated[0]?.template_name ?? "" },
            })
            return true
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e))),
        commitActivation: (input) =>
          Effect.gen(function* () {
            const found = yield* findActivationSql(input.activationId).pipe(Effect.orDie)
            if (Option.isNone(found)) {
              return yield* new BundleConflict({ code: "not_pending", message: "This bundle activation request is no longer pending." })
            }
            const act = found.value
            if (act.status === "pending" || act.status === "expired") {
              const template = yield* findTemplateVersionSql({ name: act.template_name, version: act.template_version }).pipe(Effect.orDie)
              if (
                Option.isNone(template) ||
                template.value.status !== "active" ||
                template.value.template_digest !== act.template_digest
              ) {
                return yield* new BundleConflict({
                  code: "template_stale",
                  message: `Bundle template ${act.template_name} v${act.template_version} was removed or replaced.`,
                })
              }
            }
            if (act.status !== "pending") {
              return yield* new BundleConflict({ code: "not_pending", message: "This bundle activation request is no longer pending." })
            }
            const signerKeyJson = signerRecord(input.signer)
            const membersJson = yield* Effect.orDie(Effect.fromResult(canonicalJson(input.members)))
            const updated = yield* sql`UPDATE grant_bundle_activations
              SET status = 'active', decided_at = ${input.now}, members = ${membersJson},
                  signed_by = ${input.signer.credentialId}, signer_key = ${signerKeyJson},
                  nonce = ${input.nonce}, signature = ${input.signature}
              WHERE id = ${input.activationId} AND status = 'pending' RETURNING id`.pipe(
              Effect.flatMap(Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ id: Schema.String })))),
              Effect.orDie,
            )
            if (updated.length !== 1) {
              return yield* new BundleConflict({ code: "not_pending", message: "This bundle activation request is no longer pending." })
            }
            const grantIds: Array<string> = []
            for (const member of input.members) {
              if (member.disposition !== "mint" || member.scope === null) continue
              const grantId = `gr_${yield* randomBase64Url(12)}`
              const scopeText = yield* Effect.orDie(Effect.fromResult(canonicalJson(member.scope)))
              const expiresAt = grantExpiresAt({
                id: grantId,
                scope: { agentId: act.agent_id, action: member.action, limit: member.limit },
                createdAt: input.now,
                used: 0,
              })
              yield* sql`INSERT INTO grants ${sql.insert({
                id: grantId,
                gate: member.gate,
                approval_id: null,
                bundle_activation_id: input.activationId,
                agent_id: act.agent_id,
                group_id: act.group_id,
                scope: scopeText,
                created_at: input.now,
                expires_at: expiresAt,
                uses: member.limit.uses,
                used: 0,
              })}`.pipe(Effect.orDie)
              yield* audit.record({
                kind: "grant.create",
                gate: member.gate,
                agentId: act.agent_id,
                grantId,
                signer: input.signer,
                data: { bundleActivationId: input.activationId, memberKey: member.memberKey, action: member.action },
                signature: input.signature,
              })
              grantIds.push(grantId)
            }
            yield* audit.record({
              kind: "bundle.activate",
              agentId: act.agent_id,
              signer: input.signer,
              data: {
                activationId: input.activationId,
                templateName: act.template_name,
                templateVersion: act.template_version,
                templateDigest: act.template_digest,
                grantIds,
              },
              signature: input.signature,
            })
            return grantIds
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e))),
        revokeActivation: (input) =>
          revokeActivationInner(
            input.activationId,
            input.reason,
            input.now,
            input.expectedAgentId,
            input.expectedInstanceId,
          ).pipe(sql.withTransaction, Effect.catchTag("SqlError", (e) => Effect.die(e))),
        revokeForBlockInTx: (input) =>
          Effect.gen(function* () {
            const agent = input.agentId.toLowerCase()
            if (input.instanceId === null) {
              yield* sql`UPDATE grant_bundle_proposals SET status = 'rejected', decided_at = ${input.now}
                         WHERE agent_id = ${agent} AND status = 'pending'
                           AND NOT EXISTS (
                             SELECT 1 FROM pending_commits pc
                             WHERE pc.state IN ('prepared', 'staged_unpublished')
                               AND pc.target_scope = 'bundle_template:' || grant_bundle_proposals.name
                           )`.pipe(Effect.orDie)
              yield* sql`UPDATE grant_bundle_activations SET status = 'denied', decided_at = ${input.now}
                         WHERE agent_id = ${agent} AND status = 'pending'
                           AND NOT EXISTS (
                             SELECT 1 FROM pending_commits pc
                             WHERE pc.state IN ('prepared', 'staged_unpublished')
                               AND pc.target_scope = 'bundle_activate:' || grant_bundle_activations.id
                           )`.pipe(Effect.orDie)
              yield* sql`UPDATE grant_bundle_removals SET status = 'rejected', decided_at = ${input.now}
                         WHERE agent_id = ${agent} AND status = 'pending'
                           AND NOT EXISTS (
                             SELECT 1 FROM pending_commits pc
                             WHERE pc.state IN ('prepared', 'staged_unpublished')
                               AND pc.target_scope = 'bundle_remove:' || grant_bundle_removals.id
                           )`.pipe(Effect.orDie)
              yield* sql`UPDATE grant_bundle_activations SET status = 'ended', ended_at = ${input.now}, end_reason = 'block'
                         WHERE agent_id = ${agent} AND status = 'active'`.pipe(Effect.orDie)
            } else if (input.groupId !== null) {
              yield* sql`UPDATE grant_bundle_activations SET status = 'denied', decided_at = ${input.now}
                         WHERE agent_id = ${agent} AND group_id = ${input.groupId} AND status = 'pending'
                           AND NOT EXISTS (
                             SELECT 1 FROM pending_commits pc
                             WHERE pc.state IN ('prepared', 'staged_unpublished')
                               AND pc.target_scope = 'bundle_activate:' || grant_bundle_activations.id
                           )`.pipe(Effect.orDie)
              yield* sql`UPDATE grant_bundle_activations SET status = 'ended', ended_at = ${input.now}, end_reason = 'instance-block'
                         WHERE agent_id = ${agent} AND group_id = ${input.groupId} AND status = 'active'`.pipe(Effect.orDie)
            }
          }),
        expireForStartOverInTx: (now) =>
          Effect.gen(function* () {
            yield* sql`UPDATE grant_bundle_templates SET status = 'removed', removed_at = ${now}, removed_by = 'start-over'
                       WHERE status = 'active'`.pipe(Effect.orDie)
            yield* sql`UPDATE grant_bundle_proposals SET status = 'expired', decided_at = ${now}
                       WHERE status = 'pending'`.pipe(Effect.orDie)
            yield* sql`UPDATE grant_bundle_activations SET status = 'expired', decided_at = ${now}
                       WHERE status = 'pending'`.pipe(Effect.orDie)
            yield* sql`UPDATE grant_bundle_removals SET status = 'expired', decided_at = ${now}
                       WHERE status = 'pending'`.pipe(Effect.orDie)
            yield* sql`UPDATE grant_bundle_activations SET status = 'ended', ended_at = ${now}, end_reason = 'start-over'
                       WHERE status = 'active'`.pipe(Effect.orDie)
          }),
      })
    }),
  )
}
