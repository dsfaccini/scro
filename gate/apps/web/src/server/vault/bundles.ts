/**
 * `bundle_template.begin` / `bundle_template.finish` and
 * `bundle_activate.begin` / `bundle_activate.finish`, and
 * `bundle_remove.begin` / `bundle_remove.finish`
 * (`docs/design/grant-bundles.md` §5, §7; `decisions/grant-bundles.md`).
 *
 * Security invariants:
 * - `bundle.template` requires a passkey that unlocks (`verifiedUnlocker`).
 * - `bundle.activate` verifies any passkey (`verifiedSigner`), recomputes every
 *   policy floor + `loophole`/`highImpact` against each gate's current policy
 *   inside `validatePrepareInTx`, binds `templateDigest` + `templateVersion`,
 *   reads activation members strictly from the stored signed template bytes,
 *   and commits all minted grants + C243 replacements + settlements atomically
 *   through `linearizeRelayFinish`.
 * - `bundle.remove` verifies any passkey (`verifiedSigner`), since it only
 *   narrows; it binds `templateDigest` + `templateVersion`.
 * - No ceremony here honors `skip_approval_done` / `auto_return`.
 */
import {
  type BundleActivateModel,
  BundleActivateSignedChange,
  BundleActivationId,
  type BundleActivationMember,
  type BundleTemplateMember,
  type BundleTemplateModel,
  BundleTemplateSignedChange,
  BundleProposalId,
  BundleRemovalId,
  type BundleRemoveModel,
  BundleRemoveSignedChange,
  bundleActivateView,
  bundleRemoveView,
  bundleTemplateView,
  canonicalJson,
  contextLine,
  diffBundleMembers,
  renderBounds,
  renderModelVersion,
  revealInvisible,
  type ContextLine,
} from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { recordEndorsed } from "../approvals/observed-values"
import { containedYeses, replacesLines } from "../approvals/replace"
import { alsoLetsThrough, settleWaiting, waitingLetThrough } from "../approvals/settle"
import { ApprovalSignals } from "../approvals/signals"
import { endApproved } from "../approvals/approvals"
import { Audit } from "../audit"
import {
  decodeFullScopeFor,
  revalidateActivationMember,
  validateTemplateMember,
} from "../bundles/floor"
import { evaluateReplacesForBundle, withdrawReplacedApprovalsInTx } from "../bundles/replaces"
import { GrantBundles } from "../bundles/store"
import { Ceremonies } from "../ceremonies"
import { sha256Hex } from "../device-proof"
import { FenceError, linearizeRelayFinish } from "../fence"
import { Gates, type AnyGate } from "../gate-registry"
import { signableChange } from "../signed-change"
import { readEffectivePolicy, readEffectivePolicyInTx } from "./approval"
import { ceremonyGone, Id128, VaultAssertion, vaultCall, vaultError } from "./http"
import { changeChallenge, checkedModel, recordApprovalSignature, requireAuthority, verifiedSigner } from "./verify"

const TemplateCeremony = Schema.fromJsonString(
  Schema.Struct({
    proposalId: BundleProposalId,
    name: Schema.String,
    version: Schema.Int,
    baseVersion: Schema.NullOr(Schema.Int),
    change: Schema.String,
    nonce: Schema.String,
    highImpact: Schema.Boolean,
    loosens: Schema.Boolean,
    members: Schema.Array(Schema.Unknown),
    allowedAgents: Schema.Array(Schema.String),
    description: Schema.NullOr(Schema.String),
    replacesApprovalIds: Schema.optionalKey(Schema.Array(Schema.String)),
    requiresEscalationConfirm: Schema.optionalKey(Schema.Boolean),
  }),
)

const ActivateCeremony = Schema.fromJsonString(
  Schema.Struct({
    activationId: BundleActivationId,
    templateName: Schema.String,
    templateVersion: Schema.Int,
    templateDigest: Schema.String,
    agentId: Schema.String,
    groupId: Schema.NullOr(Schema.String),
    change: Schema.String,
    nonce: Schema.String,
    highImpact: Schema.Boolean,
    replacesApprovalIds: Schema.optionalKey(Schema.Array(Schema.String)),
    requiresEscalationConfirm: Schema.optionalKey(Schema.Boolean),
    policySnapshots: Schema.Array(
      Schema.Struct({
        gate: Schema.String,
        version: Schema.NullOr(Schema.Int),
        policySha256: Schema.String,
      }),
    ),
  }),
)

/** A warning line for each member whose gate says it covers more than its scope names. */
const reachLines = (
  gates: ReadonlyArray<AnyGate>,
  agentId: string,
  members: ReadonlyArray<{ readonly gate: string; readonly scope: Readonly<Record<string, unknown>>; readonly limit: BundleTemplateMember["maxLimit"] }>,
): ReadonlyArray<ContextLine> =>
  members.flatMap((m) =>
    gates
      .filter((g) => g.id === m.gate)
      .flatMap((g) =>
        g.use((served) => {
          const scope = decodeFullScopeFor(served, m.scope, agentId, undefined, m.limit)
          const reach = Result.isSuccess(scope) ? served.pages.bundleReach?.(scope.success) : undefined
          return reach === undefined ? [] : [contextLine("Wide reach", revealInvisible(`A grant covers ${reach}.`), "warning")]
        }),
      ),
  )

const mapFenceError = (err: FenceError) =>
  vaultError(
    err.code === "stale_bundle" ||
      err.code === "template_stale" ||
      err.code === "policy_floor_failed" ||
      err.code === "policy_changed" ||
      err.code === "standing_deny" ||
      err.code === "already_allowed"
      ? err.code
      : err.status === 400
        ? "bad_request"
        : err.status === 401
          ? "unauthorized"
          : err.status === 403
            ? "assertion_refused"
            : err.status === 409
              ? "not_pending"
              : "passkeys_unavailable",
    err.message,
  )

const decodeTemplateMembers = (raw: ReadonlyArray<unknown>): ReadonlyArray<BundleTemplateMember> =>
  Schema.decodeUnknownSync(
    Schema.Array(BundleTemplateSignedChange.fields.members.value),
  )(raw)

const safeParseAssertion = (raw: string | null): Record<string, unknown> | null => {
  if (raw === null) return null
  try {
    const parsed: unknown = JSON.parse(raw)
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(parsed)) out[k] = v
    return out
  } catch {
    return null
  }
}

export const bundleTemplateBegin = vaultCall(
  Schema.Struct({ proposal_id: BundleProposalId }),
  ({ proposal_id }) =>
    Effect.gen(function* () {
      const bundles = yield* GrantBundles
      yield* bundles.expireOverdue
      const found = yield* bundles.findProposal(proposal_id)
      if (Option.isNone(found)) return yield* vaultError("not_found", "No such bundle template proposal.")
      const prop = found.value
      if (prop.status !== "pending") {
        return yield* vaultError("not_pending", `This bundle template proposal is already ${prop.status}.`)
      }
      const existing = yield* bundles.findActiveTemplate(prop.name)
      const currentVersion = Option.isSome(existing) ? existing.value.version : null
      if (currentVersion !== prop.baseVersion) {
        return yield* vaultError(
          "stale_bundle",
          `Bundle template ${prop.name} changed since this proposal was opened.`,
        )
      }
      const gates = yield* Gates
      const gateById = new Map(gates.map((g) => [g.id, g]))
      const validatedMembers: Array<BundleTemplateMember> = []
      for (const m of prop.members) {
        const g = gateById.get(m.gate)
        if (g === undefined) {
          return yield* vaultError("policy_floor_failed", `Gate ${m.gate} is not served by this gate process.`)
        }
        const checked = yield* validateTemplateMember({
          gate: g,
          scope: m.scope,
          defaultLimit: m.defaultLimit,
          maxLimit: m.maxLimit,
          agentId: prop.allowedAgents[0] ?? prop.agentId,
          allowSensitive: true, // checked at propose time; highImpact re-computed here
          phase: "sign",
        })
        if (Result.isFailure(checked)) {
          return yield* vaultError("policy_floor_failed", checked.failure.message)
        }
        validatedMembers.push({ ...checked.success, memberKey: m.memberKey })
      }
      const nextVersion = prop.baseVersion === null ? 1 : prop.baseVersion + 1
      const highImpact = validatedMembers.some((m) => m.highImpact)
      const baseRecord = Option.isSome(existing) ? existing.value : null
      const diff = diffBundleMembers(
        baseRecord === null ? null : baseRecord.members,
        validatedMembers,
        baseRecord === null ? null : baseRecord.allowedAgents,
        prop.allowedAgents,
      )
      const sortedReplacesIds = prop.replacesApprovalIds.length === 0 ? [] : [...prop.replacesApprovalIds].toSorted()
      const replacesDelta =
        sortedReplacesIds.length === 0
          ? null
          : yield* evaluateReplacesForBundle({
              replacesApprovalIds: sortedReplacesIds,
              bundleMembers: validatedMembers.map((m) => ({
                memberKey: m.memberKey,
                gate: m.gate,
                action: m.action,
                scope: m.scope,
                defaultLimit: m.defaultLimit,
                maxLimit: m.maxLimit,
                allowedAgents: prop.allowedAgents,
              })),
            }).pipe(Effect.mapError((err) => vaultError(err.code, err.message)))
      const { change: changeJson, nonce } = yield* signableChange((n) => ({
        kind: "bundle.template",
        name: prop.name,
        version: nextVersion,
        baseVersion: prop.baseVersion,
        proposalId: prop.id,
        description: prop.description,
        allowedAgents: prop.allowedAgents,
        members: validatedMembers,
        highImpact,
        ...(sortedReplacesIds.length === 0 ? {} : { replacesApprovalIds: sortedReplacesIds }),
        nonce: n,
      }))
      const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(BundleTemplateSignedChange))(changeJson)
      if (Result.isFailure(decoded)) {
        return yield* vaultError("bad_request", "Bundle template canonical change is invalid.")
      }
      const context: Array<ContextLine> = []
      if (prop.displayHint !== null) {
        context.push(contextLine("Session label (untrusted)", revealInvisible(prop.displayHint), "info"))
      }
      context.push(...reachLines(gates, prop.allowedAgents[0] ?? prop.agentId, validatedMembers.map((m) => ({ gate: m.gate, scope: m.scope, limit: m.maxLimit }))))
      if (baseRecord === null) {
        context.push(contextLine("New template", `Signs ${validatedMembers.length} member action(s) for ${prop.allowedAgents.join(", ")}.`, "info"))
      } else {
        context.push(
          contextLine(
            "Updates template",
            `v${baseRecord.version} → v${nextVersion}: ${diff.addedCount} added, ${diff.removedCount} removed, ${diff.changedCount} changed.`,
            diff.loosens ? "warning" : "info",
          ),
        )
      }
      if (highImpact) {
        context.push(contextLine("High impact", "Contains high-impact actions. Confirm before signing.", "danger"))
      }
      if (replacesDelta !== null) {
        const d = replacesDelta.scopeDelta
        if (d.showReplacesFraming) {
          context.push(contextLine("Replaces pending requests", `Replaces ${d.replacedCount} exact pending request(s).`, "info"))
        } else {
          if (d.widenedScope.length > 0) {
            context.push(contextLine("Widened scope", `${d.widenedScope.length} member(s) widen scope beyond original request(s).`, "danger"))
          }
          if (d.addedAction.length > 0) {
            context.push(contextLine("Added action", `${d.addedAction.length} new action(s) not in replaced request(s).`, "danger"))
          }
          if (d.uncoveredOriginal.length > 0) {
            context.push(contextLine("Uncovered request", `${d.uncoveredOriginal.length} request(s) stay pending (not covered).`, "warning"))
          }
        }
      }
      const model: BundleTemplateModel = {
        v: renderModelVersion,
        gate: null,
        ceremony: "bundle.template",
        signed: { change: changeJson, nonce },
        view: bundleTemplateView({
          members: validatedMembers,
          ...(sortedReplacesIds.length === 0 ? {} : { replacesApprovalIds: sortedReplacesIds }),
        }),
        context: context.slice(0, renderBounds.context),
        summary: {
          loosens: diff.loosens,
          high_impact: highImpact,
          added_count: diff.addedCount,
          removed_count: diff.removedCount,
          changed_count: diff.changedCount,
          ...(replacesDelta?.scopeDelta.requiresEscalationConfirm === true
            ? { requires_escalation_confirm: true }
            : {}),
        },
        base:
          baseRecord === null
            ? null
            : {
                version: baseRecord.version,
                change: baseRecord.change,
                assertion: safeParseAssertion(baseRecord.signature),
              },
      }
      yield* checkedModel(model)
      const ceremonyId = yield* (yield* Ceremonies).begin({
        kind: "bundle-template",
        schema: TemplateCeremony,
        data: {
          proposalId: prop.id,
          name: prop.name,
          version: nextVersion,
          baseVersion: prop.baseVersion,
          change: changeJson,
          nonce,
          highImpact,
          loosens: diff.loosens,
          members: validatedMembers,
          allowedAgents: [...prop.allowedAgents],
          description: prop.description,
          ...(sortedReplacesIds.length === 0
            ? {}
            : {
                replacesApprovalIds: sortedReplacesIds,
                requiresEscalationConfirm: replacesDelta?.scopeDelta.requiresEscalationConfirm ?? false,
              }),
        },
      })
      return { ceremony_id: ceremonyId, model }
    }),
)

/** Records endorsed observed values for every member of a signed bundle template. */
export const endorseBundleTemplateMembers = (input: {
  readonly gates: ReadonlyArray<AnyGate>
  readonly members: ReadonlyArray<BundleTemplateMember>
  readonly allowedAgents: ReadonlyArray<string>
  readonly at: number
}) =>
  Effect.forEach(
    input.members,
    (member) =>
      Effect.forEach(
        input.gates.filter((g) => g.id === member.gate),
        (g) =>
          g.use((served) => {
            const scope = decodeFullScopeFor(served, member.scope, input.allowedAgents[0] ?? "agent", undefined, member.defaultLimit)
            return Result.isFailure(scope) ? Effect.void : recordEndorsed(served, { at: input.at, scope: scope.success })
          }),
        { discard: true },
      ),
    { discard: true },
  )

/** Applies C243 replacement revocations and settles waiting requests for newly minted bundle grants. */
export const applyBundleActivationSideEffects = (input: {
  readonly gates: ReadonlyArray<AnyGate>
  readonly agentId: string
  readonly groupId: string | null
  readonly members: ReadonlyArray<BundleActivationMember>
  readonly grantIds: ReadonlyArray<string>
  readonly now: number
  readonly settledToWake: { readonly add: (id: string) => unknown }
}) =>
  Effect.gen(function* () {
    const gateById = new Map(input.gates.map((g) => [g.id, g]))
    const audit = yield* Audit
    for (const [idx, m] of input.members.filter((m) => m.disposition === "mint" && m.scope !== null).entries()) {
      const grantId = input.grantIds[idx]
      const g = gateById.get(m.gate)
      if (grantId === undefined || g === undefined || m.scope === null) continue
      yield* g.use((served) =>
        Effect.gen(function* () {
          const eff = yield* readEffectivePolicyInTx(served)
          const encoded = canonicalJson(m.scope)
          if (Result.isFailure(encoded)) return
          const scope = Schema.decodeUnknownOption(served.pages.grantScopeJson)(encoded.success)
          if (Option.isNone(scope)) return
          const grantObj = { id: grantId, scope: scope.value, createdAt: input.now, used: 0 }
          const contained = yield* containedYeses(served, {
            grant: grantObj,
            policy: eff.policy,
            approvalId: "",
            now: input.now,
          })
          const grantsStore = yield* served.grants
          for (const old of contained.grants) {
            if (old.grant.id === grantId) continue
            // Strictly same groupId (group grant never replaces machine grant or sibling group).
            if ((old.grant.scope.groupId ?? null) !== (input.groupId ?? null)) continue
            if (Option.isSome(yield* grantsStore.revoke(old.grant.id, input.now, "replaced"))) {
              yield* audit.record({
                kind: "grant.revoke",
                gate: served.module.id,
                agentId: input.agentId,
                grantId: old.grant.id,
                data: { reason: "replaced", replacedByGrantId: grantId },
              })
            }
          }
          for (const rec of contained.once) {
            if (rec.instanceId !== null && input.groupId !== null && !rec.instanceId.startsWith(input.groupId)) continue
            yield* endApproved(served, rec, "replaced", null)
          }
          const settled = yield* settleWaiting(served, {
            agentId: input.agentId,
            policy: eff.policy,
            grants: [grantObj],
            by: { _tag: "Grant", grantId },
          })
          for (const id of settled) input.settledToWake.add(id)
        }),
      )
    }
  })

export const bundleTemplateFinish = vaultCall(
  Schema.Struct({
    ceremony_id: Id128,
    confirm_loosening: Schema.Boolean,
    confirm_high_impact: Schema.Boolean,
    confirm_escalation: Schema.optionalKey(Schema.Boolean),
    assertion: VaultAssertion,
  }),
  (body) =>
    Effect.gen(function* () {
      const ceremony = yield* (yield* Ceremonies).take({
        id: body.ceremony_id,
        kind: "bundle-template",
        schema: TemplateCeremony,
      })
      if (Option.isNone(ceremony)) return yield* ceremonyGone
      const data = ceremony.value
      if ((data.baseVersion === null || data.loosens) && !body.confirm_loosening) {
        return yield* vaultError("loosening_unconfirmed", "Confirm that you reviewed this bundle template before signing.")
      }
      if (data.highImpact && !body.confirm_high_impact) {
        return yield* vaultError("high_impact_unconfirmed", "Confirm the high-impact member action(s) before signing.")
      }
      if (data.requiresEscalationConfirm === true && body.confirm_escalation !== true) {
        return yield* vaultError("escalation_unconfirmed", "Confirm the widened or added actions beyond the replaced request(s) before signing.")
      }
      const templateChallenge = changeChallenge(data.change)
      const signer = yield* requireAuthority(
        yield* verifiedSigner(body.assertion, templateChallenge),
        "bundle.template",
        undefined,
        "Signing a bundle template",
      )
      const signatureText = JSON.stringify(body.assertion)
      const templateDigest = sha256Hex(data.change)
      const members = decodeTemplateMembers(data.members)
      const now = yield* Clock.currentTimeMillis
      const bundles = yield* GrantBundles
      const gates = yield* Gates
      const sql = yield* SqlClient.SqlClient
      const withdrawnToWake = new Set<string>()
      const replacesApprovalIds = data.replacesApprovalIds ?? []

      const redoPayloadJson = Result.getOrThrow(
        canonicalJson({
          change: data.change,
          decided_at: now,
          name: data.name,
          nonce: data.nonce,
          proposal_id: data.proposalId,
          ...(replacesApprovalIds.length === 0 ? {} : { replaces_approval_ids: replacesApprovalIds }),
          signature: signatureText,
          signer: {
            alg: signer.alg,
            credential_id: signer.credentialId,
            kind: signer.kind,
            ...(signer.principalId === undefined ? {} : { principal_id: signer.principalId }),
            public_key: signer.publicKey,
            ...(signer.roles === undefined ? {} : { roles: signer.roles }),
          },
          template_digest: templateDigest,
          version: data.version,
        }),
      )

      const validatePrepareInTx = Effect.gen(function* () {
        const prop = yield* bundles.findProposal(data.proposalId)
        if (Option.isNone(prop) || prop.value.status !== "pending") {
          return yield* vaultErrorToFence("not_pending", "This bundle template proposal is no longer pending.")
        }
        const existing = yield* bundles.findActiveTemplate(data.name)
        const currentVersion = Option.isSome(existing) ? existing.value.version : null
        if (currentVersion !== data.baseVersion) {
          return yield* vaultErrorToFence(
            "stale_bundle",
            `Bundle template ${data.name} changed since this proposal was opened.`,
          )
        }
        if (
          data.baseVersion !== null &&
          (yield* bundles.hasActiveReservationForTemplateVersion({
            name: data.name,
            version: data.baseVersion,
            kind: "any",
          }))
        ) {
          return yield* vaultErrorToFence(
            "not_pending",
            `Bundle template ${data.name} v${data.baseVersion} is waiting for another passkey commit to finish.`,
          )
        }
        if (replacesApprovalIds.length > 0) {
          yield* evaluateReplacesForBundle({
            replacesApprovalIds,
            bundleMembers: members.map((m) => ({
              memberKey: m.memberKey,
              gate: m.gate,
              action: m.action,
              scope: m.scope,
              defaultLimit: m.defaultLimit,
              maxLimit: m.maxLimit,
              allowedAgents: data.allowedAgents,
            })),
            now,
          }).pipe(Effect.mapError((err) => vaultErrorToFence(err.code, err.message)))
        }
      })

      const applyEffect = bundles
        .commitSignedTemplate({
          proposalId: data.proposalId,
          name: data.name,
          version: data.version,
          baseVersion: data.baseVersion,
          templateDigest,
          description: data.description,
          allowedAgents: data.allowedAgents,
          members,
          highImpact: data.highImpact,
          changeJson: data.change,
          signer,
          nonce: data.nonce,
          signature: signatureText,
          now,
        })
        .pipe(
          Effect.andThen(
            replacesApprovalIds.length === 0
              ? Effect.void
              : evaluateReplacesForBundle({
                  replacesApprovalIds,
                  bundleMembers: members.map((m) => ({
                    memberKey: m.memberKey,
                    gate: m.gate,
                    action: m.action,
                    scope: m.scope,
                    defaultLimit: m.defaultLimit,
                    maxLimit: m.maxLimit,
                    allowedAgents: data.allowedAgents,
                  })),
                  now,
                }).pipe(
                  Effect.flatMap(({ scopeDelta }) =>
                    withdrawReplacedApprovalsInTx({
                      replacesApprovalIds,
                      scopeDelta,
                      replacedBy: data.proposalId,
                      now,
                      deferWakes: withdrawnToWake,
                    }),
                  ),
                ),
          ),
          // The template the person signed endorses the values its members name.
          Effect.andThen(
            endorseBundleTemplateMembers({
              gates,
              members,
              allowedAgents: data.allowedAgents,
              at: now,
            }),
          ),
          Effect.andThen(
            recordApprovalSignature({
              targetKind: "bundle_template",
              targetId: `${data.name}:v${data.version}`,
              signer,
              challenge: templateChallenge,
              signatureJson: signatureText,
              signedAt: now,
            }).pipe(Effect.orDie),
          ),
          sql.withTransaction,
          Effect.catchTag("SqlError", Effect.die),
          Effect.map(() => ({
            ok: true as const,
            name: data.name,
            version: data.version,
            template_digest: templateDigest,
          })),
          Effect.catchTag("BundleConflict", (err) =>
            Effect.fail(
              vaultError(err.code === "stale_bundle" ? "stale_bundle" : "not_pending", err.message),
            ),
          ),
          Effect.catchTag("ReplacementError", (err) =>
            Effect.fail(vaultError(err.code, err.message)),
          ),
        )

      const result = yield* linearizeRelayFinish({
        relayName: "bundle_template.finish",
        ceremonyId: body.ceremony_id,
        targetScope: `bundle_template:${data.name}`,
        signerCredentialId: signer.credentialId,
        payloadJson: redoPayloadJson,
        payloadSha256: sha256Hex(redoPayloadJson),
        ...(replacesApprovalIds.length === 0 ? {} : { reservedApprovalIds: replacesApprovalIds }),
        validatePrepareInTx,
        applyEffect,
        serializeResult: JSON.stringify,
        deserializeResult: (raw) =>
          Schema.decodeUnknownSync(
            Schema.Struct({
              ok: Schema.Literal(true),
              name: Schema.String,
              version: Schema.Int,
              template_digest: Schema.String,
            }),
          )(JSON.parse(raw)),
        mapFenceError,
      })
      const signals = yield* ApprovalSignals
      yield* signals.wake(data.proposalId)
      if (withdrawnToWake.size > 0) {
        yield* Effect.forEach(withdrawnToWake, signals.wake, { discard: true })
      }
      return result
    }),
)

/** Re-evaluates all members of a signed template against live gate policies. */
type EvaluateActivationFailure = {
  readonly code: "template_stale" | "policy_floor_failed" | "standing_deny" | "already_allowed"
  readonly message: string
}

type EvaluateActivationSuccess = {
  readonly members: ReadonlyArray<BundleActivationMember>
  readonly policySnapshots: ReadonlyArray<{ readonly gate: string; readonly version: number | null; readonly policySha256: string }>
}

const evaluateActivationMembers = (input: {
  readonly gates: ReadonlyArray<AnyGate>
  readonly templateMembers: ReadonlyArray<BundleTemplateMember>
  readonly requestedLimits: ReadonlyMap<string, { readonly minutes: number; readonly uses: number }>
  readonly agentId: string
  readonly groupId: string | undefined
  readonly now: number
  readonly inTx: boolean
  /** The scopes of the signed activation this checks again, by member key. */
  readonly signedScopes?: ReadonlyMap<string, Readonly<Record<string, unknown>>>
}): Effect.Effect<Result.Result<EvaluateActivationSuccess, EvaluateActivationFailure>, never, import("../gate-registry").GateServices> =>
  Effect.gen(function* () {
    const gateById = new Map(input.gates.map((g) => [g.id, g]))
    const resolved: Array<BundleActivationMember> = []
    const policyMap = new Map<string, { readonly version: number | null; readonly policySha256: string }>()
    for (const member of input.templateMembers) {
      const g = gateById.get(member.gate)
      if (g === undefined) {
        return Result.fail<EvaluateActivationFailure>({
          code: "policy_floor_failed",
          message: `Gate ${member.gate} is not served by this gate process.`,
        })
      }
      const limit = input.requestedLimits.get(member.memberKey) ?? member.defaultLimit
      const checked = yield* g.use((served) =>
        Effect.gen(function* () {
          const eff = input.inTx ? yield* readEffectivePolicyInTx(served) : yield* readEffectivePolicy(served)
          policyMap.set(served.module.id, { version: eff.version, policySha256: eff.policySha256 })
          return yield* revalidateActivationMember(served, {
            member,
            policy: eff.policy,
            agentId: input.agentId,
            groupId: input.groupId,
            limit,
            now: input.now,
            signedScope: input.signedScopes === undefined ? undefined : (input.signedScopes.get(member.memberKey) ?? null),
          })
        }),
      )
      if (Result.isFailure(checked)) {
        return Result.fail<EvaluateActivationFailure>({
          code: checked.failure.code,
          message: checked.failure.violation.message,
        })
      }
      resolved.push(checked.success)
    }
    if (!resolved.some((m) => m.disposition === "mint")) {
      return Result.fail<EvaluateActivationFailure>({
        code: "already_allowed",
        message: "Every member of this bundle is already allowed by standing policy; nothing to grant.",
      })
    }
    const snapshots = [...policyMap.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([gate, snap]) => ({ gate, version: snap.version, policySha256: snap.policySha256 }))
    return Result.succeed<EvaluateActivationSuccess>({ members: resolved, policySnapshots: snapshots })
  })

export const bundleActivateBegin = vaultCall(
  Schema.Struct({ activation_id: BundleActivationId }),
  ({ activation_id }) =>
    Effect.gen(function* () {
      const bundles = yield* GrantBundles
      yield* bundles.expireOverdue
      const found = yield* bundles.findActivation(activation_id)
      if (Option.isNone(found)) return yield* vaultError("not_found", "No such bundle activation request.")
      const act = found.value
      if (act.status !== "pending") {
        return yield* vaultError("not_pending", `This bundle activation request is already ${act.status}.`)
      }
      // Always read template members strictly from the stored signed template bytes.
      const tmplOpt = yield* bundles.findActiveTemplate(act.templateName)
      if (
        Option.isNone(tmplOpt) ||
        tmplOpt.value.version !== act.templateVersion ||
        tmplOpt.value.templateDigest !== act.templateDigest
      ) {
        return yield* vaultError(
          "template_stale",
          `Bundle template ${act.templateName} v${act.templateVersion} was removed or replaced.`,
        )
      }
      const tmpl = tmplOpt.value
      if (!tmpl.allowedAgents.includes(act.agentId.toLowerCase())) {
        return yield* vaultError("policy_floor_failed", `${act.agentId} is not allowed to activate ${tmpl.name}.`)
      }
      const requestedLimits = new Map(act.members.map((m) => [m.memberKey, m.limit]))
      const now = yield* Clock.currentTimeMillis
      const gates = yield* Gates
      const evaluated = yield* evaluateActivationMembers({
        gates,
        templateMembers: tmpl.members,
        requestedLimits,
        agentId: act.agentId,
        groupId: act.groupId ?? undefined,
        now,
        inTx: false,
      })
      if (Result.isFailure(evaluated)) {
        return yield* vaultError(evaluated.failure.code, evaluated.failure.message)
      }
      const { members, policySnapshots } = evaluated.success
      const highImpact = members.some((m) => m.highImpact)
      const sortedReplacesIds = act.replacesApprovalIds.length === 0 ? [] : [...act.replacesApprovalIds].toSorted()
      const { change: changeJson, nonce } = yield* signableChange((n) => ({
        kind: "bundle.activate",
        version: 1,
        activationId: act.id,
        templateName: tmpl.name,
        templateVersion: tmpl.version,
        templateDigest: tmpl.templateDigest,
        agentId: act.agentId,
        groupId: act.groupId,
        description: tmpl.description,
        members,
        highImpact,
        ...(sortedReplacesIds.length === 0 ? {} : { replacesApprovalIds: sortedReplacesIds }),
        nonce: n,
      }))
      const decoded = Schema.decodeUnknownResult(Schema.fromJsonString(BundleActivateSignedChange))(changeJson)
      if (Result.isFailure(decoded)) {
        return yield* vaultError("bad_request", "Bundle activation canonical change is invalid.")
      }
      // Build unsigned context (Replaces, Also lets through, displayHint).
      const context: Array<ContextLine> = []
      if (act.displayHint !== null) {
        context.push(contextLine("Session label (untrusted)", revealInvisible(act.displayHint), "info"))
      }
      context.push(...reachLines(gates, act.agentId, members.flatMap((m) => (m.disposition === "mint" && m.scope !== null ? [{ gate: m.gate, scope: m.scope, limit: m.limit }] : []))))
      const replacesDelta =
        sortedReplacesIds.length === 0
          ? null
          : yield* evaluateReplacesForBundle({
              replacesApprovalIds: sortedReplacesIds,
              bundleMembers: members
                .filter((m) => m.disposition === "mint" && m.scope !== null)
                .map((m) => ({
                  memberKey: m.memberKey,
                  gate: m.gate,
                  action: m.action,
                  scope: m.scope ?? {},
                  limit: m.limit,
                  audience: act.groupId === null ? "machine" : "group",
                  groupId: act.groupId,
                })),
            }).pipe(Effect.mapError((err) => vaultError(err.code, err.message)))
      if (replacesDelta !== null) {
        const d = replacesDelta.scopeDelta
        if (d.showReplacesFraming) {
          context.push(contextLine("Replaces pending requests", `Replaces ${d.replacedCount} exact pending request(s).`, "info"))
        } else {
          if (d.widenedScope.length > 0) {
            context.push(contextLine("Widened scope", `${d.widenedScope.length} member(s) widen scope beyond original request(s).`, "danger"))
          }
          if (d.addedAction.length > 0) {
            context.push(contextLine("Added action", `${d.addedAction.length} new action(s) not in replaced request(s).`, "danger"))
          }
          if (d.uncoveredOriginal.length > 0) {
            context.push(contextLine("Uncovered request", `${d.uncoveredOriginal.length} request(s) stay pending (not covered).`, "warning"))
          }
        }
      }
      const gateById = new Map(gates.map((g) => [g.id, g]))
      for (const m of members) {
        if (m.disposition !== "mint" || m.scope === null || context.length >= renderBounds.context) continue
        const g = gateById.get(m.gate)
        if (g === undefined) continue
        const lines = yield* g.use((served) =>
          Effect.gen(function* () {
            const eff = yield* readEffectivePolicy(served)
            const emptyLines: ReadonlyArray<ContextLine> = []
            const encoded = canonicalJson(m.scope)
            if (Result.isFailure(encoded)) return emptyLines
            const scope = Schema.decodeUnknownOption(served.pages.grantScopeJson)(encoded.success)
            if (Option.isNone(scope)) return emptyLines
            const synthetic = { id: "bundle-preview", scope: scope.value, createdAt: now, used: 0 }
            const waiting = yield* waitingLetThrough(served, { agentId: act.agentId, policy: eff.policy, grants: [synthetic] })
            const also = alsoLetsThrough(served, waiting, renderBounds.context - context.length)
            const contained = yield* containedYeses(served, { grant: synthetic, policy: eff.policy, approvalId: "", now })
            const replaces = replacesLines(served, contained, renderBounds.context - context.length - also.length)
            return [...also, ...replaces]
          }),
        )
        context.push(...lines)
      }
      const model: BundleActivateModel = {
        v: renderModelVersion,
        gate: null,
        ceremony: "bundle.activate",
        signed: { change: changeJson, nonce },
        view: bundleActivateView({
          groupId: act.groupId,
          members,
          ...(sortedReplacesIds.length === 0 ? {} : { replacesApprovalIds: sortedReplacesIds }),
        }),
        context: context.slice(0, renderBounds.context),
        high_impact: highImpact,
        ...(replacesDelta?.scopeDelta.requiresEscalationConfirm === true
          ? { requires_escalation_confirm: true }
          : {}),
      }
      yield* checkedModel(model)
      const ceremonyId = yield* (yield* Ceremonies).begin({
        kind: "bundle-activate",
        schema: ActivateCeremony,
        data: {
          activationId: act.id,
          templateName: tmpl.name,
          templateVersion: tmpl.version,
          templateDigest: tmpl.templateDigest,
          agentId: act.agentId,
          groupId: act.groupId,
          change: changeJson,
          nonce,
          highImpact,
          policySnapshots,
          ...(sortedReplacesIds.length === 0
            ? {}
            : {
                replacesApprovalIds: sortedReplacesIds,
                requiresEscalationConfirm: replacesDelta?.scopeDelta.requiresEscalationConfirm ?? false,
              }),
        },
      })
      return { ceremony_id: ceremonyId, model }
    }),
)

export const bundleActivateFinish = vaultCall(
  Schema.Struct({
    ceremony_id: Id128,
    confirm_high_impact: Schema.Boolean,
    confirm_escalation: Schema.optionalKey(Schema.Boolean),
    assertion: VaultAssertion,
  }),
  (body) =>
    Effect.gen(function* () {
      const ceremony = yield* (yield* Ceremonies).take({
        id: body.ceremony_id,
        kind: "bundle-activate",
        schema: ActivateCeremony,
      })
      if (Option.isNone(ceremony)) return yield* ceremonyGone
      const data = ceremony.value
      if (data.highImpact && !body.confirm_high_impact) {
        return yield* vaultError("high_impact_unconfirmed", "Confirm the high-impact member action(s) before activating.")
      }
      if (data.requiresEscalationConfirm === true && body.confirm_escalation !== true) {
        return yield* vaultError("escalation_unconfirmed", "Confirm the widened or added actions beyond the replaced request(s) before activating.")
      }
      const activateChallenge = changeChallenge(data.change)
      const signer = yield* requireAuthority(
        yield* verifiedSigner(body.assertion, activateChallenge),
        "bundle.activate",
        undefined,
        "Activating a bundle",
      )
      const signatureText = JSON.stringify(body.assertion)
      const decodedChange = Schema.decodeUnknownResult(Schema.fromJsonString(BundleActivateSignedChange))(data.change)
      if (Result.isFailure(decodedChange)) {
        return yield* vaultError("bad_request", "The signed bundle activation payload is invalid.")
      }
      const signedChange = decodedChange.success
      const now = yield* Clock.currentTimeMillis
      const bundles = yield* GrantBundles
      const gates = yield* Gates
      const settledToWake = new Set<string>()
      const replacesApprovalIds = data.replacesApprovalIds ?? []

      const redoPayloadJson = Result.getOrThrow(
        canonicalJson({
          activation_id: data.activationId,
          change: data.change,
          decided_at: now,
          nonce: data.nonce,
          policy_snapshots: data.policySnapshots,
          ...(replacesApprovalIds.length === 0 ? {} : { replaces_approval_ids: replacesApprovalIds }),
          signature: signatureText,
          signer: {
            alg: signer.alg,
            credential_id: signer.credentialId,
            kind: signer.kind,
            ...(signer.principalId === undefined ? {} : { principal_id: signer.principalId }),
            public_key: signer.publicKey,
            ...(signer.roles === undefined ? {} : { roles: signer.roles }),
          },
          template_digest: data.templateDigest,
          template_name: data.templateName,
          template_version: data.templateVersion,
        }),
      )

      const validatePrepareInTx = Effect.gen(function* () {
        const actOpt = yield* bundles.findActivation(data.activationId)
        if (Option.isNone(actOpt) || actOpt.value.status !== "pending") {
          return yield* vaultErrorToFence("not_pending", "This bundle activation request is no longer pending.")
        }
        if (
          (yield* bundles.hasActivePendingCommit(`bundle_template:${data.templateName}`)) ||
          (yield* bundles.hasActiveReservationForTemplateVersion({
            name: data.templateName,
            version: data.templateVersion,
            kind: "removal",
          }))
        ) {
          return yield* vaultErrorToFence(
            "not_pending",
            `Bundle template ${data.templateName} v${data.templateVersion} is waiting for another passkey commit to finish.`,
          )
        }
        const tmplOpt = yield* bundles.findActiveTemplate(data.templateName)
        if (
          Option.isNone(tmplOpt) ||
          tmplOpt.value.version !== data.templateVersion ||
          tmplOpt.value.templateDigest !== data.templateDigest
        ) {
          return yield* vaultErrorToFence("template_stale", "The signed bundle template changed or was removed before commit.")
        }
        const tmpl = tmplOpt.value
        const reqLimits = new Map(signedChange.members.map((m) => [m.memberKey, m.limit]))
        const rechecked = yield* evaluateActivationMembers({
          gates,
          templateMembers: tmpl.members,
          requestedLimits: reqLimits,
          agentId: data.agentId,
          groupId: data.groupId ?? undefined,
          now,
          inTx: true,
          signedScopes: new Map(signedChange.members.flatMap((m) => (m.scope === null ? [] : [[m.memberKey, m.scope]]))),
        })
        if (Result.isFailure(rechecked)) {
          return yield* vaultErrorToFence(rechecked.failure.code, rechecked.failure.message)
        }
        for (const snap of data.policySnapshots) {
          const live = rechecked.success.policySnapshots.find((s) => s.gate === snap.gate)
          if (live === undefined || live.version !== snap.version || live.policySha256 !== snap.policySha256) {
            return yield* vaultErrorToFence("policy_changed", `Gate ${snap.gate} policy changed before activation committed. Open the activation again.`)
          }
        }
        if (replacesApprovalIds.length > 0) {
          yield* evaluateReplacesForBundle({
            replacesApprovalIds,
            bundleMembers: signedChange.members
              .filter((m) => m.disposition === "mint" && m.scope !== null)
              .map((m) => ({
                memberKey: m.memberKey,
                gate: m.gate,
                action: m.action,
                scope: m.scope ?? {},
                limit: m.limit,
                audience: data.groupId === null ? "machine" : "group",
                groupId: data.groupId,
              })),
            now,
          }).pipe(Effect.mapError((err) => vaultErrorToFence(err.code, err.message)))
        }
      })

      const applyEffect = Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient
        const grantIds = yield* bundles
          .commitActivation({
            activationId: data.activationId,
            members: signedChange.members,
            signer,
            nonce: data.nonce,
            signature: signatureText,
            now,
          })
          .pipe(
            Effect.tap(() =>
              recordApprovalSignature({
                targetKind: "bundle_activate",
                targetId: data.activationId,
                signer,
                challenge: activateChallenge,
                signatureJson: signatureText,
                signedAt: now,
              }).pipe(Effect.orDie),
            ),
            sql.withTransaction,
            Effect.catchTag("SqlError", Effect.die),
            Effect.catchTag("BundleConflict", (err) =>
              Effect.fail(
                vaultError(
                  err.code === "not_pending"
                    ? "not_pending"
                    : err.code === "template_stale"
                      ? "template_stale"
                      : "policy_floor_failed",
                  err.message,
                ),
              ),
            ),
          )
        if (replacesApprovalIds.length > 0) {
          const evaluatedReplaces = yield* evaluateReplacesForBundle({
            replacesApprovalIds,
            bundleMembers: signedChange.members
              .filter((m) => m.disposition === "mint" && m.scope !== null)
              .map((m) => ({
                memberKey: m.memberKey,
                gate: m.gate,
                action: m.action,
                scope: m.scope ?? {},
                limit: m.limit,
                audience: data.groupId === null ? "machine" : "group",
                groupId: data.groupId,
              })),
            now,
          }).pipe(Effect.mapError((err) => vaultError(err.code, err.message)))
          yield* withdrawReplacedApprovalsInTx({
            replacesApprovalIds,
            scopeDelta: evaluatedReplaces.scopeDelta,
            replacedBy: data.activationId,
            now,
            deferWakes: settledToWake,
          }).pipe(Effect.mapError((err) => vaultError(err.code, err.message)))
        }
        yield* applyBundleActivationSideEffects({
          gates,
          agentId: data.agentId,
          groupId: data.groupId,
          members: signedChange.members,
          grantIds,
          now,
          settledToWake,
        })
        const alreadyAllowedCount = signedChange.members.filter((m) => m.disposition === "already_allowed").length
        return {
          ok: true as const,
          activation_id: data.activationId,
          grant_ids: grantIds,
          already_allowed_count: alreadyAllowedCount,
        }
      }).pipe((yield* SqlClient.SqlClient).withTransaction, Effect.catchTag("SqlError", Effect.die))

      const result = yield* linearizeRelayFinish({
        relayName: "bundle_activate.finish",
        ceremonyId: body.ceremony_id,
        targetScope: `bundle_activate:${data.activationId}`,
        signerCredentialId: signer.credentialId,
        payloadJson: redoPayloadJson,
        payloadSha256: sha256Hex(redoPayloadJson),
        ...(replacesApprovalIds.length === 0 ? {} : { reservedApprovalIds: replacesApprovalIds }),
        validatePrepareInTx,
        applyEffect,
        serializeResult: JSON.stringify,
        deserializeResult: (raw) =>
          Schema.decodeUnknownSync(
            Schema.Struct({
              ok: Schema.Literal(true),
              activation_id: BundleActivationId,
              grant_ids: Schema.Array(Schema.String),
              already_allowed_count: Schema.Int,
            }),
          )(JSON.parse(raw)),
        mapFenceError,
      })

      const signals = yield* ApprovalSignals
      yield* signals.wake(data.activationId)
      if (settledToWake.size > 0) {
        yield* Effect.forEach(settledToWake, signals.wake, { discard: true })
      }
      return result
    }),
)

const RemoveCeremony = Schema.fromJsonString(
  Schema.Struct({
    removalId: BundleRemovalId,
    templateName: Schema.String,
    templateVersion: Schema.Int,
    templateDigest: Schema.String,
    change: Schema.String,
    nonce: Schema.String,
  }),
)

const staleRemoval = (name: string, version: number) => `Bundle template ${name} v${version} was removed or replaced.`

export const bundleRemoveBegin = vaultCall(Schema.Struct({ removal_id: BundleRemovalId }), ({ removal_id }) =>
  Effect.gen(function* () {
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const found = yield* bundles.findRemoval(removal_id)
    if (Option.isNone(found)) return yield* vaultError("not_found", "No such request to remove a bundle template.")
    const removal = found.value
    if (removal.status !== "pending") {
      return yield* vaultError("not_pending", `This request to remove a bundle template is already ${removal.status}.`)
    }
    const template = yield* bundles.findActiveTemplate(removal.templateName)
    if (
      Option.isNone(template) ||
      template.value.version !== removal.templateVersion ||
      template.value.templateDigest !== removal.templateDigest
    ) {
      return yield* vaultError("template_stale", staleRemoval(removal.templateName, removal.templateVersion))
    }
    const { change, nonce } = yield* signableChange((n) => ({
      kind: "bundle.remove",
      version: 1,
      removalId: removal.id,
      templateName: removal.templateName,
      templateVersion: removal.templateVersion,
      templateDigest: removal.templateDigest,
      agentId: removal.agentId,
      reason: removal.reason,
      nonce: n,
    }))
    if (Result.isFailure(Schema.decodeUnknownResult(Schema.fromJsonString(BundleRemoveSignedChange))(change))) {
      return yield* vaultError("bad_request", "Bundle removal canonical change is invalid.")
    }
    const now = yield* Clock.currentTimeMillis
    const activeCount = yield* bundles.countActiveActivationsForTemplate(removal.templateName, removal.templateVersion, now)
    const machines = template.value.allowedAgents
    // Six names of 64 characters fit one context line whole.
    const machineLines = Array.from({ length: Math.ceil(machines.length / 6) }, (_, i) =>
      contextLine("Machines that lose it", machines.slice(i * 6, i * 6 + 6).join(", "), "warning"),
    )
    const context: Array<ContextLine> = [
      ...(activeCount === 0
        ? []
        : [contextLine("Ends now", `${activeCount} active ${activeCount === 1 ? "bundle" : "bundles"}, with every grant left in ${activeCount === 1 ? "it" : "them"}.`, "danger")]),
      ...machineLines,
      contextLine("Template", `${template.value.members.length} member ${template.value.members.length === 1 ? "action" : "actions"}`, "info"),
      ...(removal.displayHint === null ? [] : [contextLine("Session label (untrusted)", revealInvisible(removal.displayHint), "info")]),
    ]
    const model: BundleRemoveModel = {
      v: renderModelVersion,
      gate: null,
      ceremony: "bundle.remove",
      signed: { change, nonce },
      view: bundleRemoveView(),
      context,
    }
    yield* checkedModel(model)
    const ceremonyId = yield* (yield* Ceremonies).begin({
      kind: "bundle-remove",
      schema: RemoveCeremony,
      data: {
        removalId: removal.id,
        templateName: removal.templateName,
        templateVersion: removal.templateVersion,
        templateDigest: removal.templateDigest,
        change,
        nonce,
      },
    })
    return { ceremony_id: ceremonyId, model }
  }),
)

export const bundleRemoveFinish = vaultCall(Schema.Struct({ ceremony_id: Id128, assertion: VaultAssertion }), (body) =>
  Effect.gen(function* () {
    const ceremony = yield* (yield* Ceremonies).take({ id: body.ceremony_id, kind: "bundle-remove", schema: RemoveCeremony })
    if (Option.isNone(ceremony)) return yield* ceremonyGone
    const data = ceremony.value
    const removeChallenge = changeChallenge(data.change)
    const signer = yield* requireAuthority(
      yield* verifiedSigner(body.assertion, removeChallenge),
      "bundle.activate",
      undefined,
      "Removing a bundle template",
    )
    const signature = JSON.stringify(body.assertion)
    const now = yield* Clock.currentTimeMillis
    const bundles = yield* GrantBundles
    const sql = yield* SqlClient.SqlClient
    const payloadJson = Result.getOrThrow(
      canonicalJson({
        change: data.change,
        nonce: data.nonce,
        removal_id: data.removalId,
        signature,
        signer: {
          alg: signer.alg,
          credential_id: signer.credentialId,
          kind: signer.kind,
          ...(signer.principalId === undefined ? {} : { principal_id: signer.principalId }),
          public_key: signer.publicKey,
          ...(signer.roles === undefined ? {} : { roles: signer.roles }),
        },
      }),
    )
    const Reply = Schema.Struct({ ok: Schema.Literal(true), name: Schema.String, version: Schema.Int, ended: Schema.Int })
    return yield* linearizeRelayFinish({
      relayName: "bundle_remove.finish",
      ceremonyId: body.ceremony_id,
      targetScope: `bundle_remove:${data.removalId}`,
      signerCredentialId: signer.credentialId,
      payloadJson,
      payloadSha256: sha256Hex(payloadJson),
      validatePrepareInTx: Effect.gen(function* () {
        if (
          (yield* bundles.hasActivePendingCommit(`bundle_template:${data.templateName}`)) ||
          (yield* bundles.hasActiveReservationForTemplateVersion({
            name: data.templateName,
            version: data.templateVersion,
            kind: "activation",
          }))
        ) {
          return yield* vaultErrorToFence(
            "not_pending",
            `Bundle template ${data.templateName} v${data.templateVersion} is waiting for another passkey commit to finish.`,
          )
        }
        const template = yield* bundles.findActiveTemplate(data.templateName)
        if (
          Option.isNone(template) ||
          template.value.version !== data.templateVersion ||
          template.value.templateDigest !== data.templateDigest
        ) {
          return yield* vaultErrorToFence("template_stale", staleRemoval(data.templateName, data.templateVersion))
        }
        const removal = yield* bundles.findRemoval(data.removalId)
        if (Option.isNone(removal) || removal.value.status !== "pending") {
          return yield* vaultErrorToFence("not_pending", "This request to remove a bundle template is no longer pending.")
        }
      }),
      applyEffect: bundles.commitRemoval({ removalId: data.removalId, signer, nonce: data.nonce, signature, now }).pipe(
        Effect.tap(() =>
          recordApprovalSignature({
            targetKind: "bundle_remove",
            targetId: data.removalId,
            signer,
            challenge: removeChallenge,
            signatureJson: signature,
            signedAt: now,
          }).pipe(Effect.orDie),
        ),
        sql.withTransaction,
        Effect.catchTag("SqlError", Effect.die),
        Effect.catchTag("BundleConflict", (err) =>
          Effect.fail(vaultError(err.code === "template_stale" ? "template_stale" : "not_pending", err.message)),
        ),
        Effect.map((res) => ({ ok: true as const, name: data.templateName, version: data.templateVersion, ended: res.endedActivations })),
      ),
      serializeResult: JSON.stringify,
      deserializeResult: (raw) => Schema.decodeUnknownSync(Reply)(JSON.parse(raw)),
      mapFenceError,
    })
  }),
)

const vaultErrorToFence = (code: string, message: string): FenceError =>
  new FenceError({ status: 409, code, message })
