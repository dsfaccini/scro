/**
 * UI-origin session-authenticated API handlers for grant bundles
 * (`docs/design/grant-bundles.md` §9):
 *
 * - `GET /api/bundles/templates` — read-only active templates with active counts
 * - `POST /api/bundles/templates/remove` — session-only fail-closed removal
 * - `POST /api/bundles/revoke` — session-only one-click End of active bundle
 * - `POST /api/bundles/proposals/reject` — reject a pending template proposal
 * - `POST /api/bundles/activations/deny` — deny a pending activation request
 * - `POST /api/bundles/removals/reject` — keep a template an agent asks to remove
 */
import {
  type BundleFloorViolation,
  type BundleTemplateMember,
  BundleActivationId,
  BundleDescription,
  BundleName,
  BundleProposalId,
  BundleRemovalId,
  canonicalizeBundleMembers,
  maxBundleMembers,
  maxPendingBundleProposalsPerAgent,
  normalizeAllowedAgents,
} from "@scro/core"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { checkTemplateChangeSize, validateTemplateMember } from "./floor"
import { GrantBundles, uiProposalInstanceId } from "./store"
import { ApprovalSignals } from "../approvals/signals"
import { WebConfig } from "../config"
import { everyGate, Gates, type AnyGate } from "../gate-registry"
import { ApiError, respond } from "../http"
import { protectedRead, readAuthenticatedJson } from "../sessions"

const RemoveTemplateRequest = Schema.Struct({
  name: BundleName,
  version: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
})

const RevokeBundleRequest = Schema.Struct({
  activationId: BundleActivationId,
})

const RejectProposalRequest = Schema.Struct({
  proposalId: BundleProposalId,
})

const RejectRemovalRequest = Schema.Struct({
  removalId: BundleRemovalId,
})

const UiBundleDescription = BundleDescription.check(
  Schema.isPattern(/^[^\s\p{Cc}](?:[^\p{Cc}\u2028\u2029]*[^\s\p{Cc}])?$/u, {
    message: "description must be 1 to 200 characters with no control characters or outer whitespace",
  }),
)

const CreateProposalFromGrantsRequest = Schema.Struct({
  name: BundleName,
  grantIds: Schema.Array(Schema.String).check(Schema.isMinLength(1), Schema.isMaxLength(maxBundleMembers)),
  description: Schema.optionalKey(UiBundleDescription),
})

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)

const toPlainRecord = (v: unknown): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  if (!isRecord(v)) return out
  for (const [k, val] of Object.entries(v)) out[k] = val
  return out
}

const floorResponse = (status: number, message: string, violations: ReadonlyArray<BundleFloorViolation>) =>
  Response.json({ error: message, violations }, { status })

/**
 * `POST /api/bundles/proposals`: creates a pending bundle template proposal
 * from one or more live grants selected on the Allowed view, validating every
 * member against each gate's real policy floor and bundle invariants.
 */
export const createBundleProposalFromGrants = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(CreateProposalFromGrantsRequest, request)
      const bundles = yield* GrantBundles
      yield* bundles.expireOverdue
      const pendingUi = yield* bundles.countPendingUiProposals
      if (pendingUi >= maxPendingBundleProposalsPerAgent) {
        return yield* new ApiError({
          status: 429,
          message: `You already have ${maxPendingBundleProposalsPerAgent} pending bundle proposals. Sign or reject one before creating another.`,
        })
      }
      const existing = yield* bundles.findActiveTemplate(body.name)
      if (Option.isSome(existing)) {
        return yield* new ApiError({
          status: 409,
          message: `Bundle template "${body.name}" already exists (v${existing.value.version}). Pick a different name.`,
        })
      }
      const now = yield* Clock.currentTimeMillis
      const uniqueIds = [...new Set(body.grantIds.map((id) => id.trim()).filter((id) => id !== ""))]
      if (uniqueIds.length === 0) {
        return yield* new ApiError({ status: 400, message: "Select at least one active grant." })
      }
      const wantedIds = new Set(uniqueIds)
      const foundById = new Map<
        string,
        {
          readonly gateId: string
          readonly agentId: string
          readonly scope: Record<string, unknown>
          readonly minutes: number
          readonly uses: number
          readonly bundled: boolean
        }
      >()
      yield* everyGate((gate) =>
        Effect.gen(function* () {
          const rows = yield* (yield* gate.grants).live(now)
          for (const row of rows) {
            if (!wantedIds.has(row.grant.id)) continue
            foundById.set(row.grant.id, {
              gateId: gate.module.id,
              agentId: row.grant.scope.agentId.toLowerCase(),
              scope: toPlainRecord(row.grant.scope),
              minutes: row.grant.scope.limit.minutes,
              uses: row.grant.scope.limit.uses,
              bundled: row.bundleActivationId !== null && row.bundleActivationId !== undefined,
            })
          }
        }),
      )
      const gateList = yield* Gates
      const gateById = new Map<string, AnyGate>(gateList.map((g) => [g.id, g]))
      const violations: Array<BundleFloorViolation> = []
      const validated: Array<Omit<BundleTemplateMember, "memberKey">> = []
      const agents: Array<string> = []
      for (const id of uniqueIds) {
        const entry = foundById.get(id)
        if (entry === undefined) {
          violations.push({
            gate: "grant",
            action: id,
            code: "grant_not_live",
            message: "This grant is no longer active (expired, revoked, or missing).",
          })
          continue
        }
        if (entry.bundled) {
          violations.push({
            gate: entry.gateId,
            action: typeof entry.scope["action"] === "string" ? entry.scope["action"] : id,
            code: "already_bundled",
            message: "This grant already belongs to an active bundle.",
          })
          continue
        }
        const gateRef = gateById.get(entry.gateId)
        if (gateRef === undefined) {
          violations.push({
            gate: entry.gateId,
            action: typeof entry.scope["action"] === "string" ? entry.scope["action"] : id,
            code: "unknown_gate",
            message: `Gate ${entry.gateId} is not served by this gate process.`,
          })
          continue
        }
        agents.push(entry.agentId)
        const limit = { minutes: entry.minutes, uses: entry.uses }
        const checked = yield* validateTemplateMember({
          gate: gateRef,
          scope: entry.scope,
          defaultLimit: limit,
          maxLimit: limit,
          agentId: entry.agentId,
          allowSensitive: false,
          phase: "propose",
        })
        if (Result.isFailure(checked)) {
          violations.push(checked.failure)
          continue
        }
        validated.push(checked.success)
      }
      const distinctAgents = [...new Set(agents)].toSorted()
      if (distinctAgents.length > 1) {
        violations.push({
          gate: "bundle",
          action: "selection",
          code: "mixed_machines",
          message: `Select grants from one machine at a time (got ${distinctAgents.join(", ")}).`,
        })
      }
      if (violations.length > 0) {
        return floorResponse(
          409,
          violations.map((v) => `${v.gate} ${v.action}: ${v.message}`).join(" · "),
          violations,
        )
      }
      const normalizedAgents = normalizeAllowedAgents(distinctAgents)
      if (Result.isFailure(normalizedAgents)) {
        return yield* new ApiError({ status: 400, message: normalizedAgents.failure })
      }
      const singleAgent = normalizedAgents.success[0]
      if (singleAgent === undefined) {
        return yield* new ApiError({ status: 400, message: "Select at least one active grant." })
      }
      const canonical = canonicalizeBundleMembers(validated)
      if (Result.isFailure(canonical)) {
        return yield* new ApiError({ status: 400, message: canonical.failure })
      }
      const members: ReadonlyArray<BundleTemplateMember> = canonical.success
      const highImpact = members.some((m) => m.highImpact)
      const sizeCheck = checkTemplateChangeSize({
        name: body.name,
        version: 1,
        baseVersion: null,
        proposalId: `bdp_${"A".repeat(22)}`,
        description: body.description ?? null,
        allowedAgents: normalizedAgents.success,
        members,
        highImpact,
      })
      if (Result.isFailure(sizeCheck)) {
        return yield* new ApiError({ status: 400, message: sizeCheck.failure })
      }
      const prop = yield* bundles.createProposal({
        name: body.name,
        baseVersion: null,
        agentId: singleAgent,
        instanceId: uiProposalInstanceId,
        displayHint: null,
        description: body.description ?? null,
        allowedAgents: normalizedAgents.success,
        members,
        highImpact,
      })
      const { vaultUrl } = yield* WebConfig
      return Response.json(
        {
          proposalId: prop.id,
          vaultUrl: vaultUrl ?? null,
          name: prop.name,
          memberCount: members.length,
          gates: [...new Set(members.map((m) => m.gate))].toSorted(),
          highImpact,
        },
        { status: 201 },
      )
    }),
  )

/** `GET /api/bundles/templates`. */
export const listSavedTemplates = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const bundles = yield* GrantBundles
        yield* bundles.expireOverdue
        const now = yield* Clock.currentTimeMillis
        const active = yield* bundles.listActiveTemplates
        const templates = yield* Effect.forEach(active, (t) =>
          Effect.map(bundles.countActiveActivationsForTemplate(t.name, t.version, now), (activeCount) => ({
            name: t.name,
            version: t.version,
            description: t.description,
            allowedAgents: t.allowedAgents,
            gates: [...new Set(t.members.map((m) => m.gate))].toSorted(),
            memberCount: t.members.length,
            members: t.members,
            highImpact: t.highImpact,
            signedBy: t.signedBy,
            createdAt: t.createdAt,
            activeCount,
          })),
        )
        return Response.json({ templates })
      }),
    ),
  )

/** `POST /api/bundles/templates/remove`. */
export const removeSavedTemplate = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(RemoveTemplateRequest, request)
      const bundles = yield* GrantBundles
      const now = yield* Clock.currentTimeMillis
      const res = yield* bundles.removeTemplate({
        name: body.name,
        version: body.version,
        removedBy: session.passkeyId,
        now,
      }).pipe(
        Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
      )
      if (!res.removed) {
        return yield* new ApiError({ status: 404, message: `Bundle template ${body.name} v${body.version} is not active.` })
      }
      return Response.json({ ok: true, endedActivations: res.endedActivations.length, revokedGrants: res.revokedGrants.length })
    }),
  )

/** `POST /api/bundles/revoke`. */
export const revokeActiveBundle = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(RevokeBundleRequest, request)
      const bundles = yield* GrantBundles
      const res = yield* bundles.revokeActivation({
        activationId: body.activationId,
        reason: "person",
        now: yield* Clock.currentTimeMillis,
      })
      if (!res.found) {
        return yield* new ApiError({ status: 404, message: "No such bundle activation." })
      }
      return Response.json({ ok: true, revokedGrants: res.revokedGrantIds.length })
    }),
  )

/** `POST /api/bundles/proposals/reject`. */
export const rejectBundleProposal = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(RejectProposalRequest, request)
      const ok = yield* (yield* GrantBundles).rejectProposal(body.proposalId).pipe(
        Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
      )
      if (!ok) {
        return yield* new ApiError({ status: 409, message: "This bundle template proposal is no longer pending." })
      }
      yield* (yield* ApprovalSignals).wake(body.proposalId)
      return Response.json({ ok: true })
    }),
  )

/** `POST /api/bundles/activations/deny`. */
export const denyBundleActivation = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(RevokeBundleRequest, request)
      const ok = yield* (yield* GrantBundles).denyActivation(body.activationId).pipe(
        Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
      )
      if (!ok) {
        return yield* new ApiError({ status: 409, message: "This bundle activation request is no longer pending." })
      }
      yield* (yield* ApprovalSignals).wake(body.activationId)
      return Response.json({ ok: true })
    }),
  )

/** `POST /api/bundles/removals/reject`: keeps the template; it changes nothing an agent may do, so no passkey signs it. */
export const rejectBundleRemoval = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(RejectRemovalRequest, request)
      const ok = yield* (yield* GrantBundles).rejectRemoval(body.removalId).pipe(
        Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
      )
      if (!ok) {
        return yield* new ApiError({ status: 409, message: "This request to remove a bundle template is no longer pending." })
      }
      return Response.json({ ok: true })
    }),
  )

void Option
