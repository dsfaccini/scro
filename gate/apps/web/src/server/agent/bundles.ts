/**
 * Agent API handlers for grant bundles (`docs/design/grant-bundles.md` §10.1):
 *
 * - `POST /v1/agent/bundles/proposals` — propose a new/updated template
 * - `GET /v1/agent/bundles/proposals/{id}[?wait=N]` — read/wait own proposal
 * - `POST /v1/agent/bundles/proposals/{id}/withdraw` — withdraw own proposal
 * - `GET /v1/agent/bundles` — list templates visible to caller + own proposals/activations
 * - `GET /v1/agent/bundles/{nameOrId}` — show template, own proposal, or own activation
 * - `POST /v1/agent/bundles/{name}/requests` — request 1-tap activation
 * - `GET /v1/agent/bundles/activations/{id}[?wait=N]` — read/wait own activation
 * - `POST /v1/agent/bundles/activations/{id}/withdraw` — withdraw own pending activation
 * - `POST /v1/agent/bundles/activations/{id}/revoke` — self-revoke own active bundle
 * - `POST /v1/agent/bundles/{name}/removals` — ask the person to remove a template
 * - `GET /v1/agent/bundles/removals/{id}` — read own removal request
 * - `POST /v1/agent/bundles/removals/{id}/withdraw` — withdraw own removal request
 */
import {
  AgentAckBody,
  AgentReplyBody,
  type BundleFloorViolation,
  type BundleTemplateMember,
  bundleActivationIdPattern,
  bundleNamePattern,
  bundleProposalIdPattern,
  CreateBundleProposalRequest,
  RequestBundleActivationBody,
  RequestBundleRemovalBody,
  canonicalizeBundleMembers,
  groupOf,
  maxPendingBundleActivationsPerAgent,
  maxPendingBundleProposalsPerAgent,
  maxPendingBundleRemovalsPerAgent,
  normalizeAllowedAgents,
} from "@scro/core"
import { maxApprovalWaitSeconds } from "@scro/core/github"
import { Clock, Effect, Option, Result } from "effect"
import {
  agentAck,
  commitAgentReply,
  commsJsonError,
  listSessionPendingIds,
  readCommsSnapshot,
  stampQuestionDelivered,
  waitOnCliSignal,
} from "../approvals/comms"
import { ApprovalSignals } from "../approvals/signals"
import { checkTemplateChangeSize, revalidateActivationMember, validateTemplateMember } from "../bundles/floor"
import { evaluateReplacesForBundle } from "../bundles/replaces"
import {
  type BundleActivationRecord,
  type BundleProposalRecord,
  type BundleRemovalRecord,
  type BundleTemplateRecord,
  GrantBundles,
  uiProposalInstanceId,
} from "../bundles/store"
import { WebConfig } from "../config"
import { Gates } from "../gate-registry"
import { ApiError } from "../http"
import { readEffectivePolicy } from "../vault/approval"
import { agentJson, readBody } from "./handlers"
import type { AgentCall } from "./signature"

const floorResponse = (status: number, message: string, violations: ReadonlyArray<BundleFloorViolation>) =>
  Response.json({ error: message, violations }, { status })

const sameOwner = (
  call: Pick<AgentCall, "agentId" | "instanceId">,
  rec: { readonly agentId: string; readonly instanceId: string | null },
) =>
  rec.instanceId !== uiProposalInstanceId &&
  rec.agentId === call.agentId.toLowerCase() &&
  rec.instanceId === (call.instanceId ?? null)

const templateView = (t: BundleTemplateRecord) => ({
  name: t.name,
  version: t.version,
  baseVersion: t.baseVersion,
  templateDigest: t.templateDigest,
  description: t.description,
  allowedAgents: t.allowedAgents,
  highImpact: t.highImpact,
  status: t.status,
  members: t.members,
  createdAt: t.createdAt,
})

const proposalView = (p: BundleProposalRecord, origin: string) => ({
  id: p.id,
  name: p.name,
  baseVersion: p.baseVersion,
  description: p.description,
  allowedAgents: p.allowedAgents,
  highImpact: p.highImpact,
  status: p.status,
  members: p.members,
  createdAt: p.createdAt,
  deadline: p.deadline,
  decidedAt: p.decidedAt,
  resultVersion: p.resultVersion,
  resultDigest: p.resultDigest,
  ...(p.replacesApprovalIds.length === 0 ? {} : { replacesApprovalIds: p.replacesApprovalIds }),
  ...(p.scopeDelta === null ? {} : { scopeDelta: p.scopeDelta }),
  url: `${origin}/approvals`,
})

const activationView = (a: BundleActivationRecord, origin: string) => ({
  id: a.id,
  templateName: a.templateName,
  templateVersion: a.templateVersion,
  templateDigest: a.templateDigest,
  agentId: a.agentId,
  groupId: a.groupId,
  highImpact: a.highImpact,
  status: a.status,
  members: a.members,
  createdAt: a.createdAt,
  deadline: a.deadline,
  decidedAt: a.decidedAt,
  endedAt: a.endedAt,
  endReason: a.endReason,
  ...(a.replacesApprovalIds.length === 0 ? {} : { replacesApprovalIds: a.replacesApprovalIds }),
  ...(a.scopeDelta === null ? {} : { scopeDelta: a.scopeDelta }),
  url: `${origin}/approvals`,
})

const removalView = (r: BundleRemovalRecord, origin: string) => ({
  id: r.id,
  templateName: r.templateName,
  templateVersion: r.templateVersion,
  templateDigest: r.templateDigest,
  reason: r.reason,
  status: r.status,
  createdAt: r.createdAt,
  deadline: r.deadline,
  decidedAt: r.decidedAt,
  url: `${origin}/approvals`,
})

/** `POST /v1/agent/bundles/proposals`. */
export const createBundleProposal = (call: AgentCall) =>
  Effect.gen(function* () {
    const body = yield* readBody(CreateBundleProposalRequest, call)
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const pendingCount = yield* bundles.countPendingProposals(call.agentId)
    if (pendingCount >= maxPendingBundleProposalsPerAgent) {
      return yield* new ApiError({
        status: 429,
        message: `This machine already has ${maxPendingBundleProposalsPerAgent} pending bundle proposals.`,
      })
    }
    const existing = yield* bundles.findActiveTemplate(body.name)
    const currentVersion = Option.isSome(existing) ? existing.value.version : null
    const baseVersion = body.baseVersion ?? null
    if (currentVersion !== baseVersion) {
      return yield* new ApiError({
        status: 409,
        message:
          currentVersion === null
            ? `Bundle template ${body.name} does not exist; omit baseVersion to create v1.`
            : `Bundle template ${body.name} already exists at v${currentVersion}; pass --replace (baseVersion=${currentVersion}) to propose an update.`,
      })
    }
    const allowedRaw = body.allowedAgents ?? [call.agentId]
    const normalizedAgents = normalizeAllowedAgents(allowedRaw)
    if (Result.isFailure(normalizedAgents)) {
      return yield* new ApiError({ status: 400, message: normalizedAgents.failure })
    }
    const gates = yield* Gates
    const gateById = new Map(gates.map((g) => [g.id, g]))
    const validated: Array<Omit<BundleTemplateMember, "memberKey">> = []
    const violations: Array<BundleFloorViolation> = []
    for (const raw of body.members) {
      const g = gateById.get(raw.gate)
      if (g === undefined) {
        violations.push({
          gate: raw.gate,
          action: typeof raw.scope.action === "string" ? raw.scope.action : "(missing)",
          code: "unknown_gate",
          message: `Gate ${raw.gate} is not served by this gate process.`,
        })
        continue
      }
      const checked = yield* validateTemplateMember({
        gate: g,
        scope: raw.scope,
        defaultLimit: raw.defaultLimit,
        maxLimit: raw.maxLimit,
        agentId: normalizedAgents.success[0] ?? call.agentId,
        allowSensitive: body.allowSensitive === true,
        phase: "propose",
      })
      if (Result.isFailure(checked)) violations.push(checked.failure)
      else validated.push(checked.success)
    }
    if (violations.length > 0) {
      return floorResponse(
        409,
        violations.map((v) => `${v.gate} ${v.action}: ${v.message}`).join("; "),
        violations,
      )
    }
    const canonical = canonicalizeBundleMembers(validated)
    if (Result.isFailure(canonical)) {
      return yield* new ApiError({ status: 400, message: canonical.failure })
    }
    const members: ReadonlyArray<BundleTemplateMember> = canonical.success
    const highImpact = members.some((m) => m.highImpact)
    const replacesIds = body.replacesApprovalIds ?? []
    const evaluatedReplaces =
      replacesIds.length === 0
        ? null
        : yield* evaluateReplacesForBundle({
            replacesApprovalIds: replacesIds,
            bundleMembers: members.map((m) => ({
              memberKey: m.memberKey,
              gate: m.gate,
              action: m.action,
              scope: m.scope,
              defaultLimit: m.defaultLimit,
              maxLimit: m.maxLimit,
              allowedAgents: normalizedAgents.success,
            })),
            expectedOwner: { agentId: call.agentId, instanceId: call.instanceId ?? null },
          }).pipe(
            Effect.catchTag("ReplacementError", (err) =>
              Effect.succeed(Response.json({ error: err.code, message: err.message }, { status: err.status })),
            ),
          )
    if (evaluatedReplaces instanceof Response) return evaluatedReplaces
    const nextVersion = baseVersion === null ? 1 : baseVersion + 1
    const sizeCheck = checkTemplateChangeSize({
      name: body.name,
      version: nextVersion,
      baseVersion,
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
      baseVersion,
      agentId: call.agentId,
      instanceId: call.instanceId ?? null,
      displayHint: body.displayHint ?? null,
      description: body.description ?? null,
      allowedAgents: normalizedAgents.success,
      members,
      highImpact,
      ...(evaluatedReplaces === null
        ? {}
        : {
            replacesApprovalIds: evaluatedReplaces.replacesApprovalIds,
            scopeDelta: evaluatedReplaces.scopeDelta,
          }),
    })
    const { origin } = yield* WebConfig
    return agentJson({ proposal: proposalView(prop, origin), skipped: [] }, { status: 201 })
  })

const parseBundleWait = (call: AgentCall) => {
  const param = call.url.searchParams.get("wait")
  if (param === null) return Effect.succeed(0)
  const seconds = /^[0-9]{1,3}$/.test(param) ? Number(param) : Number.NaN
  return seconds <= maxApprovalWaitSeconds
    ? Effect.succeed(seconds)
    : Effect.fail(new ApiError({ status: 400, message: `wait is 0 to ${maxApprovalWaitSeconds} seconds` }))
}

/** `GET /v1/agent/bundles/proposals/{id}[?wait=0..60]`. */
export const getBundleProposal = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const wait = yield* parseBundleWait(call)
    const bundles = yield* GrantBundles
    const readOwn = () =>
      Effect.gen(function* () {
        yield* bundles.expireOverdue
        const found = yield* bundles.findProposal(id)
        if (Option.isNone(found) || !sameOwner(call, found.value)) {
          return yield* new ApiError({ status: 404, message: "No such bundle proposal for this agent." })
        }
        return found.value
      })
    const first = yield* readOwn()
    const firstComms = yield* readCommsSnapshot("bundle_proposal", id)
    if (first.status === "pending" && wait > 0 && firstComms.turnState !== "waiting_for_agent") {
      yield* waitOnCliSignal({
        targetId: id,
        agentId: call.agentId,
        instanceId: call.instanceId ?? null,
        waitSeconds: wait,
        ...(call.signal === undefined ? {} : { signal: call.signal }),
        stillPending: Effect.gen(function* () {
          const cur = yield* bundles.findProposal(id)
          if (Option.isNone(cur) || cur.value.status !== "pending") return false
          const snap = yield* readCommsSnapshot("bundle_proposal", id)
          return snap.turnState !== "waiting_for_agent"
        }),
      })
    }
    const latest = yield* readOwn()
    let comms = yield* readCommsSnapshot("bundle_proposal", id)
    if (comms.turnState === "waiting_for_agent") {
      yield* stampQuestionDelivered("bundle_proposal", id)
      comms = yield* readCommsSnapshot("bundle_proposal", id)
    }
    const sessionPendingIds = yield* listSessionPendingIds(call.agentId, call.instanceId ?? null)
    const { origin } = yield* WebConfig
    return agentJson({
      ...proposalView(latest, origin),
      turn_state: comms.turnState,
      question: comms.question,
      reply: comms.reply,
      interactive: comms.interactive,
      sessionPendingIds,
    })
  })

/** `POST /v1/agent/bundles/proposals/{id}/withdraw`. */
export const withdrawBundleProposal = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const res = yield* bundles.withdrawProposal(id, call.agentId, call.instanceId ?? null).pipe(
      Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
    )
    if (Option.isNone(res)) {
      return yield* new ApiError({ status: 404, message: "No such bundle proposal for this agent." })
    }
    yield* (yield* ApprovalSignals).wake(id)
    const { origin } = yield* WebConfig
    return agentJson(proposalView(res.value, origin))
  })

/** `GET /v1/agent/bundles`. */
export const listBundles = (call: AgentCall) =>
  Effect.gen(function* () {
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const { origin } = yield* WebConfig
    const templates = (yield* bundles.listTemplatesForAgent(call.agentId)).map(templateView)
    const proposals = (yield* bundles.listProposalsByAgent(call.agentId, call.instanceId ?? null)).map((p) =>
      proposalView(p, origin),
    )
    const activations = (yield* bundles.listActivationsByAgent(call.agentId, call.instanceId ?? null)).map((a) =>
      activationView(a, origin),
    )
    const removals = (yield* bundles.listRemovalsByAgent(call.agentId, call.instanceId ?? null)).map((r) =>
      removalView(r, origin),
    )
    return agentJson({ templates, proposals, activations, removals })
  })

/** `GET /v1/agent/bundles/{nameOrId}`. */
export const getBundle = (call: AgentCall, nameOrId: string) =>
  Effect.gen(function* () {
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const { origin } = yield* WebConfig
    if (bundleProposalIdPattern.test(nameOrId)) {
      const p = yield* bundles.findProposal(nameOrId)
      if (Option.isNone(p) || !sameOwner(call, p.value)) {
        return yield* new ApiError({ status: 404, message: "No such bundle proposal for this agent." })
      }
      return agentJson({ kind: "proposal", proposal: proposalView(p.value, origin) })
    }
    if (bundleActivationIdPattern.test(nameOrId)) {
      const a = yield* bundles.findActivation(nameOrId)
      if (Option.isNone(a) || !sameOwner(call, a.value)) {
        return yield* new ApiError({ status: 404, message: "No such bundle activation for this agent." })
      }
      const memberGrants = yield* bundles.memberGrantsFor(a.value.id)
      return agentJson({ kind: "activation", activation: activationView(a.value, origin), memberGrants })
    }
    if (bundleNamePattern.test(nameOrId.toLowerCase())) {
      const t = yield* bundles.findActiveTemplate(nameOrId)
      if (Option.isNone(t) || !t.value.allowedAgents.includes(call.agentId.toLowerCase())) {
        return yield* new ApiError({ status: 404, message: `No bundle template named ${nameOrId} for this machine.` })
      }
      return agentJson({ kind: "template", template: templateView(t.value) })
    }
    return yield* new ApiError({ status: 404, message: "No such bundle." })
  })

/** `POST /v1/agent/bundles/{name}/requests`. */
export const requestBundleActivation = (call: AgentCall, name: string) =>
  Effect.gen(function* () {
    const body = yield* readBody(RequestBundleActivationBody, call)
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const tmplOpt = yield* bundles.findActiveTemplate(name)
    if (Option.isNone(tmplOpt) || !tmplOpt.value.allowedAgents.includes(call.agentId.toLowerCase())) {
      return yield* new ApiError({ status: 404, message: `No bundle template named ${name} for this machine.` })
    }
    const tmpl = tmplOpt.value
    const pendingCount = yield* bundles.countPendingActivations(call.agentId)
    if (pendingCount >= maxPendingBundleActivationsPerAgent) {
      return yield* new ApiError({
        status: 429,
        message: `This machine already has ${maxPendingBundleActivationsPerAgent} pending bundle activation requests.`,
      })
    }
    const groupId = body.audience === "group" ? (groupOf(call.instanceId) ?? null) : null
    if (body.audience === "group" && groupId === null) {
      return yield* new ApiError({ status: 400, message: "Group audience requires a verified session or run instance." })
    }
    const gates = yield* Gates
    const gateById = new Map(gates.map((g) => [g.id, g]))
    const now = yield* Clock.currentTimeMillis
    const members = []
    const violations: Array<BundleFloorViolation> = []
    for (const m of tmpl.members) {
      const g = gateById.get(m.gate)
      if (g === undefined) {
        violations.push({ gate: m.gate, action: m.action, code: "unknown_gate", message: `Gate ${m.gate} is not served.` })
        continue
      }
      const override = body.memberLimits?.[m.memberKey]
      const limit = override ?? {
        minutes: body.minutes ?? m.defaultLimit.minutes,
        uses: body.uses ?? m.defaultLimit.uses,
      }
      const checked = yield* g.use((served) =>
        Effect.gen(function* () {
          const eff = yield* readEffectivePolicy(served)
          return yield* revalidateActivationMember(served, {
            member: m,
            policy: eff.policy,
            agentId: call.agentId,
            groupId: groupId ?? undefined,
            limit,
            now,
          })
        }),
      )
      if (Result.isFailure(checked)) {
        violations.push(checked.failure.violation)
      } else {
        members.push(checked.success)
      }
    }
    if (violations.length > 0) {
      return floorResponse(
        409,
        violations.map((v) => `${v.gate} ${v.action}: ${v.message}`).join("; "),
        violations,
      )
    }
    if (!members.some((m) => m.disposition === "mint")) {
      return floorResponse(409, "Every member of this bundle is already allowed by standing policy; nothing to grant.", [])
    }
    const highImpact = members.some((m) => m.highImpact)
    const replacesIds = body.replacesApprovalIds ?? []
    const evaluatedReplaces =
      replacesIds.length === 0
        ? null
        : yield* evaluateReplacesForBundle({
            replacesApprovalIds: replacesIds,
            bundleMembers: members
              .filter((m) => m.disposition === "mint" && m.scope !== null)
              .map((m) => ({
                memberKey: m.memberKey,
                gate: m.gate,
                action: m.action,
                scope: m.scope ?? {},
                limit: m.limit,
                audience: body.audience ?? "machine",
                groupId,
              })),
            expectedOwner: { agentId: call.agentId, instanceId: call.instanceId ?? null },
          }).pipe(
            Effect.catchTag("ReplacementError", (err) =>
              Effect.succeed(Response.json({ error: err.code, message: err.message }, { status: err.status })),
            ),
          )
    if (evaluatedReplaces instanceof Response) return evaluatedReplaces
    const activation = yield* bundles.createActivation({
      templateName: tmpl.name,
      templateVersion: tmpl.version,
      templateDigest: tmpl.templateDigest,
      agentId: call.agentId,
      instanceId: call.instanceId ?? null,
      groupId,
      displayHint: body.displayHint ?? null,
      members,
      highImpact,
      ...(evaluatedReplaces === null
        ? {}
        : {
            replacesApprovalIds: evaluatedReplaces.replacesApprovalIds,
            scopeDelta: evaluatedReplaces.scopeDelta,
          }),
    })
    const { origin } = yield* WebConfig
    return agentJson(activationView(activation, origin), { status: 201 })
  })

/** `GET /v1/agent/bundles/activations/{id}[?wait=0..60]`. */
export const getBundleActivation = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const wait = yield* parseBundleWait(call)
    const bundles = yield* GrantBundles
    const readOwn = () =>
      Effect.gen(function* () {
        yield* bundles.expireOverdue
        const found = yield* bundles.findActivation(id)
        if (Option.isNone(found) || !sameOwner(call, found.value)) {
          return yield* new ApiError({ status: 404, message: "No such bundle activation for this agent." })
        }
        return found.value
      })
    const first = yield* readOwn()
    const firstComms = yield* readCommsSnapshot("bundle_activation", id)
    if (first.status === "pending" && wait > 0 && firstComms.turnState !== "waiting_for_agent") {
      yield* waitOnCliSignal({
        targetId: id,
        agentId: call.agentId,
        instanceId: call.instanceId ?? null,
        waitSeconds: wait,
        ...(call.signal === undefined ? {} : { signal: call.signal }),
        stillPending: Effect.gen(function* () {
          const cur = yield* bundles.findActivation(id)
          if (Option.isNone(cur) || cur.value.status !== "pending") return false
          const snap = yield* readCommsSnapshot("bundle_activation", id)
          return snap.turnState !== "waiting_for_agent"
        }),
      })
    }
    const latest = yield* readOwn()
    let comms = yield* readCommsSnapshot("bundle_activation", id)
    if (comms.turnState === "waiting_for_agent") {
      yield* stampQuestionDelivered("bundle_activation", id)
      comms = yield* readCommsSnapshot("bundle_activation", id)
    }
    const sessionPendingIds = yield* listSessionPendingIds(call.agentId, call.instanceId ?? null)
    const { origin } = yield* WebConfig
    return agentJson({
      ...activationView(latest, origin),
      turn_state: comms.turnState,
      question: comms.question,
      reply: comms.reply,
      interactive: comms.interactive,
      sessionPendingIds,
    })
  })

/** `POST /v1/agent/bundles/{kind}/{id}/reply?wait=0..60` (`kind` = `proposals` | `activations`). */
export const replyBundle = (call: AgentCall, kind: "proposals" | "activations", id: string) =>
  Effect.gen(function* () {
    const wait = yield* parseBundleWait(call)
    const body = yield* readBody(AgentReplyBody, call)
    const bundles = yield* GrantBundles
    const targetKind = kind === "proposals" ? "bundle_proposal" : "bundle_activation"
    // Check ownership upfront so foreign callers never distinguish existence/validation errors.
    const ownerCheck =
      kind === "proposals"
        ? yield* Effect.map(bundles.findProposal(id), (found) =>
            Option.isSome(found) && sameOwner(call, found.value)
              ? Option.some({ name: found.value.name, summary: `bundle proposal ${found.value.name}` })
              : Option.none(),
          )
        : yield* Effect.map(bundles.findActivation(id), (found) =>
            Option.isSome(found) && sameOwner(call, found.value)
              ? Option.some({ name: found.value.templateName, summary: `bundle ${found.value.templateName}` })
              : Option.none(),
          )
    if (Option.isNone(ownerCheck)) {
      return yield* new ApiError({
        status: 404,
        message: kind === "proposals" ? "No such bundle proposal for this agent." : "No such bundle activation for this agent.",
      })
    }
    const { name, summary } = ownerCheck.value
    const { origin } = yield* WebConfig
    const out = yield* Effect.scoped(
      Effect.gen(function* () {
        // Register cliWait BEFORE commitAgentReply so no follow-up /ask or decision can miss a wakeup.
        const signals = yield* ApprovalSignals
        const preWait =
          wait > 0
            ? yield* signals.cliWait(id, { agentId: call.agentId, instanceId: call.instanceId ?? null })
            : undefined
        const committed = yield* Effect.result(
          commitAgentReply({
            targetKind,
            targetId: id,
            agentId: call.agentId,
            instanceId: call.instanceId ?? null,
            replyId: body.replyId,
            message: body.message,
            summary,
            openUrl: `${origin}/approvals`,
          }),
        )
        if (committed._tag === "Failure") return { err: committed.failure } as const
        const isStillPending = Effect.gen(function* () {
          const itemPending =
            kind === "proposals"
              ? yield* Effect.map(bundles.findProposal(id), Option.exists((p) => p.status === "pending"))
              : yield* Effect.map(bundles.findActivation(id), Option.exists((a) => a.status === "pending"))
          if (!itemPending) return false
          const snap = yield* readCommsSnapshot(targetKind, id)
          return snap.turnState !== "waiting_for_agent"
        })
        if (wait > 0 && preWait !== undefined) {
          yield* waitOnCliSignal({
            targetId: id,
            agentId: call.agentId,
            instanceId: call.instanceId ?? null,
            waitSeconds: wait,
            preRegistered: preWait,
            ...(call.signal === undefined ? {} : { signal: call.signal }),
            stillPending: isStillPending,
          })
        }
        return { reply: committed.success.reply } as const
      }),
    )
    if ("err" in out) return commsJsonError(out.err)
    const status =
      kind === "proposals"
        ? yield* Effect.map(bundles.findProposal(id), Option.match({ onNone: () => "expired", onSome: (p) => p.status }))
        : yield* Effect.map(bundles.findActivation(id), Option.match({ onNone: () => "expired", onSome: (a) => a.status }))
    let comms = yield* readCommsSnapshot(targetKind, id)
    if (comms.turnState === "waiting_for_agent") {
      yield* stampQuestionDelivered(targetKind, id)
      comms = yield* readCommsSnapshot(targetKind, id)
    }
    const sessionPendingIds = yield* listSessionPendingIds(call.agentId, call.instanceId ?? null)
    return agentJson({
      status,
      name,
      turn_state: comms.turnState,
      question: comms.question,
      reply: comms.reply ?? out.reply,
      retryNow: status === "active" || status === "signed",
      message: `${status}: ${summary}`,
      sessionPendingIds,
    })
  })

/** `POST /v1/agent/bundles/{kind}/{id}/ack` (`kind` = `proposals` | `activations`). */
export const ackBundle = (call: AgentCall, kind: "proposals" | "activations", id: string) =>
  Effect.gen(function* () {
    const bundles = yield* GrantBundles
    const owns =
      kind === "proposals"
        ? yield* Effect.map(bundles.findProposal(id), Option.exists((p) => sameOwner(call, p)))
        : yield* Effect.map(bundles.findActivation(id), Option.exists((a) => sameOwner(call, a)))
    if (!owns) {
      return yield* new ApiError({
        status: 404,
        message: kind === "proposals" ? "No such bundle proposal for this agent." : "No such bundle activation for this agent.",
      })
    }
    const body = yield* readBody(AgentAckBody, call)
    const targetKind = kind === "proposals" ? "bundle_proposal" : "bundle_activation"
    const result = yield* Effect.result(
      agentAck({
        targetKind,
        targetId: id,
        agentId: call.agentId,
        instanceId: call.instanceId ?? null,
        timeoutSeconds: body.timeoutSeconds,
      }),
    )
    if (result._tag === "Failure") return commsJsonError(result.failure)
    return agentJson(result.success)
  })

/** `POST /v1/agent/bundles/activations/{id}/withdraw`. */
export const withdrawBundleActivation = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const res = yield* bundles.withdrawActivation(id, call.agentId, call.instanceId ?? null).pipe(
      Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
    )
    if (Option.isNone(res)) {
      return yield* new ApiError({ status: 404, message: "No such bundle activation for this agent." })
    }
    yield* (yield* ApprovalSignals).wake(id)
    const { origin } = yield* WebConfig
    return agentJson(activationView(res.value, origin))
  })

/** `POST /v1/agent/bundles/activations/{id}/revoke`. */
export const revokeBundleActivation = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const res = yield* bundles.revokeActivation({
      activationId: id,
      reason: "agent",
      now: yield* Clock.currentTimeMillis,
      expectedAgentId: call.agentId,
      expectedInstanceId: call.instanceId ?? null,
    })
    if (!res.found) {
      return yield* new ApiError({ status: 404, message: "No such bundle activation for this agent." })
    }
    return agentJson({ ok: true, activationId: id, revokedGrants: res.revokedGrantIds })
  })

/**
 * `POST /v1/agent/bundles/{name}/removals`: asks the person to remove the
 * active version of a template the caller may use. The same ask again gives
 * the request that waits, or the person's answer to it, so an agent that
 * stopped waiting reads the answer and the person is not asked twice.
 */
export const requestBundleRemoval = (call: AgentCall, name: string) =>
  Effect.gen(function* () {
    const body = yield* readBody(RequestBundleRemovalBody, call)
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const { origin } = yield* WebConfig
    const instanceId = call.instanceId ?? null
    const found = yield* bundles.findActiveTemplate(name)
    if (Option.isNone(found) || !found.value.allowedAgents.includes(call.agentId.toLowerCase())) {
      const done = Option.isNone(found) ? yield* bundles.findDoneRemoval(name, call.agentId, instanceId) : Option.none()
      if (Option.isSome(done)) return agentJson(removalView(done.value, origin))
      return yield* new ApiError({ status: 404, message: `No bundle template named ${name} for this machine.` })
    }
    const asked = yield* bundles.askRemoval({
      template: found.value,
      agentId: call.agentId,
      instanceId,
      displayHint: body.displayHint ?? null,
      reason: body.reason,
    }).pipe(
      Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
    )
    if (Option.isNone(asked)) {
      return yield* new ApiError({
        status: 429,
        message: `This machine already has ${maxPendingBundleRemovalsPerAgent} pending requests to remove a bundle template.`,
      })
    }
    return agentJson(removalView(asked.value.removal, origin), { status: asked.value.created ? 201 : 200 })
  })

/** `GET /v1/agent/bundles/removals/{id}`. */
export const getBundleRemoval = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const found = yield* bundles.findRemoval(id)
    if (Option.isNone(found) || !sameOwner(call, found.value)) {
      return yield* new ApiError({ status: 404, message: "No such request to remove a bundle template for this agent." })
    }
    const { origin } = yield* WebConfig
    return agentJson(removalView(found.value, origin))
  })

/** `POST /v1/agent/bundles/removals/{id}/withdraw`. */
export const withdrawBundleRemoval = (call: AgentCall, id: string) =>
  Effect.gen(function* () {
    const bundles = yield* GrantBundles
    yield* bundles.expireOverdue
    const res = yield* bundles.withdrawRemoval(id, call.agentId, call.instanceId ?? null).pipe(
      Effect.catchTag("BundleConflict", (err) => Effect.fail(new ApiError({ status: 409, message: err.message }))),
    )
    if (Option.isNone(res)) {
      return yield* new ApiError({ status: 404, message: "No such request to remove a bundle template for this agent." })
    }
    const { origin } = yield* WebConfig
    return agentJson(removalView(res.value, origin))
  })
