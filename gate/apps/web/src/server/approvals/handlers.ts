/**
 * The approval pages' API on the UI origin. Reading and denying need a
 * session; they only narrow access. Approving and lifting a freeze widen it,
 * so each takes a passkey tap on the vault page (`server/vault/`), which the
 * page hands off to by object id. The queue
 * holds every served gate's approvals (C74); each is read with its gate's
 * module.
 */
import {
  approvalGroupKey,
  defaultPrincipalId,
  effectivePrincipalId,
  type GateTypes,
  grantExpiresAt,
  grantGroupMatches,
  intentActionNames,
  loopholeText,
  maxGroupSize,
  maxSelectedValues,
  PersonAskBody,
  renderBounds,
  sortBatchMembers,
  stripInvisible,
} from "@scro/core"
import { Clock, Effect, Option, Schema } from "effect"
import {
  commsJsonError,
  expireTimedOutTurns,
  personAsk,
  personCancelAsk,
  purgeExpiredComms,
  readCommsSettings,
  readCommsSnapshot,
} from "./comms"
import { DraftCreated } from "../../lib/api"
import {
  type ApprovalSummary,
  type AskContext,
  ChooseRequest,
  DenyRequest,
  type FrozenBranchSummary,
  StopAskingRequest,
} from "../../lib/approval-api"
import { storeDraft } from "../policy/handlers"
import { policyReview } from "../policy/sign"
import { repeatWithinMillis } from "../authorize/flow"
import type { ApprovalRecordOf, ServedGate } from "../authorize/served-gate"
import { addressMatch, clientAddress } from "../client-address"
import { WebConfig } from "../config"
import { everyGate, type GateServices } from "../gate-registry"
import { type FreezeCheck, type FrozenBranch, FrozenBranches, liveFreezes, stillFrozen } from "../github/frozen-branches"
import { withFreshResolver } from "../github/read-through/resolver"
import { GateFence } from "../fence"
import { ApiError, respond } from "../http"
import { PersonSettings } from "../person-settings"
import { protectedRead, readAuthenticatedJson } from "../sessions"
import { AgentBlocks } from "./agent-blocks"
import { selectionOf } from "./observed-values"
import { RememberedPicks } from "./remembered-picks"
import { standingDeniesAgainst } from "./standing-denies"
import { ApprovalIdRequest } from "../../lib/now-api"
import { askAgain, denyApproval, endApproved, expireOverdue, findApprovalOn } from "./approvals"
import type { LiveGrantOf } from "./grant-store"
import { ApprovalSignals } from "./signals"
import { approvedOnce, statusOf } from "./store"
import { syncWhileBlocked } from "./vault-blocks"

/**
 * After an approval the agent's request was held on, how long approving
 * waits for that request to go through, so the page can say it did.
 */
export const outcomeWaitMillis = 15_000

const notFound = new ApiError({ status: 404, message: "No such approval" })
const notPending = new ApiError({ status: 409, message: "This approval is no longer pending" })

const isIntentRequestHighImpact = (gateId: string, intent: unknown): boolean => {
  if (typeof intent !== "object" || intent === null) return false
  if ("request" in intent && typeof intent.request === "object" && intent.request !== null) {
    const req = intent.request
    if ("bodyTruncated" in req && req.bodyTruncated === true) return true
    if (gateId === "route" && "method" in req && typeof req.method === "string" && req.method.toUpperCase() === "DELETE") {
      return true
    }
  }
  return false
}

/** One approval of `gate` as the queue lists it. */
export const summaryOf = <T extends GateTypes>(gate: ServedGate<T, GateServices>, record: ApprovalRecordOf<T["intent"], T["grantScope"]>) =>
  Effect.gen(function* () {
    const waiting = yield* ApprovalSignals.use((signals) => signals.held(record.id))
    const comms = yield* readCommsSnapshot("approval", record.id)
    const targetChips = gate.pages.targetChips?.(record.intent)
    const highImpact =
      intentActionNames(record.intent).some((action) => gate.policyPages.agentGuide.highImpact(action)) ||
      isIntentRequestHighImpact(gate.module.id, record.intent)
    return {
      id: record.id,
      gate: gate.module.id,
      instanceId: record.instanceId,
      displayHint: record.displayHint,
      summary: gate.module.intentSummary(record.intent),
      ...(targetChips === undefined || targetChips.length === 0 ? {} : { targetChips }),
      title: gate.pages.intentTitle(record.intent),
      createdAt: record.state.createdAt,
      waiting,
      turnState: comms.turnState,
      interactive: comms.interactive,
      hasAgentNote: comms.agentNote !== null,
      ...(highImpact ? { highImpact: true } : {}),
    } satisfies ApprovalSummary
  })

/** Every served gate's pending approvals, oldest first, each with its agent, as the queue lists them. */
export const pendingSummaries = Effect.gen(function* () {
  const perGate = yield* everyGate((gate) =>
    Effect.gen(function* () {
      const store = yield* gate.approvals
      return yield* Effect.forEach(yield* store.listPending, (record) =>
        Effect.map(summaryOf(gate, record), (summary) => ({ agentId: record.agentId, summary })),
      )
    }),
  )
  return perGate.flat().toSorted((a, b) => a.summary.createdAt - b.summary.createdAt)
})

/**
 * The next request after `approval` (C217), of `pending`, oldest first: the
 * same agent's oldest other, which walks the queue in the order it lists,
 * else the oldest other of any agent. `null` when no other waits.
 */
export const nextRequest = (
  pending: ReadonlyArray<{ readonly agentId: string; readonly summary: ApprovalSummary }>,
  approval: { readonly id: string; readonly agentId: string },
): ApprovalSummary | null => {
  const others = pending.filter((p) => p.summary.id !== approval.id)
  return (others.find((p) => p.agentId === approval.agentId) ?? others[0])?.summary ?? null
}

/** A freeze GitHub does not show over, as the pages list it. */
const freezeSummaryOf = ({ freeze: f, check }: { readonly freeze: FrozenBranch; readonly check: FreezeCheck }): FrozenBranchSummary => ({
  repo: f.repo,
  branch: f.branch,
  prRepo: f.prRepo,
  pr: f.pr,
  headSha: f.headSha,
  command: f.command ?? null,
  label: f.label ?? null,
  mergeQueue: check._tag === "Holds" && check.by === "merge-queue",
  agentId: f.agentId,
  frozenAt: f.frozenAt,
  unfreezeAskedBy: f.unfreezeAsked?.by ?? null,
})

/** Every frozen branch GitHub does not show over, as the pages list them. */
export const frozenSummaries = Effect.map(withFreshResolver(liveFreezes), (frozen) => frozen.map(freezeSummaryOf))

/**
 * Every frozen branch an agent asked the person to unfreeze (C229) that
 * GitHub does not show over, read from GitHub for those alone: the waiting
 * list's (C253).
 */
export const askedFreezeSummaries = withFreshResolver(
  Effect.gen(function* () {
    const asked = (yield* (yield* FrozenBranches).all).filter((f) => f.unfreezeAsked !== undefined)
    const live = yield* Effect.forEach(asked, (freeze) => Effect.map(stillFrozen(freeze), Option.map((check) => ({ freeze, check }))))
    return live.flatMap((entry) => (Option.isSome(entry) ? [freezeSummaryOf(entry.value)] : []))
  }),
)

const vaultUrl = WebConfig.useSync((config) => config.vaultUrl ?? null)

/**
 * GET /api/approvals: every pending approval of every gate, grouped by
 * agent, oldest first, then every blocked agent with nothing pending,
 * every frozen branch GitHub does not show over, whether the person ever
 * approved a request, and where the app goes after a decision (C217).
 */
export const listApprovals = (request: Request) =>
  respond(
    protectedRead(request, (session) =>
      Effect.gen(function* () {
        yield* expireOverdue
      const now = yield* Clock.currentTimeMillis
      const blocks = yield* AgentBlocks
      const byAgent = new Map<string, Array<ApprovalSummary>>()
      for (const { agentId, summary } of yield* pendingSummaries) {
        const list = byAgent.get(agentId) ?? []
        list.push(summary)
        byAgent.set(agentId, list)
      }
      const agents = []
      for (const [agentId, approvals] of byAgent) {
        const blockedUntil = yield* blocks.blockedUntil(agentId, now)
        agents.push({ agentId, blockedUntil: Option.getOrNull(blockedUntil), approvals })
      }
      for (const block of yield* blocks.active(now)) {
        if (!byAgent.has(block.agentId)) agents.push({ agentId: block.agentId, blockedUntil: block.until, approvals: [] })
      }
      return Response.json({
        agents,
        frozen: yield* frozenSummaries,
        vaultUrl: yield* vaultUrl,
        approvedOnce: yield* approvedOnce,
        afterDecision: yield* (yield* PersonSettings).forPrincipal(effectivePrincipalId(session.principalId)).afterDecision,
      })
    }),
    ),
  )

/** How many ended grants `askContextOf` looks through for one that ran out. */
const endedLookback = 50

/** Why the pending approval asks although a yes or a no of its agent came near it (`AskContext`). */
const askContextOf = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  policy: T["policy"],
  live: ReadonlyArray<LiveGrantOf<T["grantScope"]>>,
  now: number,
) =>
  Effect.gen(function* () {
    for (const { grant } of live) {
      if (grant.scope.agentId.toLowerCase() !== record.agentId.toLowerCase()) continue
      if (!grantGroupMatches(grant.scope.groupId, record.instanceId ?? undefined)) continue
      const why = gate.pages.notCoveredBy(grant.scope, record.intent)
      if (why !== null) {
        const context: AskContext = { kind: "notCovered", reach: gate.pages.grantReach(grant.scope), until: grantExpiresAt(grant), why }
        return context
      }
    }
    const since = record.state.createdAt - repeatWithinMillis
    for (const ended of yield* (yield* gate.grants).ended(now, endedLookback)) {
      const { grant } = ended
      if (ended.endedAt < since) break
      if (grant.scope.agentId.toLowerCase() !== record.agentId.toLowerCase() || ended.endedAt > record.state.createdAt) continue
      if (ended.ended !== "ran-out" && ended.ended !== "used-up") continue
      // Whether it would cover the request were it still in force: the same grant, made now.
      if (!gate.pages.letsThrough(policy, record.intent, [{ ...grant, createdAt: now, used: 0 }], now)) continue
      const context: AskContext = {
        kind: "ranOut",
        reach: gate.pages.grantReach(grant.scope),
        ended: ended.ended,
        endedAt: ended.endedAt,
        uses: grant.scope.limit.uses,
      }
      return context
    }
    if (record.denyKey === null) return null
    const denied = yield* (yield* gate.approvals).personDenied(record.denyKey, since, record.state.createdAt, record.id)
    if (Option.isNone(denied) || denied.value.state._tag !== "Denied") return null
    const context: AskContext = { kind: "deniedBefore", deniedAt: denied.value.state.deniedAt }
    return context
  })

/** The page's data for one approval of `gate`. */
const detailOf = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  request: Request,
  principalId = defaultPrincipalId,
) =>
  Effect.gen(function* () {
    const store = yield* gate.approvals
    const policy = yield* gate.policy
    const offer = gate.pages.grantOffer(policy, record.intent)
    const previous = yield* store.lastApproved(record.agentId, record.subject, record.id)
    const pending = yield* pendingSummaries
    const agentPending = pending.flatMap((p) => (p.agentId === record.agentId ? [p.summary] : []))
    const alone = gate.pages.callerNonce !== undefined || record.state._tag !== "Pending"
    const groupKey = alone ? null : approvalGroupKey(record.intent)
    const others =
      groupKey === null
        ? []
        : (yield* store.listPending)
            .filter((r) => r.id !== record.id && r.agentId === record.agentId && approvalGroupKey(r.intent) === groupKey)
            .toSorted((a, b) => a.state.createdAt - b.state.createdAt)
            .slice(0, maxGroupSize - 1)
            .map((r) => r.id)
    // Collect all pending approvals for this agent across every gate for generalized burst signing (`approval.batch`).
    const batchCandidates =
      alone
        ? []
        : (
            yield* everyGate((g) =>
              Effect.flatMap(g.approvals, (s) =>
                Effect.map(s.listPending, (rows) =>
                  rows
                    .filter((r) => g.pages.callerNonce === undefined && r.agentId.toLowerCase() === record.agentId.toLowerCase())
                    .map((r) => {
                      const gKey = approvalGroupKey(r.intent)
                      return {
                        id: r.id,
                        gate: g.module.id,
                        fullGroupKey: gKey === null ? null : `${g.module.id}\n${gKey}`,
                        createdAt: r.state.createdAt,
                        highImpact:
                          intentActionNames(r.intent).some((action) => g.policyPages.agentGuide.highImpact(action)) ||
                          isIntentRequestHighImpact(g.module.id, r.intent),
                      }
                    }),
                ),
              ),
            )
          ).flat()
    const sortedAllBatch = sortBatchMembers(batchCandidates)
    // Always include the current approval in the bounded `maxGroupSize` slice when more than 10 wait.
    const sortedBatch = (() => {
      const top = sortedAllBatch.slice(0, maxGroupSize)
      if (top.some((m) => m.id === record.id)) return top
      const current = sortedAllBatch.find((m) => m.id === record.id)
      return current === undefined ? top : sortBatchMembers([...top.slice(0, Math.max(0, maxGroupSize - 1)), current])
    })()
    const batchIds = sortedBatch.length >= 2 ? sortedBatch.map((m) => m.id) : []
    const batchHasHighImpact = sortedBatch.some((m) => m.highImpact)
    const firstFullKey = sortedBatch[0]?.fullGroupKey ?? null
    const batchHeterogeneous =
      sortedBatch.length >= 2 && (firstFullKey === null || sortedBatch.some((m) => m.fullGroupKey !== firstFullKey))
    const now = yield* Clock.currentTimeMillis
    const blocks = yield* AgentBlocks
    const blockedUntil = yield* blocks.blockedUntil(record.agentId, now)
    const instanceBlockedUntil =
      record.instanceId === null ? Option.none<number>() : yield* blocks.instanceBlockedUntil(record.agentId, record.instanceId, now)
    const live = yield* (yield* gate.grants).live(now)
    const created = live.find((g) => g.approvalId === record.id)?.grant
    const repeated =
      record.denyKey === null || record.state._tag !== "Pending"
        ? Option.none()
        : yield* store.unusedApproval(record.denyKey, record.state.createdAt - repeatWithinMillis, record.state.createdAt, record.id)
    const askContext = record.state._tag === "Pending" ? yield* askContextOf(gate, record, policy, live, now) : null
    const { state } = record
    const settledBy =
      state._tag !== "Settled"
        ? null
        : state.by._tag === "Version"
          ? "your policy now allows it"
          : Option.match(Option.fromNullishOr(live.find((g) => state.by._tag === "Grant" && g.grant.id === state.by.grantId)), {
              onNone: () => "you allowed it for now, with another request",
              onSome: (g) => `you allowed it for now: ${record.agentId} may ${gate.pages.grantReach(g.grant.scope)}`,
            })
    const gateOptions = record.state._tag === "Pending" ? gate.pages.options(policy, record.intent) : null
    const selection = gateOptions === null ? null : yield* selectionOf(gate, record, policy)
    const rawOptions =
      gateOptions === null || selection === null
        ? gateOptions
        : {
            ...gateOptions,
            selection: {
              current: selection.axis.current,
              currentLabel: selection.axis.labelOf(selection.axis.current),
              noun: selection.axis.noun,
              plural: selection.axis.plural,
              width: selection.axis.width,
              reach: selection.axis.reach,
              max: maxSelectedValues,
              values: selection.values.map(({ value, waiting }) => ({ value, label: selection.axis.labelOf(value), waiting })),
            },
          }
    // Attach remembered pick hint to option 2 without ever preselecting option 2 (approval-scopes Q3, Q4 = No).
    const customShortcuts = yield* (yield* PersonSettings).forPrincipal(principalId).customGrantDurations
    const options = yield* Effect.gen(function* () {
      if (rawOptions === null || rawOptions.forAWhile === null) return rawOptions
      const withShortcuts =
        customShortcuts === null
          ? rawOptions
          : {
              ...rawOptions,
              forAWhile: {
                ...rawOptions.forAWhile,
                principalGrantDurations: [...customShortcuts],
              },
            }
      if (gate.pages.rememberedKind === undefined || withShortcuts.forAWhile === null) return withShortcuts
      const rp = yield* RememberedPicks
      const active = yield* rp.activeForAgent(gate.module.id, record.agentId, now, principalId)
      if (active.length === 0) return withShortcuts
      const byKind = new Map(active.map((row) => [row.kind, row]))
      const candidates: Array<{ readonly key: string; readonly minutes: number; readonly uses: number; readonly kind: string; readonly signedAt: number }> = []
      for (const choice of offer?.choices ?? []) {
        const parsed = yield* Schema.decodeUnknownEffect(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown)))(choice.scope).pipe(Effect.option)
        if (Option.isNone(parsed)) continue
        const scopeWithLimit = { ...parsed.value, limit: { minutes: 1, uses: 1 } }
        const decoded = yield* Schema.decodeUnknownEffect(gate.pages.grantScopeJson)(JSON.stringify(scopeWithLimit)).pipe(Effect.option)
        if (Option.isNone(decoded)) continue
        const kind = gate.pages.rememberedKind(decoded.value)
        if (kind === null) continue
        const hit = byKind.get(kind)
        if (hit === undefined) continue
        const rememberedScope = yield* Schema.decodeEffect(gate.pages.grantScopeJson)(hit.scope).pipe(Effect.option)
        if (Option.isNone(rememberedScope)) continue
        const offeredWidth = withShortcuts.forAWhile.widths.find((w) => w.key === choice.width)
        if (offeredWidth === undefined) continue
        const maxMinutes = offeredWidth.cap?.minutes ?? choice.cap?.minutes ?? offer?.cap.minutes ?? rememberedScope.value.limit.minutes
        const maxUses = offeredWidth.cap?.uses ?? offeredWidth.uses ?? choice.cap?.uses ?? offer?.cap.uses ?? withShortcuts.forAWhile.uses
        candidates.push({
          key: choice.width,
          minutes: Math.min(rememberedScope.value.limit.minutes, maxMinutes),
          uses: Math.max(1, Math.min(rememberedScope.value.limit.uses, maxUses)),
          kind: hit.kind,
          signedAt: hit.signed_at,
        })
      }
      if (candidates.length === 0) return withShortcuts
      candidates.sort((a, b) => b.signedAt - a.signedAt)
      const [newest] = candidates
      if (newest === undefined) return withShortcuts
      return { ...withShortcuts, forAWhile: { ...withShortcuts.forAWhile, rememberedPick: newest } }
    })
    yield* expireTimedOutTurns(now)
    yield* purgeExpiredComms(now)
    const comms = yield* readCommsSnapshot("approval", record.id)
    const commsSettings = yield* readCommsSettings
    return {
      id: record.id,
      gate: gate.module.id,
      agentId: record.agentId,
      instanceId: record.instanceId,
      displayHint: record.displayHint,
      instanceBlockedUntil: Option.getOrNull(instanceBlockedUntil),
      status: statusOf(record.state),
      createdAt: record.state.createdAt,
      waiting: record.state._tag === "Pending" && (yield* (yield* ApprovalSignals).held(record.id)),
      deniedUntil: record.deniedUntil,
      denyReason: record.denyReason,
      expiredBy: state._tag === "Expired" ? (state.reason ?? null) : null,
      blockedUntil: Option.getOrNull(blockedUntil),
      intent: record.intentText,
      summary: gate.module.intentSummary(record.intent),
      ...(() => {
        const targetChips = gate.pages.targetChips?.(record.intent)
        return targetChips === undefined || targetChips.length === 0 ? {} : { targetChips }
      })(),
      ...(() => {
        const parts = gate.pages.requestSentence?.(record.intent)
        return parts === undefined ? {} : { parts }
      })(),
      view: gate.module.present.approval(record.intent),
      context: gate.pages.approvalContext(policy, record.intent, offer).slice(0, renderBounds.context),
      grantAction: offer?.action ?? null,
      grantCap: offer?.cap ?? null,
      grantWidths: offer?.choices.map((choice) => choice.width) ?? [],
      noGrant: gate.pages.noGrantReason(policy, record.intent),
      options,
      grant:
        created === undefined
          ? null
          : { id: created.id, text: gate.pages.grantText(created.scope), reach: gate.pages.grantReach(created.scope), expiresAt: grantExpiresAt(created) },
      settledBy,
      agentPending,
      group: others.length === 0 ? [] : [record.id, ...others],
      ...(batchIds.length === 0 ? {} : { batchIds, batchHasHighImpact, batchHeterogeneous }),
      repeatOf: Option.match(repeated, { onNone: () => null, onSome: (r) => ({ id: r.id, approvedAt: r.approvedAt ?? r.state.createdAt }) }),
      askContext,
      next: nextRequest(pending, record),
      afterDecision: yield* (yield* PersonSettings).forPrincipal(principalId).afterDecision,
      firstTime: { repos: yield* gate.pages.firstTargets(record), agent: !(yield* store.askedBefore(record.agentId, record.state.createdAt)) },
      sameAddressAsAgent: addressMatch(record.agentAddr, clientAddress(request, (yield* WebConfig).trustProxy)),
      previous: Option.match(previous, {
        onNone: () => null,
        onSome: (earlier) => ({
          approvedAt: earlier.approvedAt ?? earlier.state.createdAt,
          changes: gate.pages.intentChanges(earlier.intent, record.intent),
        }),
      }),
      vaultUrl: yield* vaultUrl,
      turnState: comms.turnState,
      turnCount: comms.turnCount,
      turnDeadline: comms.turnDeadline,
      questionDeliveredAt: comms.questionDeliveredAt,
      agentNote: comms.agentNote,
      interactive: comms.interactive,
      question: comms.question,
      reply: comms.reply,
      messages: comms.messages,
      agentNoteMaxChars: commsSettings.agentNoteMaxChars,
      defaultReplyTimeoutSeconds: commsSettings.defaultReplyTimeoutSeconds,
      orgMaxReplyTimeoutSeconds: commsSettings.orgMaxReplyTimeoutSeconds,
    }
  })

/**
 * GET /api/approval?id=…: one approval of any gate with the canonical
 * intent, the agent's queue, what changed since the last approval, and what
 * is a first: targets the person never approved anything on, an agent that
 * never asked before, and whether the page came from the agent's address.
 */
export const getApproval = (request: Request) =>
  respond(
    protectedRead(request, (session) =>
      Effect.gen(function* () {
        yield* expireOverdue
        yield* syncWhileBlocked
        const id = new URL(request.url).searchParams.get("id") ?? ""
        const principalId = effectivePrincipalId(session.principalId)
        const detail = yield* findApprovalOn(id, (gate, record) => detailOf(gate, record, request, principalId))
        if (Option.isNone(detail)) return yield* notFound
        return Response.json(detail.value)
      }),
    ),
  )

/** POST /api/approvals/deny: the person denies one approval of any gate. */
export const denyApprovalRoute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(DenyRequest, request)
      const fenceOpt = yield* Effect.serviceOption(GateFence)
      if (Option.isSome(fenceOpt) && (yield* fenceOpt.value.hasActiveReservation(`approval:${body.approvalId}`))) {
        return yield* new ApiError({ status: 409, message: "An approval decision is already in progress for this request." })
      }
      yield* expireOverdue
      const reason = stripInvisible(body.reason ?? "").trim()
      const denied = yield* findApprovalOn(body.approvalId, (gate) =>
        denyApproval(gate, body.approvalId, session.passkeyId, {
          reason: reason === "" ? null : reason,
          standing: body.standing ?? false,
        }).pipe(
          Effect.catchTags({
            ApprovalNotFound: () => Effect.fail(notFound),
            ApprovalConflict: () => Effect.fail(notPending),
            IllegalTransition: () => Effect.fail(notPending),
            DeadlinePassed: () => Effect.fail(notPending),
          }),
        ),
      )
      if (Option.isNone(denied)) return yield* notFound
      return Response.json({ ok: true })
    }),
  )

const selectionMoved = new ApiError({ status: 409, message: "scro no longer offers one of the names you picked. Read the approval again." })

/** Whether the approval page offers every one of `selected` now, at the width or the reach the person picked. */
const offersSelected = <T extends GateTypes>(
  gate: ServedGate<T, GateServices>,
  record: ApprovalRecordOf<T["intent"], T["grantScope"]>,
  policy: T["policy"],
  at: { readonly width: string } | { readonly reach: string },
  selected: ReadonlyArray<string>,
) =>
  Effect.map(selectionOf(gate, record, policy), (selection) => {
    const others = [...new Set(selected)].filter((value) => value !== selection?.axis.current)
    if (others.length === 0) return true
    if (selection === null || ("width" in at ? at.width !== selection.axis.width : at.reach !== selection.axis.reach)) return false
    return others.length < maxSelectedValues && others.every((value) => selection.values.some((offered) => offered.value === value))
  })

/**
 * POST /api/approvals/choose: the grant option the person picked on the
 * approval page, which the vault page's offer then names as `chosen`
 * (approval-options §6.9). Only a session writes it; it widens nothing, since
 * the vault page shows the reach and the person taps for it there.
 */
export const chooseRoute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(ChooseRequest, request)
      const chosen = yield* findApprovalOn(body.approvalId, (gate, record) =>
        Effect.gen(function* () {
          if (record.state._tag !== "Pending") return yield* notPending
          const { chosen } = body
          if (chosen !== null) {
            const prefixError = gate.pages.validChosenPrefix?.(record.intent, chosen.width, chosen.prefix)
            if (prefixError !== undefined) return yield* new ApiError({ status: 400, message: prefixError })
            const policy = yield* gate.policy
            if (chosen.selected !== undefined && !(yield* offersSelected(gate, record, policy, { width: chosen.width }, chosen.selected))) return yield* selectionMoved
            const offer = gate.pages.grantOffer(policy, record.intent, chosen)
            const opts = gate.pages.options(policy, record.intent)
            const offerChoiceCap = offer?.choices.find((c) => c.width === chosen.width)?.cap
            const widthCap = opts?.forAWhile?.widths.find((w) => w.key === chosen.width)?.cap ?? offerChoiceCap ?? offer?.cap
            const audienceOk = chosen.audience !== "group" || offer?.group !== undefined
            const usesOk =
              chosen.uses === undefined ||
              (widthCap !== undefined && chosen.uses >= 1 && chosen.uses <= widthCap.uses)
            const fits =
              offer !== null &&
              widthCap !== undefined &&
              offer.choices.some((c) => c.width === chosen.width) &&
              chosen.minutes >= 1 &&
              chosen.minutes <= widthCap.minutes &&
              usesOk &&
              audienceOk
            if (!fits) return yield* new ApiError({ status: 409, message: "The policy in force no longer offers this grant. Read the approval again." })
          }
          yield* (yield* gate.approvals).choose(record.id, chosen)
        }),
      )
      if (Option.isNone(chosen)) return yield* notFound
      return Response.json({ ok: true })
    }),
  )

/**
 * POST /api/approvals/stop-asking: saves the draft of option 3 at one reach,
 * the version in force plus the change the gate builds from the classified
 * action, for the person to sign on the vault page. A high-impact change
 * comes with its loosening lines and warnings, which the approval page shows
 * before the hand-off (approval-options §6.6).
 */
export const stopAskingRoute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(StopAskingRequest, request)
      const reply = yield* findApprovalOn(body.approvalId, (gate, record) =>
        Effect.gen(function* () {
          if (record.state._tag !== "Pending") return yield* notPending
          const inForce = yield* (yield* gate.policies).current
          if (body.selected !== undefined && !(yield* offersSelected(gate, record, inForce.policy, { reach: body.reach }, body.selected))) return yield* selectionMoved
          const policy = gate.pages.stopAsking(inForce.policy, record.intent, body.reach, body.machine, body.selected)
          if (policy === undefined) return yield* new ApiError({ status: 409, message: "This change no longer stops the asking. Read the approval again." })
          const highImpact = gate.policyPages.comparer().agentIssue(inForce.policy, policy)?._tag === "HighImpact"
          const review = policyReview(gate, inForce, policy, false)
          const standingDenies = yield* standingDeniesAgainst(gate, policy)
          const created = yield* storeDraft({ gate: gate.module.id, base: inForce.version, policy, proposal: null })
          const { draftId, vaultUrl } = yield* Effect.promise(() => created.json()).pipe(Effect.flatMap(Schema.decodeUnknownEffect(DraftCreated)), Effect.orDie)
          return {
            draftId,
            vaultUrl,
            highImpact,
            version: (inForce.version ?? 0) + 1,
            loosening: review.summary.loosening,
            warnings: [...review.loopholes, ...review.ruleWarnings].map((w) => `${w.change}: ${loopholeText(w.loophole)}`),
            standingDenies,
          }
        }),
      )
      if (Option.isNone(reply)) return yield* notFound
      return Response.json(reply.value)
    }),
  )

/**
 * POST /api/approvals/end: End on the Now page for an approved request the
 * agent has not sent yet (C226). It narrows access, so a session is enough.
 */
export const endApprovalRoute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(ApprovalIdRequest, request)
      yield* expireOverdue
      const ended = yield* findApprovalOn(body.approvalId, (gate, record) => endApproved(gate, record, "person", session.passkeyId))
      if (Option.isNone(ended)) return yield* notFound
      if (!ended.value) return yield* new ApiError({ status: 409, message: "The agent sent it already, or it ended. Reload the page." })
      return Response.json({ ok: true })
    }),
  )

/**
 * POST /api/approvals/ask-again: "Ask me again" on the Now page ends a deny
 * that stands for an hour (C226). The request then asks, so a session is enough.
 */
export const askAgainRoute = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { session, body } = yield* readAuthenticatedJson(ApprovalIdRequest, request)
      const ended = yield* findApprovalOn(body.approvalId, (gate, record) => askAgain(gate, record, session.passkeyId))
      if (Option.isNone(ended)) return yield* notFound
      if (!ended.value) return yield* new ApiError({ status: 409, message: "This deny already ended. Reload the page." })
      return Response.json({ ok: true })
    }),
  )

/** POST /api/approvals/{id}/ask: sends a non-destructive question to the agent for this pending approval. */
export const askApprovalRoute = (request: Request, id: string) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(PersonAskBody, request)
      const res = yield* Effect.result(
        personAsk({ targetKind: "approval", targetId: id, text: body.text }),
      )
      if (res._tag === "Failure") return commsJsonError(res.failure)
      return Response.json(res.success)
    }),
  )

/** POST /api/approvals/{id}/cancel-ask: cancels an active question and returns the approval to `waiting_for_person`. */
export const cancelAskApprovalRoute = (request: Request, id: string) =>
  respond(
    Effect.gen(function* () {
      yield* readAuthenticatedJson(Schema.Unknown, request)
      const res = yield* Effect.result(personCancelAsk({ targetKind: "approval", targetId: id }))
      if (res._tag === "Failure") return commsJsonError(res.failure)
      return Response.json(res.success)
    }),
  )

/** POST /api/bundles/{kind}/{id}/ask: sends a whole-bundle question to the agent. */
export const askBundleRoute = (request: Request, kind: "proposals" | "activations", id: string) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(PersonAskBody, request)
      const targetKind = kind === "proposals" ? "bundle_proposal" : "bundle_activation"
      const res = yield* Effect.result(personAsk({ targetKind, targetId: id, text: body.text }))
      if (res._tag === "Failure") return commsJsonError(res.failure)
      return Response.json(res.success)
    }),
  )

/** POST /api/bundles/{kind}/{id}/cancel-ask: cancels an active whole-bundle question. */
export const cancelAskBundleRoute = (request: Request, kind: "proposals" | "activations", id: string) =>
  respond(
    Effect.gen(function* () {
      yield* readAuthenticatedJson(Schema.Unknown, request)
      const targetKind = kind === "proposals" ? "bundle_proposal" : "bundle_activation"
      const res = yield* Effect.result(personCancelAsk({ targetKind, targetId: id }))
      if (res._tag === "Failure") return commsJsonError(res.failure)
      return Response.json(res.success)
    }),
  )
