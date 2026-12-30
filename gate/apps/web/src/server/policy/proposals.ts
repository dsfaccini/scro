/**
 * Proposals (D8) to the policy of any served gate (C74): an agent's edits,
 * which change nothing until a person signs them on the vault page. Each
 * proposal names a version of its own gate's policy; the list and the pages
 * hold every gate's.
 */
import {
  applicableEditsWith,
  applyEditSubsetWith,
  type GateTypes,
  type ProposalEvent,
  proposalTransition,
  type ShadowWarning,
  stripInvisible,
} from "@scro/core"
import { maxProposalReasonLength } from "@scro/core/github"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { ProposalDraftRequest, ProposalIdRequest, ProposalRejectRequest, ProposalReviewRequest } from "../../lib/api"
import type { AgentProposalIssueOf, PolicyComparer, ServedGate } from "../authorize/served-gate"
import { randomBase64Url } from "../crypto"
import { Audit } from "../audit"
import { everyGate, Gates, type GateServices } from "../gate-registry"
import { ApiError, respond } from "../http"
import { protectedRead, readAuthenticatedJson, readLocalMeta } from "../sessions"
import { refuseHeldDraft, standingDeniesAgainst } from "../approvals/standing-denies"
import { chosenEdits, gatherEvidence } from "./evidence"
import { enrichReview, storeDraft } from "./handlers"
import type { StoredProposalOf } from "./proposal-store"
import { closedProposal, staleProposal } from "./sign"

/** Open proposals one agent may have at once, on every gate. */
export const maxOpenProposalsPerAgent = 5
/** Proposals one agent may make per hour on every gate, applied and rejected ones included. */
export const maxProposalsPerAgentPerHour = 10

const hourMillis = 60 * 60 * 1000

/** A new proposal's id. Its prefix keeps a leading `-` out, which a command line reads as a flag. */
const newProposalId = Effect.map(randomBase64Url(16), (random) => `prp_${random}`)

export class ProposalRateLimited extends Schema.TaggedError<ProposalRateLimited>()("ProposalRateLimited", {
  message: Schema.String,
}) {}

export class InvalidProposal extends Schema.TaggedError<InvalidProposal>()("InvalidProposal", {
  message: Schema.String,
}) {}

export class StaleBaseProposal extends Schema.TaggedError<StaleBaseProposal>()("StaleBaseProposal", {
  message: Schema.String,
}) {}

/**
 * Why `issue` refuses a proposal carrying `editCount` edits: `TooLarge` always
 * refuses (the review cannot show what the proposal changes); any `HighImpact`
 * change is allowed only as a single-edit proposal so a red edit never hides
 * inside a larger proposal.
 */
const ownerOnlyHighImpact = (issue: AgentProposalIssueOf): boolean =>
  issue._tag === "HighImpact" && (issue.kind === "grant-cap" || issue.kind === "chatops-scope")

const refusalForIssue = (issue: AgentProposalIssueOf, editCount: number): string | undefined => {
  if (issue._tag === "TooLarge") {
    return "scro could not compare this proposal within its work budget. Propose fewer edits at a time."
  }
  if (ownerOnlyHighImpact(issue)) {
    return `scro refused the proposal: ${issue.change}.`
  }
  if (editCount > 1) {
    return `scro refused the proposal: ${issue.change}. A proposal with a high-impact change may carry only that one edit; propose it on its own.`
  }
  return undefined
}

const shadowKey = (w: ShadowWarning): string =>
  `${w.ruleText}\u0000${w.shadowedByText}\u0000${w.addFields.map((f) => `${f.field}=${f.value}`).join(",")}`

/** Incomparable shadow warnings introduced by `next` that were not already present on `inForce`. */
const newShadowWarnings = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  inForce: T["policy"],
  next: T["policy"],
): ReadonlyArray<ShadowWarning> => {
  const fn = gate.policyPages.shadowWarnings
  if (fn === undefined) return []
  const after = fn(next)
  if (after.length === 0) return []
  const before = new Set(fn(inForce).map(shadowKey))
  return after.filter((w) => !before.has(shadowKey(w)))
}

/** Fails when `agentId` has too many open proposals, or made too many in the last hour. */
const withinLimits = <T extends GateTypes, R>(gate: ServedGate<T, R>, agentId: string, now: number) =>
  Effect.gen(function* () {
    const proposals = yield* gate.proposals
    if ((yield* proposals.countOpen(agentId)) >= maxOpenProposalsPerAgent) {
      return yield* new ProposalRateLimited({
        message: `${maxOpenProposalsPerAgent} proposals from this agent are open. Wait until the person applies or rejects one, or withdraw an open proposal.`,
      })
    }
    if ((yield* proposals.countSince(agentId, now - hourMillis)) >= maxProposalsPerAgentPerHour) {
      return yield* new ProposalRateLimited({
        message: `This agent made ${maxProposalsPerAgentPerHour} proposals in the last hour. Try again later.`,
      })
    }
  })

/**
 * Records a policy change an agent proposes to `gate`'s policy (D8). It
 * changes nothing until a person signs it on the approver device. The edits
 * apply to the gate's version in force now; `reason` is stored with
 * invisible characters stripped (D29). The agent HTTP endpoint calls this
 * with the agent id the broker vouches for (D33). Any `HighImpact` change is
 * accepted only as a single-edit proposal (guarded by red confirmation on the
 * review); `TooLarge` is refused.
 */
export const createProposal = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  agentId: string,
  change: ReadonlyArray<T["edit"]>,
  reason: string,
  instanceId: string | null = null,
) =>
  Effect.gen(function* () {
    const text = stripInvisible(reason).trim()
    if (text.length === 0 || text.length > maxProposalReasonLength) {
      return yield* new InvalidProposal({ message: `Give a reason of 1 to ${maxProposalReasonLength} characters` })
    }
    if (gate.policyPages.checkProposal !== undefined) {
      const problem = yield* gate.policyPages.checkProposal(change)
      if (problem !== undefined) return yield* new InvalidProposal({ message: problem })
    }
    const proposals = yield* gate.proposals
    const policies = yield* gate.policies
    const sql = yield* SqlClient.SqlClient
    const comparer = gate.policyPages.comparer()
    // Evidence reads the network, so it is gathered before the transaction, for edits that apply to the policy in force.
    yield* withinLimits(gate, agentId, yield* Clock.currentTimeMillis)
    const seen = yield* policies.current
    const applies = Result.isSuccess(gate.policyPages.applyEdits(seen.policy, change))
    const evidence = !applies
      ? undefined
      : yield* gatherEvidence(gate, { agentId, inForce: seen.policy, edits: change }).pipe(
          Effect.mapError((refused) => new InvalidProposal({ message: `scro refused the proposal: ${refused.message}.` })),
        )
    const created = yield* Effect.gen(function* () {
      const now = yield* Clock.currentTimeMillis
      yield* withinLimits(gate, agentId, now)
      const inForce = yield* policies.current
      if ((evidence !== undefined || !applies) && inForce.version !== seen.version) {
        return yield* new InvalidProposal({ message: "The policy changed while scro checked the proposal. Propose it again." })
      }
      const policy = yield* Effect.fromResult(gate.policyPages.applyEdits(inForce.policy, change)).pipe(
        Effect.mapError(
          (conflict) =>
            new InvalidProposal({
              message: conflict.edit === null ? conflict.message : `Edit ${conflict.edit + 1}: ${conflict.message}`,
            }),
        ),
      )
      const issue = comparer.agentIssue(inForce.policy, policy)
      const refused = issue === undefined ? undefined : refusalForIssue(issue, change.length)
      if (refused !== undefined) return yield* new InvalidProposal({ message: refused })
      const id = yield* newProposalId
      yield* proposals.insert({
        id,
        agentId,
        instanceId,
        reason: text,
        edits: change,
        policy,
        state: { _tag: "Open", createdAt: now, base: inForce.version },
      })
      return { id, base: inForce.version, inForce: inForce.policy, policy }
    }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
    return {
      id: created.id,
      base: created.base,
      noEffect: comparer.noEffect(created.inForce, created.policy, change),
      shadowWarnings: newShadowWarnings(gate, created.inForce, created.policy),
    }
  })

const formatVersion = (version: number | null) => (version === null ? "null (default policy)" : String(version))

const staleBaseMessage = (baseVersion: number | null, currentVersion: number | null) =>
  `Stale baseVersion: you submitted baseVersion ${formatVersion(baseVersion)}, but version ${formatVersion(currentVersion)} is in force. Read the current policy with scro policy show --json and try again.`

/**
 * Records a policy change an agent proposes as a desired policy JSON document
 * against an exact `baseVersion`. Lowers the delta into existing typed edits,
 * then enforces all proposal invariants (edit limits, `checkProposal`, rate
 * limits, `applyEdits`, high-impact single-edit rule, and `TooLarge` budget).
 */
export const createProposalFromPolicy = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  agentId: string,
  baseVersion: number | null,
  desired: T["policy"],
  reason: string,
  instanceId: string | null = null,
) =>
  Effect.gen(function* () {
    const text = stripInvisible(reason).trim()
    if (text.length === 0 || text.length > maxProposalReasonLength) {
      return yield* new InvalidProposal({ message: `Give a reason of 1 to ${maxProposalReasonLength} characters` })
    }
    const proposals = yield* gate.proposals
    const policies = yield* gate.policies
    const sql = yield* SqlClient.SqlClient

    const initial = yield* policies.current
    if (initial.version !== baseVersion) {
      return yield* new StaleBaseProposal({ message: staleBaseMessage(baseVersion, initial.version) })
    }
    const lowered = yield* Effect.fromResult(gate.policyPages.lowerDesiredPolicy(initial.policy, desired)).pipe(
      Effect.mapError((message) => new InvalidProposal({ message })),
    )
    if (lowered.length > 50) {
      return yield* new InvalidProposal({
        message: `Desired policy produces ${lowered.length} edits, which exceeds the 50-edit limit per proposal.`,
      })
    }
    const change = yield* Schema.decodeUnknownEffect(gate.policyPages.editsSchema, { onExcessProperty: "error" })(lowered).pipe(
      Effect.mapError((error) => new InvalidProposal({ message: `Lowered edits are invalid: ${error.message}` })),
    )
    if (gate.policyPages.checkProposal !== undefined) {
      const problem = yield* gate.policyPages.checkProposal(change)
      if (problem !== undefined) return yield* new InvalidProposal({ message: problem })
    }
    const comparer = gate.policyPages.comparer()
    const created = yield* Effect.gen(function* () {
      const now = yield* Clock.currentTimeMillis
      yield* withinLimits(gate, agentId, now)
      const inForce = yield* policies.current
      if (inForce.version !== baseVersion) {
        return yield* new StaleBaseProposal({ message: staleBaseMessage(baseVersion, inForce.version) })
      }
      const policy = yield* Effect.fromResult(gate.policyPages.applyEdits(inForce.policy, change)).pipe(
        Effect.mapError(
          (conflict) =>
            new InvalidProposal({
              message: conflict.edit === null ? conflict.message : `Edit ${conflict.edit + 1}: ${conflict.message}`,
            }),
        ),
      )
      const issue = comparer.agentIssue(inForce.policy, policy)
      const refused = issue === undefined ? undefined : refusalForIssue(issue, change.length)
      if (refused !== undefined) return yield* new InvalidProposal({ message: refused })
      const id = yield* newProposalId
      yield* proposals.insert({
        id,
        agentId,
        instanceId,
        reason: text,
        edits: change,
        policy,
        state: { _tag: "Open", createdAt: now, base: inForce.version },
      })
      return { id, base: inForce.version, inForce: inForce.policy, policy }
    }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
    return {
      id: created.id,
      base: created.base,
      edits: change,
      noEffect: comparer.noEffect(created.inForce, created.policy, change),
      shadowWarnings: newShadowWarnings(gate, created.inForce, created.policy),
    }
  })

const policyTargetScope = (gateId: string, base: number | null) => `policy:${gateId}:${base ?? "init"}`

/**
 * Whether `pending_commits` holds an uncommitted/in-flight `policy.finish`
 * Class 1 reservation for `gateId` at `base`. Proposal withdrawal, rebase, and
 * reject must fail with 409 while such a reservation is active so the
 * authorized proxy commit can finish Tx #2 / redo cleanly without fencing Gate.
 */
export const hasActivePolicyFinishReservation = (
  sql: SqlClient.SqlClient,
  gateId: string,
  base: number | null,
): Effect.Effect<boolean> => {
  const scope = policyTargetScope(gateId, base)
  return sql`
    SELECT commit_id
    FROM pending_commits
    WHERE state IN ('prepared', 'staged_unpublished')
      AND op_kind = 'policy.finish'
      AND target_scope = ${scope}
    LIMIT 1
  `.pipe(
    Effect.map((rows) => rows.length > 0),
    Effect.orDie,
  )
}

/**
 * Fails with 409 inside the caller's write transaction if Gate is paused/fenced
 * (`reset_pending` / `fenced`) or an active `policy.finish` Class 1 reservation
 * targets `(gateId, base)`.
 */
const assertNoPolicyFinishConflict = (sql: SqlClient.SqlClient, gateId: string, base: number | null) =>
  Effect.gen(function* () {
    const latestMeta = yield* readLocalMeta
    if (latestMeta.enforcementMode === "reset_pending" || latestMeta.enforcementMode === "fenced") {
      return yield* new ApiError({
        status: 409,
        message: "Gate is paused or fenced; retry once recovery finishes.",
      })
    }
    if (yield* hasActivePolicyFinishReservation(sql, gateId, base)) {
      return yield* new ApiError({
        status: 409,
        message: "A policy signing commit is in flight for this policy version; retry shortly.",
      })
    }
  })

const notOwnedProposal = new ApiError({ status: 404, message: "No such proposal for this agent" })

const proposedBy = (
  caller: { readonly agentId: string; readonly instanceId?: string | undefined },
  proposal: { readonly agentId: string; readonly instanceId: string | null },
) => proposal.agentId === caller.agentId.toLowerCase() && proposal.instanceId === (caller.instanceId ?? null)

/**
 * Atomically withdraws one open proposal owned by the verified calling agent
 * (matching both `agentId` and `instanceId`). Returns 404 without revealing
 * proposal details to any non-owner. Retrying withdrawal on an already
 * withdrawn proposal owned by the caller is idempotent (200); finalized
 * (`Applied` or `Rejected`) proposals return 409.
 */
export const withdrawAgentProposal = (
  caller: { readonly agentId: string; readonly instanceId?: string | undefined },
  id: string,
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    for (const served of yield* Gates) {
      const result = yield* served.use((gate) =>
        Effect.gen(function* () {
          const store = yield* gate.proposals
          const existing = yield* store.find(id)
          if (Option.isNone(existing)) return Option.none<{ readonly gate: string; readonly proposal: StoredProposalOf<unknown, unknown> }>()
          if (!proposedBy(caller, existing.value)) return yield* notOwnedProposal
          const settled = yield* Effect.gen(function* () {
            const latestOpt = yield* store.find(id)
            if (Option.isNone(latestOpt) || !proposedBy(caller, latestOpt.value)) return yield* notOwnedProposal
            const current = latestOpt.value
            if (current.state._tag === "Withdrawn") return current
            if (current.state._tag !== "Open") {
              const label = current.state._tag === "Applied" ? "applied" : "rejected"
              return yield* new ApiError({ status: 409, message: `Cannot withdraw proposal ${id}: it is already ${label}` })
            }
            yield* assertNoPolicyFinishConflict(sql, gate.module.id, current.state.base)
            const now = yield* Clock.currentTimeMillis
            const next = yield* Effect.fromResult(proposalTransition(current.state, { _tag: "Withdraw", at: now })).pipe(
              Effect.mapError(() => new ApiError({ status: 409, message: `Cannot withdraw proposal ${id}: it is already closed` })),
            )
            const updated = yield* store.update(id, next, current.policy)
            if (!updated) {
              const after = yield* store.find(id)
              if (Option.isSome(after) && proposedBy(caller, after.value) && after.value.state._tag === "Withdrawn") {
                return after.value
              }
              return yield* new ApiError({ status: 409, message: "This proposal changed before it could be withdrawn" })
            }
            yield* audit.record({
              kind: "proposal.withdraw",
              gate: gate.module.id,
              agentId: caller.agentId,
              data: {
                proposalId: id,
                base: current.state.base,
                ...(caller.instanceId === undefined ? {} : { instanceId: caller.instanceId }),
              },
            })
            return { ...current, state: next }
          }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
          return Option.some({ gate: gate.module.id, proposal: settled })
        }),
      )
      if (Option.isSome(result)) return result.value
    }
    return yield* notOwnedProposal
  })

const notFound = new ApiError({ status: 404, message: "No such proposal" })

const isStale = <P, E>(proposal: StoredProposalOf<P, E>, version: number | null) =>
  proposal.state._tag === "Open" && proposal.state.base !== version

const summary = <P, E>(gate: string, proposal: StoredProposalOf<P, E>, version: number | null) => ({
  id: proposal.id,
  gate,
  agentId: proposal.agentId,
  reason: proposal.reason,
  state: proposal.state,
  stale: isStale(proposal, version),
})

/** The proposal with this id on whichever served gate holds it, or `404`. */
export const findProposalOn = <A, E, R>(
  id: string,
  f: <T extends GateTypes>(gate: ServedGate<T, GateServices>, proposal: StoredProposalOf<T["policy"], T["edit"]>) => Effect.Effect<A, E, R>,
) =>
  Effect.gen(function* () {
    for (const served of yield* Gates) {
      const found = yield* served.use((gate) =>
        Effect.map(
          Effect.flatMap(gate.proposals, (store) => store.find(id)),
          Option.map((proposal) => f(gate, proposal)),
        ),
      )
      if (Option.isSome(found)) return yield* found.value
    }
    return yield* notFound
  })

/** Applies `event` to one of `gate`'s proposals and stores it, or fails with the client error it maps to. */
export const transitionProposal = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  proposal: StoredProposalOf<T["policy"], T["edit"]>,
  event: ProposalEvent,
  policy: T["policy"] = proposal.policy,
) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    if (proposal.state._tag === "Open") {
      yield* assertNoPolicyFinishConflict(sql, gate.module.id, proposal.state.base)
      if (event._tag === "Rebase" && event.base !== proposal.state.base) {
        yield* assertNoPolicyFinishConflict(sql, gate.module.id, event.base)
      }
    }
    const next = yield* Effect.fromResult(proposalTransition(proposal.state, event)).pipe(
      Effect.mapError((error) => (error._tag === "StaleProposal" ? staleProposal : closedProposal)),
    )
    const updated = yield* (yield* gate.proposals).update(proposal.id, next, policy)
    if (!updated) return yield* closedProposal
  })

/** GET /api/proposals: every gate's proposals, newest first. */
export const listProposals = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        const perGate = yield* everyGate((gate) =>
          Effect.gen(function* () {
            const { version } = yield* (yield* gate.policies).current
            return (yield* (yield* gate.proposals).list).map((p) => summary(gate.module.id, p, version))
          }),
        )
        return Response.json({ proposals: perGate.flat().toSorted((a, b) => b.state.createdAt - a.state.createdAt) })
      }),
    ),
  )

/**
 * The policy the accepted edits make of the policy in force, or the client
 * error: `chosen` must be edits that apply in order, cannot hit `TooLarge`,
 * and cannot combine a high-impact change with other edits.
 */
const acceptedPolicy = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  inForce: T["policy"],
  proposal: StoredProposalOf<T["policy"], T["edit"]>,
  chosen: ReadonlyArray<number>,
  comparer: PolicyComparer<T["policy"], T["edit"]>,
) =>
  Effect.gen(function* () {
    if (chosen.length === 0) return yield* new ApiError({ status: 400, message: "Pick at least one edit to apply, or reject the proposal." })
    const policy = applyEditSubsetWith(gate.policyPages.applyEdits, inForce, proposal.edits, chosen)
    if (Result.isFailure(policy)) {
      const { edit, message } = policy.failure
      return yield* new ApiError({
        status: 400,
        message:
          edit === null
            ? `These edits together do not make a valid policy: ${message}`
            : `Edit ${edit + 1} does not apply without the edits you left out: ${message}`,
      })
    }
    const issue = comparer.agentIssue(inForce, policy.success)
    if (issue?._tag === "TooLarge") {
      return yield* new ApiError({
        status: 400,
        message: "scro could not check these edits within its work budget. Pick fewer edits, or reject the proposal.",
      })
    }
    if (issue !== undefined && ownerOnlyHighImpact(issue)) {
      return yield* new ApiError({
        status: 400,
        message: `scro refused the proposal: ${issue.change}.`,
      })
    }
    if (issue !== undefined && chosen.length > 1) {
      return yield* new ApiError({
        status: 400,
        message: `Without the edits you left out, ${issue.change}. A proposal with a high-impact change may carry only that one edit. Pick only that edit, or reject the proposal.`,
      })
    }
    return policy.success
  })

/**
 * High-impact change in `policy` over `inForce`, shown in red under "Only you
 * can make this change" until the person confirms. Because a high-impact
 * proposal carries only that one edit, the line is that edit's text (falling
 * back to `issue.change`).
 */
const highImpactInRed = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  comparer: PolicyComparer<T["policy"], T["edit"]>,
  inForce: T["policy"],
  policy: T["policy"],
  edits: ReadonlyArray<T["edit"]>,
): ReadonlyArray<string> => {
  const issue = comparer.agentIssue(inForce, policy)
  if (issue === undefined || issue._tag === "TooLarge") return []
  const [only] = edits
  return edits.length === 1 && only !== undefined ? [gate.policyPages.editText(only)] : [issue.change]
}

/** What the chosen edits change in effect beyond the policy diff (`PolicyPages.proposalReach`), shown in red. */
const reachOf = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  inForce: T["policy"],
  proposal: StoredProposalOf<T["policy"], T["edit"]>,
  chosen: ReadonlyArray<number>,
) => gate.policyPages.proposalReach?.({ inForce, edits: chosenEdits(proposal, chosen) }) ?? Effect.succeed([])

/** The review, the edits without effect (by proposal index), and the lines in red requiring confirmation: a high-impact edit and its `reach`. */
const reviewOf = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  comparer: PolicyComparer<T["policy"], T["edit"]>,
  inForce: T["policy"],
  policy: T["policy"],
  proposal: StoredProposalOf<T["policy"], T["edit"]>,
  chosen: ReadonlyArray<number>,
  reach: ReadonlyArray<string>,
) => {
  const edits = chosenEdits(proposal, chosen)
  return {
    review: enrichReview(gate, inForce, policy, comparer.review(inForce, policy).json),
    noEffect: comparer.noEffect(inForce, policy, edits).flatMap((i) => {
      const index = chosen[i]
      return index === undefined ? [] : [index]
    }),
    inRed: [...highImpactInRed(gate, comparer, inForce, policy, edits), ...reach],
  }
}

const detailOf = <T extends GateTypes>(gate: ServedGate<T, GateServices>, proposal: StoredProposalOf<T["policy"], T["edit"]>) =>
  Effect.gen(function* () {
    const inForce = yield* (yield* gate.policies).current
    const current = proposal.state._tag === "Open" && !isStale(proposal, inForce.version)
    // One budget for every comparison: an agent's proposal may cost this request only so much (spar-06 §1).
    const comparer = gate.policyPages.comparer()
    const applicable = current ? applicableEditsWith(gate.policyPages.applyEdits, inForce.policy, proposal.edits) : undefined
    const reviewed =
      applicable === undefined || applicable.applied.length === 0
        ? undefined
        : reviewOf(
            gate,
            comparer,
            inForce.policy,
            applicable.policy,
            proposal,
            applicable.applied,
            yield* reachOf(gate, inForce.policy, proposal, applicable.applied),
          )
    const standingDenies = applicable === undefined || reviewed === undefined ? [] : yield* standingDeniesAgainst(gate, applicable.policy)
    return Response.json({
      version: inForce.version,
      proposal: { ...summary(gate.module.id, proposal, inForce.version), edits: proposal.edits },
      editLines: proposal.edits.map(gate.policyPages.editText),
      review: reviewed === undefined ? null : { ...reviewed.review, standingDenies },
      noEffect: reviewed?.noEffect ?? [],
      inRed: reviewed?.inRed ?? [],
      conflicts: applicable?.conflicts ?? [],
    })
  })

/**
 * GET /api/proposal?id=…: one proposal of any gate, and while it is open
 * and not stale, which of its edits apply to the gate's policy in force
 * (`conflicts` names the others), the review of all that apply, and the
 * edits without effect.
 */
export const getProposal = (request: Request) =>
  respond(
    protectedRead(request, () =>
      Effect.gen(function* () {
        return yield* findProposalOn(new URL(request.url).searchParams.get("id") ?? "", detailOf)
      }),
    ),
  )

/**
 * POST /api/proposals/review: what signing only the chosen edits would
 * change. Applies nothing.
 */
export const reviewProposalEdits = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(ProposalReviewRequest, request)
      return yield* findProposalOn(body.proposalId, (gate, proposal) =>
        Effect.gen(function* () {
          if (proposal.state._tag !== "Open") return yield* closedProposal
          const inForce = yield* (yield* gate.policies).current
          if (isStale(proposal, inForce.version)) return yield* staleProposal
          const comparer = gate.policyPages.comparer()
          const policy = yield* acceptedPolicy(gate, inForce.policy, proposal, body.edits, comparer)
          const reviewed = reviewOf(gate, comparer, inForce.policy, policy, proposal, body.edits, yield* reachOf(gate, inForce.policy, proposal, body.edits))
          return Response.json({ ...reviewed, review: { ...reviewed.review, standingDenies: yield* standingDeniesAgainst(gate, policy) } })
        }),
      )
    }),
  )

/**
 * POST /api/proposals/rebase: applies the proposal's edits again to its
 * gate's version in force, keeping each one that still applies; the page
 * then names the others. When none applies, only reject is left.
 */
export const rebaseProposal = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(ProposalIdRequest, request)
      const sql = yield* SqlClient.SqlClient
      yield* findProposalOn(body.proposalId, (gate, proposal) =>
        Effect.gen(function* () {
          const inForce = yield* (yield* gate.policies).current
          const applicable = applicableEditsWith(gate.policyPages.applyEdits, inForce.policy, proposal.edits)
          if (applicable.applied.length === 0) {
            const first = applicable.conflicts[0]?.message ?? "no edit applies"
            return yield* new ApiError({
              status: 409,
              message: `No edit of the proposal applies to the policy in force (${first}). Reject it.`,
            })
          }
          const policy = applicable.policy
          // The policy in force changed, so the proposal may now hit TooLarge or carry a high-impact edit alongside others.
          const issue = gate.policyPages.comparer().agentIssue(inForce.policy, policy)
          if (issue?._tag === "TooLarge") {
            return yield* new ApiError({
              status: 409,
              message: "On the policy in force, scro could not check the proposal within its work budget. Reject the proposal.",
            })
          }
          if (issue !== undefined && ownerOnlyHighImpact(issue)) {
            return yield* new ApiError({
              status: 409,
              message: `On the policy in force, ${issue.change}. Reject the proposal.`,
            })
          }
          if (issue !== undefined && applicable.applied.length > 1) {
            return yield* new ApiError({
              status: 409,
              message: `On the policy in force, ${issue.change}. A proposal with a high-impact change may carry only that one edit. Reject the proposal.`,
            })
          }
          yield* transitionProposal(gate, proposal, { _tag: "Rebase", base: inForce.version }, policy)
        }),
      ).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
      return Response.json({ ok: true })
    }),
  )

/**
 * POST /api/proposals/reject: closes the proposal, with an optional reason the
 * agent reads. Rejecting widens nothing, so a session suffices.
 */
export const rejectProposal = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(ProposalRejectRequest, request)
      const reason = stripInvisible(body.reason ?? "").trim()
      const sql = yield* SqlClient.SqlClient
      yield* findProposalOn(body.proposalId, (gate, proposal) =>
        Effect.gen(function* () {
          yield* transitionProposal(gate, proposal, {
            _tag: "Reject",
            at: yield* Clock.currentTimeMillis,
            ...(reason === "" ? {} : { reason }),
          })
        }),
      ).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
      return Response.json({ ok: true })
    }),
  )

/**
 * POST /api/proposals/draft: a draft of the chosen edits of the proposal (by
 * default every one that applies) as its gate's next version, for the vault
 * page to sign; the signed change names them.
 */
export const createProposalDraft = (request: Request) =>
  respond(
    Effect.gen(function* () {
      const { body } = yield* readAuthenticatedJson(ProposalDraftRequest, request)
      return yield* findProposalOn(body.proposalId, (gate, proposal) =>
        Effect.gen(function* () {
          if (proposal.state._tag !== "Open") return yield* closedProposal
          const inForce = yield* (yield* gate.policies).current
          if (isStale(proposal, inForce.version)) return yield* staleProposal
          const edits = body.edits ?? applicableEditsWith(gate.policyPages.applyEdits, inForce.policy, proposal.edits).applied
          const policy = yield* acceptedPolicy(gate, inForce.policy, proposal, edits, gate.policyPages.comparer())
          if (gate.policyPages.checkProposal !== undefined) {
            const problem = yield* gate.policyPages.checkProposal(chosenEdits(proposal, edits))
            if (problem !== undefined) return yield* new ApiError({ status: 400, message: problem })
          }
          yield* refuseHeldDraft(gate, policy)
          const evidence = yield* gatherEvidence(gate, {
            agentId: proposal.agentId,
            inForce: inForce.policy,
            edits: chosenEdits(proposal, edits),
          }).pipe(Effect.mapError((refused) => new ApiError({ status: 409, message: `scro cannot sign this proposal now: ${refused.message}.` })))
          return yield* storeDraft({
            gate: gate.module.id,
            base: proposal.state.base,
            policy,
            proposal: { id: proposal.id, edits, all: edits.length === proposal.edits.length, ...(evidence === undefined ? {} : { evidence }) },
          })
        }),
      )
    }),
  )
