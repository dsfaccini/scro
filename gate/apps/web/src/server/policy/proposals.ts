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
  stripInvisible,
} from "@scro/core"
import { maxProposalReasonLength } from "@scro/core/github"
import { Clock, Effect, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { ProposalDraftRequest, ProposalIdRequest, ProposalRejectRequest, ProposalReviewRequest } from "../../lib/api"
import type { AgentProposalIssueOf, PolicyComparer, ServedGate } from "../authorize/served-gate"
import { randomBase64Url } from "../crypto"
import { everyGate, Gates, type GateServices } from "../gate-registry"
import { ApiError, respond } from "../http"
import { protectedRead, readAuthenticatedJson } from "../sessions"
import { refuseHeldDraft, standingDeniesAgainst } from "../approvals/standing-denies"
import { storeDraft } from "./handlers"
import type { StoredProposalOf } from "./proposal-store"
import { closedProposal, staleProposal } from "./sign"

/** Open proposals one agent may have at once, on every gate. */
export const maxOpenProposalsPerAgent = 5
/** Proposals one agent may make per hour on every gate, applied and rejected ones included. */
export const maxProposalsPerAgentPerHour = 10

const hourMillis = 60 * 60 * 1000

export class ProposalRateLimited extends Schema.TaggedError<ProposalRateLimited>()("ProposalRateLimited", {
  message: Schema.String,
}) {}

export class InvalidProposal extends Schema.TaggedError<InvalidProposal>()("InvalidProposal", {
  message: Schema.String,
}) {}

/**
 * Why `issue` refuses a proposal carrying `editCount` edits: `TooLarge` always
 * refuses (the review cannot show what the proposal changes); any `HighImpact`
 * change is allowed only as a single-edit proposal so a red edit never hides
 * inside a larger proposal.
 */
const refusalForIssue = (issue: AgentProposalIssueOf, editCount: number): string | undefined => {
  if (issue._tag === "TooLarge") {
    return "scro could not compare this proposal within its work budget. Propose fewer edits at a time."
  }
  if (issue.kind === "grant-cap") {
    return `scro refused the proposal: ${issue.change}.`
  }
  if (editCount > 1) {
    return `scro refused the proposal: ${issue.change}. A proposal with a high-impact change may carry only that one edit; propose it on its own.`
  }
  return undefined
}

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
    const created = yield* Effect.gen(function* () {
      const now = yield* Clock.currentTimeMillis
      if ((yield* proposals.countOpen(agentId)) >= maxOpenProposalsPerAgent) {
        return yield* new ProposalRateLimited({
          message: `${maxOpenProposalsPerAgent} proposals from this agent are open. Wait until the person applies or rejects one.`,
        })
      }
      if ((yield* proposals.countSince(agentId, now - hourMillis)) >= maxProposalsPerAgentPerHour) {
        return yield* new ProposalRateLimited({
          message: `This agent made ${maxProposalsPerAgentPerHour} proposals in the last hour. Try again later.`,
        })
      }
      const inForce = yield* policies.current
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
      const id = yield* randomBase64Url(16)
      yield* proposals.insert({
        id,
        agentId,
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
    }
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
    const next = yield* Effect.fromResult(proposalTransition(proposal.state, event)).pipe(
      Effect.mapError((error) => (error._tag === "StaleProposal" ? staleProposal : closedProposal)),
    )
    yield* (yield* gate.proposals).update(proposal.id, next, policy)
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

/** The review, the edits without effect (by proposal index), and any high-impact lines requiring confirmation. */
const reviewOf = <T extends GateTypes, R>(
  gate: ServedGate<T, R>,
  comparer: PolicyComparer<T["policy"], T["edit"]>,
  inForce: T["policy"],
  policy: T["policy"],
  proposal: StoredProposalOf<T["policy"], T["edit"]>,
  chosen: ReadonlyArray<number>,
) => {
  const edits = chosen.flatMap((index) => {
    const edit = proposal.edits[index]
    return edit === undefined ? [] : [edit]
  })
  return {
    review: comparer.review(inForce, policy).json,
    noEffect: comparer.noEffect(inForce, policy, edits).flatMap((i) => {
      const index = chosen[i]
      return index === undefined ? [] : [index]
    }),
    inRed: highImpactInRed(gate, comparer, inForce, policy, edits),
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
        : reviewOf(gate, comparer, inForce.policy, applicable.policy, proposal, applicable.applied)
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
          const reviewed = reviewOf(gate, comparer, inForce.policy, policy, proposal, body.edits)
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
            const chosenEdits = edits.flatMap((i) => {
              const edit = proposal.edits[i]
              return edit === undefined ? [] : [edit]
            })
            const problem = yield* gate.policyPages.checkProposal(chosenEdits)
            if (problem !== undefined) return yield* new ApiError({ status: 400, message: problem })
          }
          yield* refuseHeldDraft(gate, policy)
          return yield* storeDraft({
            gate: gate.module.id,
            base: proposal.state.base,
            policy,
            proposal: { id: proposal.id, edits, all: edits.length === proposal.edits.length },
          })
        }),
      )
    }),
  )
