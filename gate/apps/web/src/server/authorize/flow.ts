/**
 * The authorize flow for one gate, generic over its `ServedGate`
 * (`proxy/docs/seam.md` section 1): classify → evaluate the policy → choose
 * the credential → `allow`, `deny`, or `ask`.
 *
 * A request the gate holds back is denied; what it does once a request is
 * let through runs after the `allow`. An
 * ask first looks for a late approval of the same fingerprint, then for
 * grants, then opens or joins an approval, notifies (coalesced per agent,
 * `approval-notices.ts`), and holds the call up to the module's `holdMillis`
 * for a decision; a module whose `holdMillis` is 0 gets its ask refusal at
 * once, and a later retry rides the approval. A retry that joins an approval
 * moves its request id to the latest call and writes that call's body HMAC
 * into the intent (C21, C34). An ask whose facts show it unreviewable (spar
 * 2.4), or whose approval the vault page could not show, is denied instead
 * of opened. Before an approval or a grant lets the
 * request through, the re-check classifies it again and denies it when it no
 * longer does what was signed (spar-05 §5). Every error path answers `deny`.
 *
 * The proxy process offers its candidate credentials (`credential_ids`); an
 * `allow` names the one the module chooses (D182), and `request_hash` covers
 * it. The whole call runs on the policy as the call sees it
 * (`ServedGate.policyFor`), which can refuse the call before classification.
 * An approval rides only a call whose credential it was given for, as the call sees it
 * (`intentMatchesCredential`), and an ask whose credential no approval can
 * match (`ServedGate.unapprovable`) is denied without one.
 *
 * The proxy process aborts the call when the agent's connection or the window
 * closes (proxy D120). An aborted call stops holding at once, so its approval reads as one
 * the agent stopped waiting for, and it never consumes an approval or spends a
 * grant: approving afterwards lets one retry through.
 *
 * Every deny says whether it names a pending approval this call opened or
 * joined (`pending_approval`, `proxy/docs/seam.md` §1), from the outcome:
 * the ask refusal, a hold that ended while the approval was pending, and an
 * abandoned hold on a pending approval. Every other deny says no.
 */
import { gunzipSync, constants as zlibConstants } from "node:zlib"
import {
  type AuthorizeRequest,
  type AuthorizeResponse,
  agentTime,
  allowRequestHash,
  approvalDeadline,
  authorizeRequestBody,
  bodyHmac,
  callBodyDigest,
  callFingerprint,
  canonicalJson,
  clampHoldMillis,
  clampReplyTimeoutSeconds,
  type DecisionOf,
  decodeRenderModel,
  evaluateWith,
  type GateTypes,
  groupOf,
  personSaid,
  renderBounds,
  renderModelVersion,
  sameButBodyHmac,
  unshownProblem,
  withRequestBodyHmac,
} from "@scro/core"
import type { DenyReasonCode } from "@scro/core/telemetry"
import { Clock, Deferred, Effect, Option, Redacted, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { hasActiveApprovalReservation } from "../approvals/approvals"
import {
  listSessionPendingIds,
  readCommsSettings,
  readCommsSnapshot,
  recordApprovalCreateComms,
  resolveIncomingAgentNote,
  stampQuestionDelivered,
} from "../approvals/comms"
import { ApprovalSignals } from "../approvals/signals"
import { AuthorizeAuthorityContext, authorizeAuthorityStillValidInTx } from "../approvals/start-over"
import { Audit } from "../audit"
import { SilentSettlementEmitter } from "../notify/silent-settlement"
import { WebConfig } from "../config"
import { bodyKey, retryKey } from "../crypto"
import { readLocalMeta } from "../sessions"
import { findTeardown, recordTeardownCreate, spendTeardown, type TeardownCall } from "../teardown/store"
import { awaitUntilWallClockDeadline } from "../wall-clock"
import type { ApprovalRecordOf, ServedGate } from "./served-gate"

/**
 * An agent cannot hold more requests waiting for the person than this
 * (permission-fatigue defense). Only approvals a call holds on count: one the
 * agent stopped waiting for stays in the queue but frees its place here.
 * A module with `holdMillis` 0 never holds, so only `pendingApprovalsCap`
 * bounds its agents (C70).
 */
export const heldApprovalsPerAgent = 5

/**
 * An agent cannot have more pending approvals than this, held or not
 * (spar-08 §3), so waiting out the hold does not let it fill the queue.
 */
export const pendingApprovalsCap = 15

/** A new ask repeats an approval the person made this long before it whose request never went through (C226). */
export const repeatWithinMillis = 60 * 60_000

/** What a held call reads when its approval settled: decide again from the top. */
const startOver: { readonly _tag: "Settled" } = { _tag: "Settled" }
/** How many times one call is decided, the first and each start over after its approval settled. */
const maxStarts = 3

export type Outcome =
  | {
      readonly _tag: "Allow"
      readonly reason: string
      /** The credential the answer names: one of the call's candidates. */
      readonly credential: string
      readonly approvalId?: string
      readonly grantIds?: ReadonlyArray<string>
      /** Where the service's answer holds the id of what this create makes, for a teardown grant. */
      readonly createdIdPath?: ReadonlyArray<string>
    }
  | {
      readonly _tag: "Deny"
      readonly status: number
      readonly message: string
      readonly reason: DenyReasonCode
      readonly approvalId?: string
      /** The deny names a pending approval this call opened or joined. */
      readonly pendingApproval: boolean
      /** Optional response warning header (e.g. `agent_notes_disabled`). */
      readonly warning?: string
      /** Present when `turn_state === "waiting_for_agent"` on a pending approval refusal. */
      readonly question?: string
      readonly turnState?: "waiting_for_agent"
      readonly sessionPendingIds?: ReadonlyArray<string>
    }

const allow = (
  reason: string,
  credential: { readonly id: string },
  extra: { approvalId?: string; grantIds?: ReadonlyArray<string>; createdIdPath?: ReadonlyArray<string> } = {},
): Outcome => ({
  _tag: "Allow",
  reason,
  credential: credential.id,
  ...extra,
})

/** A deny that names no pending approval of this call. */
export const deny = (status: number, reason: DenyReasonCode, message: string, approvalId?: string): Outcome => ({
  _tag: "Deny",
  status,
  reason,
  message,
  ...(approvalId === undefined ? {} : { approvalId }),
  pendingApproval: false,
})

const authorityRefusal = () =>
  deny(503, "start-over-uncertain", "scro could not confirm vault identity; the request was not sent")

/** A deny that names the pending approval this call opened or joined. */
const pendingDeny = (
  status: number,
  reason: DenyReasonCode,
  message: string,
  approvalId: string,
  extra: {
    readonly warning?: string
    readonly question?: string
    readonly turnState?: "waiting_for_agent"
    readonly sessionPendingIds?: ReadonlyArray<string>
  } = {},
): Outcome => ({
  _tag: "Deny",
  status,
  reason,
  message,
  approvalId,
  pendingApproval: true,
  ...extra,
})

/** The body scro read, gunzipped when the client sent it compressed; what decodes of a truncated stream. */
const plainBody = (call: AuthorizeRequest): Uint8Array => {
  const body = authorizeRequestBody(call)
  if (call.headers["content-encoding"] !== "gzip") return body
  try {
    return gunzipSync(body, { finishFlush: zlibConstants.Z_SYNC_FLUSH })
  } catch {
    return new Uint8Array()
  }
}

export const approvalUrl = (origin: string, id: string) => `${origin}/approvals/${id}`

/** Completes when the proxy process aborts the call: the agent's connection or the window closed (proxy D120). */
const callAborted = (signal: AbortSignal): Effect.Effect<void> =>
  Effect.callback<void>((resume) => {
    if (signal.aborted) return resume(Effect.void)
    const onAbort = () => resume(Effect.void)
    signal.addEventListener("abort", onAbort, { once: true })
    return Effect.sync(() => signal.removeEventListener("abort", onAbort))
  })

const abandonedMessage = "scro: the call ended before scro answered; nothing was sent"

/** The answer to a call the proxy process aborted. Nobody reads it; the audit row does. */
const abandoned = (approvalId?: string) => deny(403, "abandoned", abandonedMessage, approvalId)

const askAgain = "Ask again: the approval covered the request as it was."

/** A nonce of the vault page's form for the model check before an approval opens; begin draws the real one. */
const unshownNonce = "A".repeat(43)

/** The agent reached `heldApprovalsPerAgent` (`held`) or `pendingApprovalsCap`. */
class PendingCapReached extends Schema.TaggedError<PendingCapReached>()("PendingCapReached", { held: Schema.Boolean }) {}

/** The person could not judge the request from what scro can show (spar 2.4). */
class Unreviewable extends Schema.TaggedError<Unreviewable>()("Unreviewable", { message: Schema.String }) {}

/** Durable Gate authority changed before the approval could be created or joined. */
class AuthorityChanged extends Schema.TaggedError<AuthorityChanged>()("AuthorityChanged", {}) {}

/** What one call came to: the outcome, each action with its target in one line, and the actions' names, each once. */
export interface Decided {
  readonly outcome: Outcome
  readonly actions: ReadonlyArray<string>
  readonly actionNames: ReadonlyArray<string>
}

/** One gate's flow: the decision for a call, and the answer the proxy process reads. */
export interface GateHandler<R> {
  readonly decide: (
    call: AuthorizeRequest,
    signal: AbortSignal,
  ) => Effect.Effect<Decided, never, R>
  readonly answer: (call: AuthorizeRequest, outcome: Outcome) => Effect.Effect<AuthorizeResponse, never, R>
}

/** The flow of one served gate. */
export const handlerFor = <T extends GateTypes, R>(gate: ServedGate<T, R>) => {
  const { module } = gate
  /** The request in one line, in what the agent reads. */
  const agentSummary = module.agentSummary ?? module.intentSummary
  type Decision = DecisionOf<T["classified"], T["targetKey"]>
  type Record = ApprovalRecordOf<T["intent"], T["grantScope"]>

  const policyVersion = Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const [row] = yield* sql<{ readonly version: number }>`
      SELECT version FROM policy_versions WHERE gate = ${module.id} ORDER BY version DESC LIMIT 1
    `
    return row?.version ?? null
  })

  const unchangedDecisionBasis = (capturedVersion: number | null) =>
    Effect.gen(function* () {
      const authCtx = yield* Effect.serviceOption(AuthorizeAuthorityContext)
      if (Option.isSome(authCtx) && !(yield* authorizeAuthorityStillValidInTx(authCtx.value.confirmed))) return false
      return (yield* policyVersion) === capturedVersion
    })

  /**
   * The re-check (spar-05 §5): classifies the request again with lookups of
   * its own, so no memo from before a hold answers, and compares the actions
   * with `signed`. Returns why they differ, or none. It runs right before an
   * approval or a grant lets the request through; a policy `allow` needs none,
   * since its classification is this call's.
   */
  const recheck = (
    call: AuthorizeRequest,
    policy: T["policy"],
    signed: ReadonlyArray<T["signed"] | T["classified"]>,
    withLookups: typeof gate.withLookups = gate.withLookups,
  ) =>
    withLookups(module.classify(call, policy), call, policy).pipe(
      Effect.result,
      Effect.map((fresh) =>
        Result.isFailure(fresh)
          ? Option.some(module.unclassified(call, fresh.failure).message)
          : Option.fromUndefinedOr(module.recheck(signed, fresh.success.actions)),
      ),
    )

  const teardownCall = (call: AuthorizeRequest, credential: T["credential"]): TeardownCall | undefined => {
    const credentialStamp = call.credential_stamps[credential.id]
    return credentialStamp === undefined
      ? undefined
      : { gate: module.id, requestId: call.request_id, agentId: call.agent_id, instanceId: call.instance_id, credentialId: credential.id, credentialStamp }
  }

  /** Notes a create that its approval's teardown grant may delete, and returns where its answer holds the new id. */
  const noteCreate = (call: AuthorizeRequest, decision: Decision, credential: T["credential"], approvalId: string, now: number) =>
    Effect.gen(function* () {
      const [only, ...others] = decision.actions
      const create = only === undefined || others.length > 0 ? undefined : gate.teardown?.created(only.action)
      const bound = teardownCall(call, credential)
      return create === undefined || bound === undefined ? Option.none<ReadonlyArray<string>>() : yield* recordTeardownCreate(bound, create, approvalId, now)
    })

  /**
   * Allows the delete of what an approved create made, by the approval's
   * teardown grant, after the re-check. None when no such grant names it.
   */
  const spendTeardownGrant = (
    call: AuthorizeRequest,
    policy: T["policy"],
    capturedVersion: number | null,
    decision: Decision,
    credential: T["credential"],
    signal: AbortSignal,
    commitFreeze: Effect.Effect<void, never, R>,
  ) =>
    Effect.gen(function* () {
      const none = Option.none<Outcome>()
      const { teardown } = gate
      const [only, ...others] = decision.actions
      if (teardown === undefined || only === undefined || others.length > 0) return none
      const target = teardown.target(only.action)
      const bound = teardownCall(call, credential)
      if (target === undefined || bound === undefined) return none
      const find = (now: number) => findTeardown(bound, target, only.action.action, teardown.cap(policy, only.action), now)
      if (Option.isNone(yield* find(yield* Clock.currentTimeMillis))) return none
      const changed = yield* recheck(call, policy, [only.action], gate.withFreshLookups)
      if (Option.isSome(changed)) return Option.some(deny(409, "changed", changed.value))
      const sql = yield* SqlClient.SqlClient
      return yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis
        const match = yield* find(now)
        if (Option.isNone(match)) return none
        const refusal = yield* allowRefusal(call, decision, credential, signal, capturedVersion)
        if (refusal !== undefined) return Option.some(refusal)
        yield* spendTeardown(bound, target, match.value, now)
        yield* commitFreeze
        return Option.some(allow("teardown-grant", credential, { grantIds: [match.value.grantId], approvalId: match.value.approvalId }))
      }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
    })

  /**
   * Allows by consuming an approved approval, after the re-check. None when
   * another request consumed it first, or when the approval is not for this
   * credential as the call sees it (`intentMatchesCredential`): it names no
   * credential or another one, which the fingerprint already tells apart
   * (D186), or, for AWS, the credential is unmapped or mapped to another
   * account than the intent signed (spar-14 §2.1).
   */
  const consumeApproved = (
    call: AuthorizeRequest,
    policy: T["policy"],
    capturedVersion: number | null,
    decision: Decision,
    record: Record,
    credential: T["credential"],
    signal: AbortSignal,
    commitFreeze: Effect.Effect<void, never, R>,
    holdGuard?: {
      readonly deadlineMs: number
      readonly onExpired: Effect.Effect<Outcome, never, ApprovalSignals>
    },
  ) =>
    Effect.gen(function* () {
      if (!module.intentMatchesCredential(record.intent, credential)) return Option.none<Outcome>()
      if (holdGuard !== undefined) {
        const now = yield* Clock.currentTimeMillis
        const deadline = approvalDeadline(record.state)
        if (deadline !== undefined && now >= deadline) {
          yield* gate.expireOverdue
          return Option.some(
            deny(403, "expired", `scro: approval ${record.id} for ${storedApprovalSummary(record, decision)} expired\nRetry to ask again.`, record.id),
          )
        }
        if (now >= holdGuard.deadlineMs) {
          return Option.some(yield* holdGuard.onExpired)
        }
      }
      const changed = yield* recheck(call, policy, module.signedActions(record.intent), gate.withFreshLookups)
      const sql = yield* SqlClient.SqlClient
      if (Option.isSome(changed)) {
        return yield* Effect.gen(function* () {
          if (!(yield* unchangedDecisionBasis(capturedVersion))) return Option.some(authorityRefusal())
          yield* gate.expireApproval(record, "changed")
          const message = gate.storedApprovalReply?.changed ?? changed.value
          return Option.some(deny(409, "changed", `${message}\n${askAgain}`, record.id))
        }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
      }
      const expiredResult = { value: false }
      const consumedOutcome = yield* Effect.gen(function* () {
        const refusal = yield* allowRefusal(call, decision, credential, signal, capturedVersion, record.id)
        if (refusal !== undefined) return Option.some(refusal)
        const now = yield* Clock.currentTimeMillis
        const deadline = approvalDeadline(record.state)
        if (deadline !== undefined && now >= deadline) {
          expiredResult.value = true
          return Option.some(
            deny(403, "expired", `scro: approval ${record.id} for ${storedApprovalSummary(record, decision)} expired\nRetry to ask again.`, record.id),
          )
        }
        if (holdGuard !== undefined && now >= holdGuard.deadlineMs) {
          return Option.some(yield* holdGuard.onExpired)
        }
        const applied = yield* Effect.result((yield* gate.approvals).apply(record.id, { _tag: "Consume", at: now }))
        if (Result.isFailure(applied)) {
          if (applied.failure._tag === "DeadlinePassed") {
            expiredResult.value = true
            return Option.some(
              deny(403, "expired", `scro: approval ${record.id} for ${storedApprovalSummary(record, decision)} expired\nRetry to ask again.`, record.id),
            )
          }
          return Option.none<Outcome>()
        }
        yield* (yield* Audit).record({
          kind: "approval.consume",
          gate: module.id,
          agentId: record.agentId,
          approvalId: record.id,
          data: { requestId: record.requestId },
        })
        yield* commitFreeze
        if (gate.onAllow !== undefined) {
          yield* gate.onAllow({ call, decision, credential, approvalId: record.id, now, policyVersion: capturedVersion })
        }
        const createdIdPath = yield* noteCreate(call, decision, credential, record.id, now)
        return Option.some(
          allow("approval", credential, { approvalId: record.id, ...(Option.isNone(createdIdPath) ? {} : { createdIdPath: createdIdPath.value }) }),
        )
      }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
      if (expiredResult.value) {
        yield* gate.expireOverdue
      }
      if (
        Option.isSome(consumedOutcome) &&
        consumedOutcome.value._tag === "Allow" &&
        record.approvedAt !== null
      ) {
        const emitterOpt = yield* Effect.serviceOption(SilentSettlementEmitter)
        if (Option.isSome(emitterOpt)) {
          yield* emitterOpt.value.emitDecisions([
            {
              approval_id: record.id,
              state: "approved",
              decided_at_ms: String(Math.trunc(record.approvedAt)),
            },
          ])
        }
      }
      return consumedOutcome
    })

  /**
   * Allows by spending grant uses, one per `ask` action, after the re-check
   * against the actions the grants were matched with. None when no grants
   * cover it.
   */
  const spendGrants = (
    call: AuthorizeRequest,
    policy: T["policy"],
    capturedVersion: number | null,
    decision: Decision,
    credential: T["credential"],
    hmac: string,
    signal: AbortSignal,
    commitFreeze: Effect.Effect<void, never, R>,
  ) =>
    Effect.gen(function* () {
      const agentId = call.agent_id
      const grants = yield* gate.grants
      const now = yield* Clock.currentTimeMillis
      const uses = module.coveringGrants(policy, decision, yield* grants.active(agentId, now, groupOf(call.instance_id)), {
        agentId,
        instanceId: call.instance_id,
        now,
        bodyHmac: hmac,
      })
      if (uses === undefined) return Option.none<Outcome>()
      const changed = yield* recheck(call, policy, decision.actions.map((d) => d.action))
      if (Option.isSome(changed)) return Option.some(deny(409, "changed", changed.value))
      const sql = yield* SqlClient.SqlClient
      return yield* Effect.gen(function* () {
        const refusal = yield* allowRefusal(call, decision, credential, signal, capturedVersion)
        if (refusal !== undefined) return Option.some(refusal)
        if (!(yield* grants.use(uses, now))) return Option.none<Outcome>()
        const audit = yield* Audit
        for (const { id, count } of uses) yield* audit.record({ kind: "grant.use", gate: module.id, agentId, grantId: id, data: { count } })
        yield* commitFreeze
        if (gate.onAllow !== undefined) {
          yield* gate.onAllow({ call, decision, credential, grantIds: uses.map((u) => u.id), now, policyVersion: capturedVersion })
        }
        return Option.some(allow("grant", credential, { grantIds: uses.map((u) => u.id) }))
      }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
    })

  /**
   * Why the vault page could not show an approval of `intent`, or none: the
   * render model `approval.begin` would serve, with the gate's grant offer
   * and context lines, fails the model check (C77). The store's context
   * lines are left out.
   */
  const unshowable = (call: AuthorizeRequest, policy: T["policy"], intent: T["intent"], intentText: string) => {
    const offer = gate.pages.grantOffer(policy, intent)
    const checked = decodeRenderModel({
      v: renderModelVersion,
      gate: module.id,
      ceremony: "approval",
      request_id: call.request_id,
      signed: { change: intentText, nonce: unshownNonce },
      view: module.present.approval(intent),
      context: gate.pages.approvalContext(policy, intent, offer).slice(0, renderBounds.context),
      grant: offer,
    })
    return Result.isFailure(checked) ? checked.failure.split("\n", 1)[0] : undefined
  }

  /**
   * The pending approval for this fingerprint, or a new one, marked as held by
   * this call until the scope closes. `hmac` is the call's body HMAC. A
   * pending approval not for this credential as the call sees it
   * (`intentMatchesCredential`) is expired, not joined, and a new one opens.
   */
  const openApproval = (
    call: AuthorizeRequest,
    url: string,
    policy: T["policy"],
    capturedVersion: number | null,
    fingerprint: string,
    hmac: string,
    denyKey: string,
    decision: Decision,
    credential: T["credential"],
  ) =>
    Effect.gen(function* () {
      const store = yield* gate.approvals
      const signals = yield* ApprovalSignals
      const sql = yield* SqlClient.SqlClient
      const join = (record: Record) =>
        Effect.gen(function* () {
          // Preserve a reserved approval's signed fingerprint/intent while a Proxy commit is in flight
          // or Gate is paused/fenced; `store.joined` also enforces this atomically inside SQLite.
          const meta = yield* readLocalMeta
          const paused = meta.enforcementMode === "reset_pending" || meta.enforcementMode === "fenced"
          const reserved = paused || (yield* hasActiveApprovalReservation(sql, record.id))
          if (!reserved) {
            const intentText = yield* Effect.orDie(Effect.fromResult(withRequestBodyHmac(record.intentText, hmac)))
            yield* store.joined(record.id, call.request_id, intentText, fingerprint)
          }
          yield* signals.hold(record.id, { agentId: call.agent_id, instanceId: call.instance_id ?? null })
          const noWarning: string | undefined = undefined
          return { record, created: false, warning: noWarning }
        })
      const pendingFor = Effect.gen(function* () {
        const found = yield* store.findPending(fingerprint)
        if (Option.isNone(found) || module.intentMatchesCredential(found.value.intent, credential)) return found
        yield* gate.expireApproval(found.value, "credential")
        return Option.none<Record>()
      })
      const fastJoin = yield* Effect.gen(function* () {
        if (!(yield* unchangedDecisionBasis(capturedVersion))) {
          return yield* new AuthorityChanged()
        }
        const existing = yield* pendingFor
        if (Option.isNone(existing)) return undefined
        return yield* join(existing.value)
      }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
      if (fastJoin !== undefined) return fastJoin
      const gathered = yield* module.gatherIntent(call, decision, policy)
      if (gathered.unreviewable.length > 0) return yield* new Unreviewable({ message: gathered.unreviewable.join("\n") })
      const intent = module.buildIntent({ call, url, decision, gathered, credential, bodyHmac: hmac })
      const intentText = yield* Effect.orDie(Effect.fromResult(canonicalJson(intent)))
      const unnamed = unshownProblem(gathered.facts)
      if (unnamed !== undefined) {
        return yield* new Unreviewable({
          message: `scro: denied ${agentSummary(intent)}: the vault page cannot show its approval (${unnamed})\nSend it with fewer fields.`,
        })
      }
      const problem = unshowable(call, policy, intent, intentText)
      if (problem !== undefined) {
        return yield* new Unreviewable({
          message: `scro: denied ${agentSummary(intent)}: the vault page cannot show its approval (${problem})\nSend it as several smaller requests.`,
        })
      }
      return yield* Effect.gen(function* () {
        if (!(yield* unchangedDecisionBasis(capturedVersion))) {
          return yield* new AuthorityChanged()
        }
        const joined = yield* pendingFor
        if (Option.isSome(joined)) return yield* join(joined.value)
        // C226, in-force-now §4.1.2: an ask that reads the same as a waiting one of the agent, in all but its body's
        // HMAC, is the same decision; it joins with its own fingerprint, so only its retry uses the approval.
        const same = (yield* store.listPending).find(
          (r) =>
            r.agentId === call.agent_id &&
            r.instanceId === (call.instance_id ?? null) &&
            module.intentMatchesCredential(r.intent, credential) &&
            sameButBodyHmac(r.intentText, intentText),
        )
        if (same !== undefined) return yield* join(same)
        const pending = yield* store.pendingIds(call.agent_id)
        if (pending.length >= pendingApprovalsCap) return yield* new PendingCapReached({ held: false })
        const held = yield* Effect.filter(pending, signals.held)
        if (held.length >= heldApprovalsPerAgent) return yield* new PendingCapReached({ held: true })
        const record = yield* store.create({
          agentId: call.agent_id,
          instanceId: call.instance_id ?? null,
          displayHint: call.display_hint ?? null,
          fingerprint,
          denyKey,
          subject: module.intentSubject(intent),
          intentText,
          intent,
          requestId: call.request_id,
          agentAddr: call.agent_addr,
          now: yield* Clock.currentTimeMillis,
        })
        yield* (yield* Audit).record({
          kind: "approval.create",
          gate: module.id,
          agentId: call.agent_id,
          approvalId: record.id,
          data: {
            requestId: call.request_id,
            fingerprint,
            ...(call.instance_id === undefined ? {} : { instanceId: call.instance_id }),
            ...(call.display_hint === undefined ? {} : { displayHint: call.display_hint }),
          },
        })
        // §4.1.3: the same request as one the person approved within the hour that never went through. The row
        // is the sign of a fingerprint that still hashes noise, which a retry should have matched.
        const unused = yield* store.unusedApproval(denyKey, record.state.createdAt - repeatWithinMillis, record.state.createdAt, record.id)
        if (Option.isSome(unused)) {
          yield* (yield* Audit).record({ kind: "approval.repeat", gate: module.id, agentId: call.agent_id, approvalId: record.id, data: { of: unused.value.id } })
        }
        const commsSettings = yield* readCommsSettings
        const noteRes = yield* resolveIncomingAgentNote({
          agentId: call.agent_id,
          instanceId: call.instance_id ?? null,
          rawNote: call.agent_note,
        })
        const effectiveReplyMs =
          call.reply_timeout_millis === undefined
            ? null
            : clampReplyTimeoutSeconds(
                Math.floor(call.reply_timeout_millis / 1000),
                commsSettings.defaultReplyTimeoutSeconds,
                commsSettings.orgMaxReplyTimeoutSeconds,
              ) * 1000
        const effectiveHoldMs =
          call.hold_millis === undefined ? null : clampHoldMillis(call.hold_millis, module.holdMillis)
        yield* recordApprovalCreateComms({
          approvalId: record.id,
          agentNote: noteRes.note,
          replyTimeoutMs: effectiveReplyMs,
          holdMillis: effectiveHoldMs,
          now: record.state.createdAt,
        })
        yield* signals.hold(record.id, { agentId: call.agent_id, instanceId: call.instance_id ?? null })
        return { record, created: true, warning: noteRes.warning }
      }).pipe(sql.withTransaction, Effect.catchTag("SqlError", (error) => Effect.die(error)))
    })

  /**
   * Waits up to `effectiveHoldMillis` (clamped to `[0 .. module.holdMillis]`)
   * for the approval to leave `pending`, woken in-process, or until the proxy
   * process aborts the call. With `0` it only reads the approval.
   */
  const hold = (
    id: string,
    signal: AbortSignal,
    holdMillisOverride?: number,
    preRegistered?: Deferred.Deferred<void>,
  ) =>
    Effect.scoped(
      Effect.gen(function* () {
        const store = yield* gate.approvals
        const signals = yield* ApprovalSignals
        const woken = preRegistered ?? (yield* signals.listen(id))
        if (preRegistered !== undefined) yield* signals.announceListen
        const before = yield* store.find(id)
        const effectiveHold = clampHoldMillis(holdMillisOverride, module.holdMillis)
        const holdDeadlineMs = effectiveHold > 0 ? (yield* Clock.currentTimeMillis) + effectiveHold : undefined
        let timedOut = false
        if (holdDeadlineMs !== undefined && Option.isSome(before) && before.value.state._tag === "Pending") {
          const comms = yield* readCommsSnapshot("approval", id)
          if (comms.turnState !== "waiting_for_agent") {
            const waitResult = yield* awaitUntilWallClockDeadline(
              holdDeadlineMs,
              Effect.raceFirst(Deferred.await(woken), callAborted(signal)),
            )
            yield* gate.expireOverdue
            timedOut = !signal.aborted && (Option.isNone(waitResult) || (yield* Clock.currentTimeMillis) >= holdDeadlineMs)
          }
        }
        const after = yield* store.find(id)
        const record = Option.isSome(after) ? after.value : yield* Effect.die(`approval ${id} vanished`)
        return { record, timedOut, holdDeadlineMs }
      }),
    )

  const storedApprovalSummary = (record: Record, decision: Decision) =>
    gate.storedApprovalReply?.summary(decision) ?? agentSummary(record.intent)

  /** What the agent reads when the person denied its request, why, and when it may ask again. */
  const deniedMessage = (record: Record, summary: string, now: number) => {
    const said = record.denyReason === null ? "" : `\n${personSaid(record.denyReason)}`
    if (record.deniedUntil === null || record.state._tag !== "Denied") {
      return `scro: the person denied ${summary} (approval ${record.id})${said}\nDo not send it again; ask the person what to do instead.`
    }
    return `scro: the person denied ${summary} at ${agentTime(record.state.deniedAt, now)} (approval ${record.id})${said}\nDo not send it again: scro denies the same request, however it is worded, without asking until ${agentTime(record.deniedUntil, now, "up")}. Ask the person what to do instead.`
  }

  /** The person's deny of this request, however worded, that stands now; none without a seam secret, which `ask` refuses. */
  const standingDenyOf = (call: AuthorizeRequest, decision: Decision, credential: T["credential"]) =>
    Effect.gen(function* () {
      const { seamSecret } = yield* WebConfig
      if (seamSecret === undefined) return Option.none()
      const fingerprint = yield* callFingerprint(call, credential.id, module.retryRequest(call), retryKey(Redacted.value(seamSecret)))
      const denyKey = module.standingDenyKey(call.agent_id, decision.actions.map((d) => d.action))
      return yield* (yield* gate.approvals).findDenied(fingerprint, denyKey, yield* Clock.currentTimeMillis)
    })

  const allowRefusal = (
    call: AuthorizeRequest,
    decision: Decision,
    credential: T["credential"],
    signal: AbortSignal,
    capturedVersion: number | null,
    approvalId?: string,
  ) =>
    Effect.gen(function* () {
      if (signal.aborted) return abandoned(approvalId)
      if (!(yield* unchangedDecisionBasis(capturedVersion))) return authorityRefusal()
      const standing = yield* standingDenyOf(call, decision, credential)
      if (Option.isSome(standing)) {
        const summary = storedApprovalSummary(standing.value, decision)
        const now = yield* Clock.currentTimeMillis
        return deny(403, "denied-by-person", deniedMessage(standing.value, summary, now), standing.value.id)
      }
      return signal.aborted ? abandoned(approvalId) : undefined
    })

  const ask = (
    call: AuthorizeRequest,
    url: string,
    policy: T["policy"],
    capturedVersion: number | null,
    decision: Decision,
    credential: T["credential"],
    signal: AbortSignal,
    commitFreeze: Effect.Effect<void, never, R>,
  ) =>
    Effect.gen(function* () {
      const store = yield* gate.approvals
      const unapprovable = gate.unapprovable === undefined ? undefined : yield* gate.unapprovable(call, credential)
      if (unapprovable !== undefined) {
        const [first, ...rest] = decision.actions.filter((d) => d.mode === "ask").map((d) => module.describe(d.action))
        const asked = rest.length === 0 ? first : `${first} (+${rest.length} more)`
        return deny(403, "unapprovable", `scro: denied ${asked}: ${unapprovable}`)
      }
      const { seamSecret } = yield* WebConfig
      if (seamSecret === undefined) return deny(503, "no-seam-secret", "scro: the gate process has no seam secret, so it cannot match a retry to its approval")
      const fingerprint = yield* callFingerprint(call, credential.id, module.retryRequest(call), retryKey(Redacted.value(seamSecret)))
      const hmac = yield* bodyHmac(bodyKey(Redacted.value(seamSecret)), callBodyDigest(call))
      const denyKey = module.standingDenyKey(call.agent_id, decision.actions.map((d) => d.action))
      yield* gate.expireOverdue

      // The person denied this request, however worded, in the last hour: deny at once, open nothing, notify no one.
      const standing = yield* store.findDenied(fingerprint, denyKey, yield* Clock.currentTimeMillis)
      if (Option.isSome(standing)) {
        const summary = storedApprovalSummary(standing.value, decision)
        return deny(403, "denied-by-person", deniedMessage(standing.value, summary, yield* Clock.currentTimeMillis), standing.value.id)
      }

      const approved = yield* store.findApproved(fingerprint, yield* Clock.currentTimeMillis)
      if (Option.isSome(approved)) {
        const outcome = yield* consumeApproved(call, policy, capturedVersion, decision, approved.value, credential, signal, commitFreeze)
        if (Option.isSome(outcome)) return outcome.value
      }
      const granted = yield* spendGrants(call, policy, capturedVersion, decision, credential, hmac, signal, commitFreeze)
      if (Option.isSome(granted)) return granted.value

      if (
        gate.tryPairedGrant !== undefined &&
        (gate.hasPairedGrantCandidate === undefined || gate.hasPairedGrantCandidate(decision))
      ) {
        const tryPaired = gate.tryPairedGrant
        const changed = yield* recheck(call, policy, decision.actions.map((d) => d.action))
        if (Option.isSome(changed)) return deny(409, "changed", changed.value)
        const sql = yield* SqlClient.SqlClient
        const paired = yield* Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis
          const matched = yield* tryPaired({ call, policy, decision, now })
          if (Option.isNone(matched)) return Option.none<Outcome>()
          const refusal = yield* allowRefusal(call, decision, credential, signal, capturedVersion)
          if (refusal !== undefined) return Option.some(refusal)
          yield* commitFreeze
          return Option.some(allow("paired-grant", credential, { grantIds: [matched.value.grantId], approvalId: matched.value.approvalId }))
        }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
        if (Option.isSome(paired)) return paired.value
      }

      const tornDown = yield* spendTeardownGrant(call, policy, capturedVersion, decision, credential, signal, commitFreeze)
      if (Option.isSome(tornDown)) return tornDown.value

      return yield* Effect.scoped(
        holdOn(call, url, policy, capturedVersion, decision, credential, fingerprint, hmac, denyKey, signal, commitFreeze),
      )
    })

  /** Opens or joins the approval and holds the call on it, marked as held until the answer is known. */
  const holdOn = (
    call: AuthorizeRequest,
    url: string,
    policy: T["policy"],
    capturedVersion: number | null,
    decision: Decision,
    credential: T["credential"],
    fingerprint: string,
    hmac: string,
    denyKey: string,
    signal: AbortSignal,
    commitFreeze: Effect.Effect<void, never, R>,
  ) =>
    Effect.gen(function* () {
      const { origin } = yield* WebConfig
      const agentId = call.agent_id
      const opened = yield* Effect.result(openApproval(call, url, policy, capturedVersion, fingerprint, hmac, denyKey, decision, credential))
      if (Result.isFailure(opened)) {
        if (opened.failure._tag === "AuthorityChanged") {
          return authorityRefusal()
        }
        if (opened.failure._tag === "Unreviewable") return deny(403, "unreviewable", opened.failure.message)
        return opened.failure.held
          ? deny(
              429,
              "pending-cap",
              `scro: machine ${agentId} already has ${heldApprovalsPerAgent} requests waiting for the person's approval\nDecide them at ${origin}/approvals, then retry.`,
            )
          : deny(
              429,
              "pending-cap",
              `scro: machine ${agentId} already has ${pendingApprovalsCap} requests pending the person's approval, counting those it stopped waiting for\nDecide them at ${origin}/approvals, then retry. Each expires an hour after it was asked.`,
            )
      }
      const { record, created, warning } = opened.success
      const link = approvalUrl(origin, record.id)
      const summary = created ? agentSummary(record.intent) : storedApprovalSummary(record, decision)
      const plainWaitingOutcome = (): Effect.Effect<Outcome, never, ApprovalSignals> =>
        Effect.gen(function* () {
          if (yield* (yield* ApprovalSignals).stopping) {
            const message = `scro: scro is restarting. Your request is waiting for approval (approval ${record.id})\nRun scro approval wait ${record.id}, which waits through the restart.`
            return pendingDeny(403, "waiting", message, record.id, warning === undefined ? {} : { warning })
          }
          // With no hold this is the ask refusal: no call waited on the approval, so approving lets the next retry through.
          // It names each action that asks, with its operation and targets (aws-gate.md §5).
          const asked = decision.actions.filter((d) => d.mode === "ask").map((d) => module.describe(d.action))
          const subject = asked.length > 1 ? `a request with ${asked.join(" and ")}` : (asked[0] ?? summary)
          // owner addition 4: a loosening only the person makes is theirs to draft, from the approval page.
          const theirs = decision.actions.some((d) => d.mode === "ask" && module.onlyThePerson?.(d.action) === true)
          const stop = theirs
            ? `\nIf the person wants such requests to stop asking, "Stop asking" on that page drafts the rule for them to sign; do not hand them rule JSON.`
            : ""
          const notes = (module.askNotes?.(decision) ?? []).map((note) => `\n${note}`).join("")
          const effectiveHold = clampHoldMillis(call.hold_millis, module.holdMillis)
          const message =
            effectiveHold === 0
              ? `scro: ${subject} is waiting for approval (approval ${record.id})${notes}\nApprove it at ${link}, then run the same request again within 15 minutes.${stop}`
              : `scro: ${summary} is waiting for approval${notes}\nApprove it at ${link} (approval ${record.id}), then retry the same command within 15 minutes.${stop}`
          return pendingDeny(403, "waiting", message, record.id, warning === undefined ? {} : { warning })
        })

      const pendingWaitingOutcome = () =>
        Effect.gen(function* () {
          if (yield* (yield* ApprovalSignals).stopping) {
            const message = `scro: scro is restarting. Your request is waiting for approval (approval ${record.id})\nRun scro approval wait ${record.id}, which waits through the restart.`
            return pendingDeny(403, "waiting", message, record.id, warning === undefined ? {} : { warning })
          }
          const comms = yield* readCommsSnapshot("approval", record.id)
          if (comms.turnState === "waiting_for_agent" && comms.question !== null) {
            yield* stampQuestionDelivered("approval", record.id)
            const sessionPendingIds = yield* listSessionPendingIds(call.agent_id, call.instance_id ?? null, record.id)
            const siblingsNote =
              sessionPendingIds.length === 0
                ? ""
                : `\nOther pending approvals in this session: ${sessionPendingIds.join(" ")}`
            const message = `scro: the person asked a question about approval ${record.id}: "${comms.question}"\nReply with: scro approval reply ${record.id} "<answer>"${siblingsNote}`
            return pendingDeny(403, "waiting", message, record.id, {
              ...(warning === undefined ? {} : { warning }),
              question: comms.question,
              turnState: "waiting_for_agent",
              sessionPendingIds,
            })
          }
          return yield* plainWaitingOutcome()
        })

      const { record: after, timedOut, holdDeadlineMs } = yield* Effect.scoped(
        Effect.gen(function* () {
          // Register listener silently before `gate.opened` so a sibling `personAsk` during `opened`
          // cannot miss a wakeup, while `nextListen` still fires only once `gate.opened` completes.
          const preListen = yield* (yield* ApprovalSignals).listen(record.id, { silent: true })
          if (created) yield* gate.opened(record)
          return yield* hold(record.id, signal, call.hold_millis, preListen)
        }),
      )
      // The agent's connection or the window closed while it held: approving later lets one retry through.
      if (signal.aborted) {
        return after.state._tag === "Pending"
          ? pendingDeny(403, "abandoned", abandonedMessage, record.id, warning === undefined ? {} : { warning })
          : abandoned(record.id)
      }
      const used = deny(
        403,
        "used",
        `scro: approval ${record.id} for ${summary} was already used by another request\nAsk again: ${link}`,
        record.id,
      )
      switch (after.state._tag) {
        case "Approved": {
          const now = yield* Clock.currentTimeMillis
          const deadline = approvalDeadline(after.state)
          if (deadline !== undefined && now >= deadline) {
            yield* gate.expireOverdue
            return deny(403, "expired", `scro: approval ${record.id} for ${summary} expired\nRetry to ask again.`, record.id)
          }
          if (timedOut) {
            return yield* plainWaitingOutcome()
          }
          // A later request that joined may have moved the approval to its own fingerprint: the tap was for that one.
          if (after.fingerprint !== fingerprint) {
            const another = deny(
              403,
              "used",
              `scro: approval ${record.id} for ${summary} is for another request that reads the same, not this one\nRetry to ask again.`,
              record.id,
            )
            return Option.getOrElse(
              yield* spendGrants(call, policy, capturedVersion, decision, credential, hmac, signal, commitFreeze),
              () => another,
            )
          }
          const holdGuard =
            holdDeadlineMs === undefined
              ? undefined
              : { deadlineMs: holdDeadlineMs, onExpired: plainWaitingOutcome() }
          const outcome = yield* consumeApproved(call, policy, capturedVersion, decision, after, credential, signal, commitFreeze, holdGuard)
          if (Option.isSome(outcome)) return outcome.value
          return Option.getOrElse(
            yield* spendGrants(call, policy, capturedVersion, decision, credential, hmac, signal, commitFreeze),
            () => used,
          )
        }
        case "Consumed":
          if (timedOut) return used
          return Option.getOrElse(
            yield* spendGrants(call, policy, capturedVersion, decision, credential, hmac, signal, commitFreeze),
            () => used,
          )
        case "Pending":
          return yield* pendingWaitingOutcome()
        case "Denied":
          return deny(403, "denied-by-person", deniedMessage(after, summary, yield* Clock.currentTimeMillis), record.id)
        case "Expired":
          return deny(403, "expired", `scro: approval ${record.id} for ${summary} expired\nRetry to ask again.`, record.id)
        case "Withdrawn":
          return deny(
            403,
            "withdrawn",
            `scro: approval ${record.id} for ${summary} was withdrawn by the agent\nRetry to ask again.`,
            record.id,
          )
        case "Settled":
          return startOver
      }
    })

  const decideOnce = (call: AuthorizeRequest, signal: AbortSignal, inForce: T["policy"], capturedVersion: number | null) =>
    Effect.gen(function* () {
      const current = gate.policyFor === undefined ? Result.succeed(inForce) : yield* Effect.result(gate.policyFor(call, inForce))
      if (Result.isFailure(current)) {
        return { outcome: deny(403, current.failure.reason, current.failure.message), actions: [], actionNames: [] }
      }
      const policy = current.success
      const classified = yield* Effect.result(
        // Only a module that takes streamed bodies reads one: any other fails closed (seam §1).
        call.body_streamed === true && module.streamedBodies !== true
          ? Effect.fail({ code: "streamed", message: "a streamed body to a gate that reads every body whole" })
          : module.classify(call, policy),
      )
      if (Result.isFailure(classified)) {
        const { status, message } = module.unclassified(call, classified.failure)
        return { outcome: deny(status, "unclassified", message), actions: [], actionNames: [] }
      }
      const { url, actions } = classified.success
      const first = evaluateWith(module.rules, policy, { agentId: call.agent_id, actions })
      // An ask's exclusions decide only on facts the gate read (approval-options §6.5).
      const decision =
        first.mode === "ask" && module.askFacts !== undefined
          ? evaluateWith(module.rules, policy, { agentId: call.agent_id, actions: yield* module.askFacts(first) })
          : first
      // The audit row names each action's target, so a write shows where it went.
      const described = actions.map(module.describe)
      const actionNames = [...new Set(actions.map((action) => action.action))]
      if (decision.mode === "deny") {
        return { outcome: deny(403, "policy", yield* module.policyDenied(decision, call)), actions: described, actionNames }
      }
      const choice = module.chooseCredential(call, classified.success, policy, {
        signed: yield* gate.signed,
        origin: (yield* WebConfig).origin,
      })
      if (choice._tag === "Refused") return { outcome: deny(403, "credential", choice.message), actions: described, actionNames }
      const { credential } = choice
      const held = yield* gate.holdBack(policy, actions, call.agent_id)
      if (Result.isFailure(held)) return { outcome: deny(403, held.failure.reason, held.failure.message), actions: described, actionNames }
      if (decision.mode === "allow") {
        const sql = yield* SqlClient.SqlClient
        const outcome = yield* Effect.gen(function* () {
          const refusal = yield* allowRefusal(call, decision, credential, signal, capturedVersion)
          if (refusal !== undefined) return refusal
          yield* held.success
          return allow("policy", credential)
        }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
        return { outcome, actions: described, actionNames }
      }
      const outcome = yield* ask(call, url, policy, capturedVersion, decision, credential, signal, held.success)
      return { outcome, actions: described, actionNames }
    })

  /**
   * Decides the call. When a grant or policy version the person signed for
   * another request settled the approval it held on, the call starts over
   * with the policy and grants in force now, the freeze and the credential
   * included (approval-options §6.7). Each start follows a
   * signature of the person's, so a few are enough.
   */
  const decideCall = (call: AuthorizeRequest, signal: AbortSignal) =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient
      for (let start = 1; ; start++) {
        const { capturedVersion, policy } = yield* Effect.gen(function* () {
          const capturedVersion = yield* policyVersion
          return { capturedVersion, policy: yield* gate.policy }
        }).pipe(sql.withTransaction, Effect.catchTag("SqlError", Effect.die))
        const { outcome, actions, actionNames } = yield* gate.withLookups(decideOnce(call, signal, policy, capturedVersion), call, policy)
        if (outcome._tag !== "Settled") return { outcome, actions, actionNames }
        if (start === maxStarts) {
          const message = "scro: the person's grants and policy changes settled this request's approval several times while it waited\nSend the same request again."
          return { outcome: deny(409, "settled", message), actions, actionNames }
        }
      }
    })

  const answer = (call: AuthorizeRequest, outcome: Outcome) =>
    Effect.gen(function* () {
      const { origin } = yield* WebConfig
      if (outcome._tag === "Allow") {
        const hash = yield* allowRequestHash(call, outcome.credential)
        return {
          decision: "allow",
          credential_id: outcome.credential,
          request_hash: hash,
          ...(outcome.createdIdPath === undefined ? {} : { created_id_path: outcome.createdIdPath }),
        } satisfies AuthorizeResponse
      }
      const documentationUrl = outcome.approvalId === undefined ? `${origin}/approvals` : approvalUrl(origin, outcome.approvalId)
      const { pendingApproval } = outcome
      const shape = module.denyAnswer(
        { requestId: call.request_id, method: call.method, url: call.url, body: plainBody(call), signing: call.signing },
        { status: outcome.status, message: outcome.message, documentationUrl, origin, pendingApproval },
      )
      let body = shape.body
      if (outcome.turnState === "waiting_for_agent" && shape.content_type.toLowerCase().includes("json")) {
        try {
          const parsed: unknown = JSON.parse(shape.body)
          if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
            body = JSON.stringify({
              ...parsed,
              turn_state: "waiting_for_agent",
              question: outcome.question ?? null,
              sessionPendingIds: outcome.sessionPendingIds ?? [],
            })
          }
        } catch {
          // Keep gate module's raw body if not JSON.
        }
      }
      return { ...shape, body, pending_approval: pendingApproval } satisfies AuthorizeResponse
    })

  return {
    decide: decideCall,
    answer,
  }
}
