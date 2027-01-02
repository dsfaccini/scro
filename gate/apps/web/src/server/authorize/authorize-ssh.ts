/**
 * The SSH gate's path of `POST /v1/authorize-action`: one login, its policy,
 * the grants the proxy process verified, and an approval that lives exactly as
 * long as the login waits.
 *
 * The person's passkey signs over the nonce the proxy process minted for this
 * login, and the allow carries the assertion back, so the proxy process checks
 * it itself. An approval therefore never serves a later login: when the wait
 * ends undecided, the approval ends with it.
 */
import { createHash } from "node:crypto"
import {
  type ActionProof,
  type ActionV1,
  type ActionV1Decision,
  actionPermitHash,
  actionV1DecisionSchema,
  approvalDeadline,
  bodyHmac,
  canonicalJson,
  groupOf,
} from "@scro/core"
import {
  buildSshIntent,
  classifySshActionV1,
  coveringSshGrants,
  evaluateSsh,
  type SshCallAction,
  sshGateId,
  sshIntentSubject,
  sshLoginTitle,
  sshStandingDenyKey,
  unenrolledTargetId,
} from "@scro/core/ssh"
import type { DenyReasonCode } from "@scro/core/telemetry"
import { Clock, Deferred, Effect, Option, Result, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { expireApprovalIn } from "../approvals/approvals"
import { CallerNonces } from "../approvals/caller-nonces"
import { ApprovalSignals } from "../approvals/signals"
import { AuthorizeAuthorityContext, authorizeAuthorityStillValidInTx, syncStartOverForAuthorize } from "../approvals/start-over"
import { Audit } from "../audit"
import { WebConfig } from "../config"
import { bodyKey } from "../crypto"
import { ProxySshTargets, type ProxySshTarget } from "../proxy-ssh-targets"
import { sshPolicyDenyMessage } from "../ssh/answers"
import { sshGate } from "../ssh/gate"
import { sshStores } from "../ssh/pages"
import { awaitUntilWallClockDeadline } from "../wall-clock"
import { insertActionDispatchInTx, type NewActionDispatch } from "./action-executions"
import { consumedState, denyDecision, dispatchWindowMs } from "./action-reply"
import { heldApprovalsPerAgent, pendingApprovalsCap } from "./flow"

const runAgain = "Run the command again to ask again."

/** How long a login waits on for a tap the vault page is storing when the hold ends. */
const lastTapWindowMs = 1_500

/** Whether the login names what the proxy process's list says now: the target's revision and host key, or a server no target names. */
const matchesTargets = (targets: ReadonlyArray<ProxySshTarget>, action: ActionV1, call: SshCallAction): boolean => {
  const has = (t: ProxySshTarget) => t.host_keys.some((k) => k.fingerprint_sha256 === call.hostKeyFingerprint)
  if (call.targetId === unenrolledTargetId) return !targets.some(has)
  const target = targets.find((t) => t.id === call.targetId)
  return (
    target !== undefined &&
    target.revision === action.identity.target_revision &&
    target.contract_sha256 === action.state.contract_sha256 &&
    target.env === call.environment &&
    target.label === call.targetLabel &&
    target.approver_requirement === call.approverRequirement &&
    (call.hostKeyFingerprint === "" || has(target))
  )
}

/** What the person signed for an approved login, as the proxy process reads it. */
const SignedRow = Schema.Struct({
  intent: Schema.String,
  grant_scope: Schema.String,
  signature: Schema.fromJsonString(Schema.Json),
})

const GrantIdRow = Schema.Struct({ id: Schema.String })

const policyVersion = (sql: SqlClient.SqlClient) =>
  sql<{ readonly version: number }>`SELECT COALESCE(MAX(version), 0) AS version FROM policy_versions WHERE gate = ${sshGateId}`.pipe(
    Effect.map((rows) => rows[0]?.version ?? 0),
    Effect.orDie,
  )

interface Allowed {
  readonly approvalId?: string
  readonly grantId?: string
  readonly proof?: ActionProof
  readonly deadline: number
}

/** Decides one SSH login. `authorizeAction` verified the bearer, the strict JSON and the request commitment. */
export const authorizeSsh = (request: Request, action: ActionV1, seamSecret: string) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit
    const { identity, operation, state } = action
    const agentId = identity.agent_id

    const deny = (status: number, reason: string, message: string, extra: Parameters<typeof denyDecision>[5] = {}) =>
      Response.json(denyDecision(operation.action_id, operation.request_id, status, reason, message, extra))
    const decisionData = (call: SshCallAction) => ({
      requestId: operation.request_id,
      actionId: operation.action_id,
      ...(identity.instance_id === undefined ? {} : { instanceId: identity.instance_id }),
      actions: [sshLoginTitle(call)],
      actionNames: [call.action],
    })
    /** A deny the audit log keeps. */
    const denied = (call: SshCallAction, code: DenyReasonCode, reply: Response, approvalId?: string) =>
      Effect.as(
        audit.record({
          kind: "decision",
          gate: sshGateId,
          agentId,
          ...(approvalId === undefined ? {} : { approvalId }),
          data: { ...decisionData(call), decision: "deny", reason: code },
        }),
        reply,
      )

    const classified = classifySshActionV1(action)
    const nonce = action.ssh_nonce
    if (Result.isFailure(classified) || nonce === undefined) {
      const why = Result.isFailure(classified) ? classified.failure : "the SSH login has no nonce"
      return deny(400, "malformed", `scro: ${why}`)
    }
    const call = classified.success

    const targets = yield* (yield* ProxySshTargets).list.pipe(Effect.option)
    if (Option.isNone(targets)) {
      return deny(503, "targets_unavailable", "scro: the gate process could not read the SSH targets, so the login was refused. Try again.")
    }
    if (!matchesTargets(targets.value, action, call)) {
      return yield* denied(call, "changed", deny(409, "target_changed", "scro: the SSH target changed while the login was asked. Run the command again."))
    }

    const confirmed = yield* syncStartOverForAuthorize(agentId)
    if (confirmed === undefined) {
      return deny(503, "start-over-uncertain", "scro could not confirm vault identity; the login was not signed")
    }

    return yield* Effect.gen(function* () {
      const current = yield* (yield* sshStores.policies).current
      const policy = current.policy
      const version = current.version ?? 0
      /** Nothing changed since the decision was made: the vault, and the policy in force. */
      const unchangedInTx = Effect.gen(function* () {
        const authority = yield* AuthorizeAuthorityContext
        return (yield* authorizeAuthorityStillValidInTx(authority.confirmed)) && (yield* policyVersion(sql)) === version
      })
      const basisChanged = () => deny(409, "changed", `scro: the policy or the vault changed while the login waited. ${runAgain}`)

      const dispatch = (approvalId: string | null, now: number): NewActionDispatch => ({
        actionId: operation.action_id,
        requestId: operation.request_id,
        gate: sshGateId,
        agentId,
        instanceId: identity.instance_id ?? null,
        tenantId: identity.tenant_id,
        tokenId: identity.token_id,
        credentialId: operation.credential_id,
        targetId: identity.target_id,
        targetRevision: identity.target_revision,
        operationId: operation.operation_id,
        requestedRole: operation.requested_role,
        resourceRef: `${operation.resource_type}:${operation.resource_id}`,
        policyVersion: version,
        opSha256: state.op_sha256,
        sqlRevision: state.sql_revision,
        idempotencyKeySha256: "",
        requestCommitment: state.request_commitment,
        approvalId,
        authorizedAt: now,
        dispatchDeadlineMs: now + dispatchWindowMs,
      })

      const allow = (answer: Allowed) =>
        Effect.gen(function* () {
          yield* audit.record({
            kind: "decision",
            gate: sshGateId,
            agentId,
            ...(answer.approvalId === undefined ? {} : { approvalId: answer.approvalId }),
            ...(answer.grantId === undefined ? {} : { grantId: answer.grantId }),
            data: {
              ...decisionData(call),
              decision: "allow",
              reason: answer.proof === undefined ? "grant" : "approval",
              policyVersion: version,
            },
          })
          const reply: ActionV1Decision = {
            schema: actionV1DecisionSchema,
            decision: "allow",
            action_id: operation.action_id,
            request_id: operation.request_id,
            credential_id: operation.credential_id,
            credential_stamp: operation.credential_stamp,
            policy_version: version,
            ...(answer.approvalId === undefined ? {} : { approval_id: answer.approvalId }),
            ...(answer.grantId === undefined ? {} : { grant_id: answer.grantId }),
            ...(answer.proof === undefined ? {} : { proof: answer.proof }),
            dispatch_deadline_ms: answer.deadline,
            permit_hash: yield* actionPermitHash(
              operation.action_id,
              operation.credential_id,
              operation.credential_stamp,
              version,
              state.request_commitment,
            ),
          }
          return Response.json(reply)
        })

      const decision = evaluateSsh(policy, { agentId, action: call })
      // No rule can allow a login; an evaluator that answers so is refused like a deny.
      if (decision.mode !== "ask") return yield* denied(call, "policy", deny(403, "policy", sshPolicyDenyMessage(call)))

      const approvals = yield* sshStores.approvals
      const signals = yield* ApprovalSignals
      const now = yield* Clock.currentTimeMillis
      const denyKey = sshStandingDenyKey(agentId, [call])
      /** One login, one approval: the nonce keeps two logins that read the same apart. */
      const fingerprint = createHash("sha256").update(`${denyKey}\n${nonce}`).digest("hex")

      const standing = yield* approvals.findDenied(fingerprint, denyKey, now)
      if (Option.isSome(standing)) {
        const { id, denyReason } = standing.value
        return yield* denied(
          call,
          "denied-by-person",
          deny(
            403,
            "denied_by_person",
            `scro: the person denied this login${denyReason === null ? "" : `: ${denyReason}`}. It stays denied for an hour after they decided.`,
            { approvalId: id, approvalUrl: `${config.origin}/approvals/${id}` },
          ),
          id,
        )
      }

      if (action.authority.grant_mode === "policy_or_grant") {
        const grants = yield* sshStores.grants
        const verified = new Set(action.proxy_verified_grant_ids)
        const active = (yield* grants.active(agentId, now, groupOf(identity.instance_id))).filter((g) => verified.has(g.id))
        const uses = coveringSshGrants(policy, decision, active, { agentId, instanceId: identity.instance_id, now })
        const use = uses?.[0]
        if (uses !== undefined && use !== undefined) {
          const used = yield* Effect.gen(function* () {
            if (request.signal.aborted || !(yield* unchangedInTx)) return false
            if (!(yield* grants.use(uses, now))) return false
            yield* audit.record({
              kind: "grant.use",
              gate: sshGateId,
              agentId,
              grantId: use.id,
              data: { count: use.count, actionId: operation.action_id, requestId: operation.request_id },
            })
            yield* insertActionDispatchInTx(sql, dispatch(null, now))
            return true
          }).pipe(sql.withTransaction, Effect.orDie)
          if (used) return yield* allow({ grantId: use.id, deadline: now + dispatchWindowMs })
        }
      }

      // The proxy process hashes its own call without the hint, which nobody verified, and compares.
      const { peer_hint: hint, ...signedAction } = action
      const actionText = yield* Effect.orDie(Effect.fromResult(canonicalJson(signedAction)))
      const intent = buildSshIntent({
        agentId,
        instanceId: identity.instance_id,
        bodyHmac: yield* bodyHmac(bodyKey(seamSecret), createHash("sha256").update(actionText).digest("hex")),
        action: call,
      })
      const intentText = yield* Effect.orDie(Effect.fromResult(canonicalJson(intent)))

      return yield* Effect.scoped(
        Effect.gen(function* () {
          const opened = yield* Effect.gen(function* () {
            if (!(yield* unchangedInTx)) return "changed" as const
            const pending = yield* approvals.pendingIds(agentId)
            if (pending.length >= pendingApprovalsCap) return "cap" as const
            if ((yield* Effect.filter(pending, signals.held)).length >= heldApprovalsPerAgent) return "cap" as const
            return yield* approvals.create({
              agentId,
              instanceId: identity.instance_id ?? null,
              displayHint: identity.display_hint ?? null,
              fingerprint,
              denyKey,
              subject: sshIntentSubject(intent),
              intentText,
              intent,
              requestId: operation.request_id,
              agentAddr: identity.agent_addr,
              now,
            })
          }).pipe(sql.withTransaction, Effect.orDie)
          if (opened === "changed") return basisChanged()
          if (opened === "cap") {
            return yield* denied(
              call,
              "pending-cap",
              deny(429, "pending-cap", `scro: machine ${agentId} already has too many requests waiting for the person's approval. ${runAgain}`),
            )
          }
          const approvalId = opened.id
          const link = { approvalId, approvalUrl: `${config.origin}/approvals/${approvalId}` }

          // Whatever ends this call, its approval does not outlive it.
          yield* Effect.addFinalizer(() => expireApprovalIn(approvals, opened, request.signal.aborted ? "abandoned" : "waiting", sshGateId))
          yield* (yield* CallerNonces).hold(approvalId, { nonce, hint })
          yield* signals.hold(approvalId, { agentId, instanceId: identity.instance_id ?? null })
          const decided = yield* signals.listen(approvalId)
          const gone = yield* Deferred.make<void>()
          yield* Effect.acquireRelease(
            Effect.sync(() => {
              const onAbort = () => {
                Effect.runFork(Deferred.succeed(gone, undefined))
              }
              request.signal.addEventListener("abort", onAbort, { once: true })
              if (request.signal.aborted) onAbort()
              return onAbort
            }),
            (onAbort) => Effect.sync(() => request.signal.removeEventListener("abort", onAbort)),
          )

          yield* sshGate.opened(opened)
          // Wall time, so a hold that spans a sleep of the host ends when the login does.
          const holdDeadline = now + sshGate.module.holdMillis
          const consumeDeadline = holdDeadline + lastTapWindowMs
          yield* awaitUntilWallClockDeadline(holdDeadline, Effect.raceFirst(Deferred.await(decided), Deferred.await(gone)))

          const read = Effect.map(approvals.find(approvalId), Option.getOrUndefined)
          let record = yield* read
          if (record?.state._tag === "Pending" && !request.signal.aborted) {
            const last = yield* signals.listen(approvalId, { silent: true })
            yield* expireApprovalIn(approvals, opened, "waiting", sshGateId)
            record = yield* read
            // A tap is being stored right now, which keeps the approval from expiring.
            if (record?.state._tag === "Pending") {
              yield* awaitUntilWallClockDeadline(consumeDeadline, Deferred.await(last))
              record = yield* read
            }
          }

          const notInTime = denied(
            call,
            request.signal.aborted ? "abandoned" : "waiting",
            deny(403, "not_approved_in_time", `scro: nobody approved this login in time, and its approval ended. ${runAgain}`, link),
            approvalId,
          )
          switch (record?.state._tag) {
            case "Approved":
              break
            case "Denied":
              return yield* denied(
                call,
                "denied-by-person",
                deny(403, "denied_by_person", `scro: the person denied this login${record.denyReason === null ? "" : `: ${record.denyReason}`}`, link),
                approvalId,
              )
            case "Settled":
              // The proxy process named its grants before this one was signed, so only the next login can use it.
              return yield* denied(
                call,
                "settled",
                deny(409, "settled", "scro: the person just allowed logins like this one. Run the command again.", link),
                approvalId,
              )
            case "Withdrawn":
              return yield* denied(call, "withdrawn", deny(403, "withdrawn", `scro: this approval was withdrawn. ${runAgain}`, link), approvalId)
            default:
              return yield* notInTime
          }

          const consumed = yield* Effect.gen(function* () {
            if (request.signal.aborted || !(yield* unchangedInTx)) return undefined
            const approved = yield* read
            if (approved?.state._tag !== "Approved") return undefined
            // Sampled after every other check, right before the approval is used up.
            const at = yield* Clock.currentTimeMillis
            const approvalEnd = approvalDeadline(approved.state)
            if (approvalEnd === undefined || approvalEnd <= at || consumeDeadline <= at) return "late" as const
            const rows = yield* sql`
              UPDATE approvals SET status = 'consumed', state = ${consumedState(sql, at)}
              WHERE id = ${approvalId} AND gate = ${sshGateId} AND status = 'approved' AND nonce = ${nonce}
              RETURNING intent, grant_scope, signature
            `
            const row = rows[0]
            if (row === undefined) return undefined
            yield* insertActionDispatchInTx(sql, dispatch(approvalId, at))
            yield* audit.record({
              kind: "approval.consume",
              gate: sshGateId,
              agentId,
              approvalId,
              data: { actionId: operation.action_id, requestId: operation.request_id, policyVersion: version },
            })
            const grantRows = yield* sql`
              SELECT id FROM grants
              WHERE approval_id = ${approvalId} AND gate = ${sshGateId} AND revoked_at IS NULL
              ORDER BY rowid DESC LIMIT 1
            `
            const grantRow = grantRows[0]
            const grantId =
              grantRow === undefined ? undefined : (yield* Schema.decodeUnknownEffect(GrantIdRow)(grantRow)).id
            return { signed: yield* Schema.decodeUnknownEffect(SignedRow)(row), grantId, deadline: at + dispatchWindowMs }
          }).pipe(sql.withTransaction, Effect.orDie)
          if (consumed === undefined) return yield* denied(call, "changed", basisChanged(), approvalId)
          if (consumed === "late") return yield* notInTime

          return yield* allow({
            approvalId,
            ...(consumed.grantId === undefined ? {} : { grantId: consumed.grantId }),
            proof: { intent_text: consumed.signed.intent, grant_text: consumed.signed.grant_scope, assertion: consumed.signed.signature },
            deadline: consumed.deadline,
          })
        }),
      )
    }).pipe(Effect.provideService(AuthorizeAuthorityContext, AuthorizeAuthorityContext.of({ confirmed })))
  })
