/**
 * `POST /v1/authorize-action` and `POST /v1/action-outcome`: non-HTTP `action.v1`
 * seam endpoints. A call with no `gate` member is a PostgreSQL operation, decided
 * here; `gate: "ssh"` is an SSH login (`authorize-ssh.ts`).
 *
 * Keeps HTTP `POST /v1/authorize` completely untouched.
 */
import {
  ActionOutcomeReport,
  ActionV1,
  type ActionV1Decision,
  actionPermitHash,
  actionV1DecisionSchema,
  approvalDeadline,
  bodyHmac,
  canonicalJson,
  groupOf,
  hasDuplicateJsonKeys,
  maxCanonicalActionBytes,
  verifyActionCommitment,
} from "@scro/core"
import {
  buildPgIntentFromAction,
  classifyPgActionV1,
  coveringPgGrants,
  evaluatePgAction,
  pgActionFingerprint,
  pgGateId,
  pgIntentSubject,
  pgRecheckDifference,
  pgStandingDenyKey,
} from "@scro/core/pg"
import { Clock, Deferred, Effect, Option, Redacted, Result, Schema, type SchemaAST } from "effect"
import { SqlClient } from "effect/sql"
import {
  AuthorizeAuthorityContext,
  authorizeAuthorityStillValidInTx,
  syncStartOverForAuthorize,
} from "../approvals/start-over"
import { ApprovalSignals } from "../approvals/signals"
import { Audit } from "../audit"
import { WebConfig } from "../config"
import { bodyKey } from "../crypto"
import { readTextAtMost } from "../http"
import { pgGate } from "../pg/gate"
import { pgStores } from "../pg/pages"
import { ProxyPgTargets, type ProxyPgTargetSummary } from "../proxy-pg-targets"
import {
  ActionExecutions,
  hasDispatchedOrSettledIdempotencyKey,
  insertActionDispatchInTx,
} from "./action-executions"
import { denyDecision, dispatchWindowMs } from "./action-reply"
import { bearerMatches } from "./authorize"
import { authorizeSsh } from "./authorize-ssh"
import { heldApprovalsPerAgent, pendingApprovalsCap } from "./flow"
import { awaitUntilWallClockDeadline } from "../wall-clock"

const strict: SchemaAST.ParseOptions = { onExcessProperty: "error" }

const matchesProxyTarget = (
  targets: ReadonlyArray<ProxyPgTargetSummary>,
  action: ActionV1,
): boolean => {
  const t = targets.find((x) => x.target_id === action.identity.target_id)
  if (t === undefined) return false
  const endpointHostPortDb = `${t.endpoint.host.toLowerCase()}:${t.endpoint.port}/${t.endpoint.database}`
  if (
    t.target_revision !== action.identity.target_revision ||
    t.environment !== action.identity.environment ||
    endpointHostPortDb !== action.identity.endpoint_host_port_db ||
    t.tls_ca_sha256 !== action.state.tls_ca_sha256 ||
    t.contract_sha256 !== action.state.contract_sha256
  ) {
    return false
  }
  const op = t.operations.find((o) => o.operation_id === action.operation.operation_id)
  if (op === undefined) return false
  const wantCred = action.operation.kind === "mutation" ? t.principals.exec_credential_id : t.principals.read_credential_id
  if (action.operation.credential_id !== wantCred) return false
  return (
    op.kind === action.operation.kind &&
    op.op_sha256 === action.state.op_sha256 &&
    op.sql_revision === action.state.sql_revision &&
    op.expected_object_sha256 === action.state.expected_object_sha256 &&
    op.output_schema_sha256 === action.operation.output_schema_sha256
  )
}

const currentPgPolicyVersion = (sql: SqlClient.SqlClient) =>
  sql<{ readonly version: number }>`SELECT COALESCE(MAX(version), 0) AS version FROM policy_versions WHERE gate = ${pgGateId}`.pipe(
    Effect.map((rows) => rows[0]?.version ?? 0),
    Effect.orDie,
  )

const parseJsonUnknown = (text: string): unknown => JSON.parse(text)

const readStrictJson = <A>(
  request: Request,
  schema: Schema.Codec<A, unknown>,
  maxBytes: number,
): Effect.Effect<Option.Option<A>> =>
  Effect.gen(function* () {
    const rawLen = Number(request.headers.get("content-length") ?? 0)
    if (Number.isFinite(rawLen) && rawLen > maxBytes) return Option.none<A>()
    const text = yield* Effect.tryPromise(() => readTextAtMost(request, maxBytes)).pipe(
      Effect.option,
      Effect.map((opt) => Option.flatMap(opt, Option.fromNullishOr)),
    )
    if (Option.isNone(text)) return Option.none<A>()
    if (hasDuplicateJsonKeys(text.value)) return Option.none<A>()
    const parsed = yield* Effect.try(() => parseJsonUnknown(text.value)).pipe(Effect.option)
    if (Option.isNone(parsed)) return Option.none<A>()
    const decoded = Schema.decodeUnknownOption(schema, strict)(parsed.value)
    return decoded
  })

type ConsumeOutcome =
  | { readonly _tag: "Aborted" }
  | { readonly _tag: "BasisChanged"; readonly reason: string }
  | { readonly _tag: "DuplicateIdempotency" }
  | { readonly _tag: "Expired" }
  | { readonly _tag: "HoldTimedOut" }
  | { readonly _tag: "NotApproved" }
  | { readonly _tag: "Consumed"; readonly dispatchDeadlineMs: number }

/**
 * Consumes an approved single-use `pg.mutation` approval and inserts its
 * `action_executions` dispatch row inside ONE SQLite write transaction after
 * verifying `!signal.aborted`, unchanged policy version, and unchanged authority.
 */
const consumeAndDispatchInTx = (input: {
  readonly approvalId: string
  readonly action: ActionV1
  readonly capturedPolicyVersion: number
  readonly signal: AbortSignal
  readonly resourceRef: string
  readonly holdDeadlineMs?: number
}) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient
    const approvals = yield* pgStores.approvals
    const audit = yield* Audit
    const authority = yield* Effect.serviceOption(AuthorizeAuthorityContext)

    const result: ConsumeOutcome = yield* sql
      .withTransaction(
        Effect.gen(function* () {
          if (input.signal.aborted) {
            const out: ConsumeOutcome = { _tag: "Aborted" }
            return out
          }
          const latestVersion = yield* currentPgPolicyVersion(sql)
          if (latestVersion !== input.capturedPolicyVersion) {
            const out: ConsumeOutcome = { _tag: "BasisChanged", reason: "policy_version_changed" }
            return out
          }
          if (Option.isSome(authority)) {
            const valid = yield* authorizeAuthorityStillValidInTx(authority.value.confirmed)
            if (!valid) {
              const out: ConsumeOutcome = { _tag: "BasisChanged", reason: "authority_changed" }
              return out
            }
          }
          const found = yield* approvals.find(input.approvalId)
          if (Option.isSome(found) && found.value.state._tag === "Expired") {
            const out: ConsumeOutcome = { _tag: "Expired" }
            return out
          }
          if (Option.isNone(found) || found.value.state._tag !== "Approved") {
            const out: ConsumeOutcome = { _tag: "NotApproved" }
            return out
          }
          if (input.action.operation.kind === "mutation") {
            const dup = yield* hasDispatchedOrSettledIdempotencyKey(sql, {
              tenantId: input.action.identity.tenant_id,
              targetId: input.action.identity.target_id,
              operationId: input.action.operation.operation_id,
              idempotencyKeySha256: input.action.state.idempotency_key_sha256 ?? "",
            })
            if (dup) {
              const out: ConsumeOutcome = { _tag: "DuplicateIdempotency" }
              return out
            }
          }
          const callAction = classifyPgActionV1(input.action)
          const diff = pgRecheckDifference(found.value.intent, [callAction], { id: input.action.operation.credential_id })
          if (Option.isSome(diff)) {
            const out: ConsumeOutcome = { _tag: "BasisChanged", reason: diff.value.what }
            return out
          }
          // Decisive deadline instant: sample wall time immediately after final
          // policy, authority, idempotency, and intent validation, right before
          // the atomic Consume UPDATE and dispatch row insertion.
          const now = yield* Clock.currentTimeMillis
          const deadlineMs = now + dispatchWindowMs
          const approvalEnd = approvalDeadline(found.value.state)
          if (approvalEnd === undefined || approvalEnd <= now) {
            const out: ConsumeOutcome = { _tag: "Expired" }
            return out
          }
          if (input.holdDeadlineMs !== undefined && now >= input.holdDeadlineMs) {
            const out: ConsumeOutcome = { _tag: "HoldTimedOut" }
            return out
          }
          const applied = yield* Effect.result(approvals.apply(input.approvalId, { _tag: "Consume", at: now }))
          if (Result.isFailure(applied)) {
            const out: ConsumeOutcome = applied.failure._tag === "DeadlinePassed" ? { _tag: "Expired" } : { _tag: "NotApproved" }
            return out
          }
          yield* insertActionDispatchInTx(sql, {
            actionId: input.action.operation.action_id,
            requestId: input.action.operation.request_id,
            gate: pgGateId,
            agentId: input.action.identity.agent_id,
            instanceId: input.action.identity.instance_id ?? null,
            tenantId: input.action.identity.tenant_id,
            tokenId: input.action.identity.token_id,
            credentialId: input.action.operation.credential_id,
            targetId: input.action.identity.target_id,
            targetRevision: input.action.identity.target_revision,
            operationId: input.action.operation.operation_id,
            requestedRole: input.action.operation.requested_role,
            resourceRef: input.resourceRef,
            policyVersion: input.capturedPolicyVersion,
            opSha256: input.action.state.op_sha256,
            sqlRevision: input.action.state.sql_revision,
            idempotencyKeySha256: input.action.state.idempotency_key_sha256 ?? "",
            requestCommitment: input.action.state.request_commitment,
            approvalId: input.approvalId,
            authorizedAt: now,
            dispatchDeadlineMs: deadlineMs,
          })
          const out: ConsumeOutcome = { _tag: "Consumed", dispatchDeadlineMs: deadlineMs }
          return out
        }),
      )
      .pipe(Effect.orDie)

    if (result._tag === "Consumed") {
      yield* audit.record({
        kind: "approval.consume",
        gate: pgGateId,
        agentId: input.action.identity.agent_id,
        approvalId: input.approvalId,
        data: {
          actionId: input.action.operation.action_id,
          requestId: input.action.operation.request_id,
          policyVersion: input.capturedPolicyVersion,
        },
      })
    }
    return result
  })

export const authorizeAction = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.seamSecret === undefined) {
      return Response.json({ error: "SCRO_GATE_SEAM_SECRET is not set" }, { status: 503 })
    }
    if (!bearerMatches(request.headers.get("authorization"), config.seamSecret)) {
      return Response.json({ error: "Unauthorized" }, { status: 401, headers: { "www-authenticate": "Bearer" } })
    }
    const decoded = yield* readStrictJson(request, ActionV1, maxCanonicalActionBytes)
    if (Option.isNone(decoded)) {
      return Response.json(
        denyDecision("unknown", "unknown", 400, "malformed", "scro: invalid or oversized action.v1 payload"),
        { status: 400 },
      )
    }
    const action: ActionV1 = {
      ...decoded.value,
      identity: { ...decoded.value.identity, agent_id: decoded.value.identity.agent_id.toLowerCase() },
    }
    const secretStr = Redacted.value(config.seamSecret)
    const commitmentOk = yield* verifyActionCommitment(secretStr, action)
    if (!commitmentOk) {
      return Response.json(
        denyDecision(action.operation.action_id, action.operation.request_id, 403, "bad_commitment", "scro: request_commitment verification failed"),
      )
    }
    const canonAction = canonicalJson(action)
    if (Result.isFailure(canonAction) || new TextEncoder().encode(canonAction.success).byteLength > maxCanonicalActionBytes) {
      return Response.json(
        denyDecision(action.operation.action_id, action.operation.request_id, 400, "malformed", "scro: canonical action.v1 exceeds 64 KiB"),
        { status: 400 },
      )
    }
    if (action.gate === "ssh") return yield* authorizeSsh(request, action, secretStr)
    if (action.ssh_nonce !== undefined || action.proxy_verified_grant_ids !== undefined || action.peer_hint !== undefined) {
      return Response.json(
        denyDecision(action.operation.action_id, action.operation.request_id, 400, "malformed", "scro: the action carries an SSH member without the ssh gate"),
        { status: 400 },
      )
    }

    const proxyTargets = yield* ProxyPgTargets
    const liveTargets = yield* proxyTargets.list.pipe(Effect.option)
    if (Option.isNone(liveTargets)) {
      return Response.json(
        denyDecision(
          action.operation.action_id,
          action.operation.request_id,
          503,
          "targets_unavailable",
          "scro: enrolled pg.target.v1 list is unavailable; refusing fail-closed",
        ),
      )
    }
    if (!matchesProxyTarget(liveTargets.value, action)) {
      return Response.json(
        denyDecision(action.operation.action_id, action.operation.request_id, 403, "contract_drift", "scro: action does not match enrolled pg.target.v1 bundle"),
      )
    }

    const confirmedAuthority = yield* syncStartOverForAuthorize(action.identity.agent_id)
    if (confirmedAuthority === undefined) {
      return Response.json(
        denyDecision(
          action.operation.action_id,
          action.operation.request_id,
          503,
          "start-over-uncertain",
          "scro could not confirm vault identity; the request was not sent",
        ),
      )
    }

    const policies = yield* pgStores.policies
    const currentPolicy = yield* policies.current
    const capturedVersion = currentPolicy.version ?? 0
    if (currentPolicy.version === null) {
      return Response.json(
        denyDecision(action.operation.action_id, action.operation.request_id, 403, "contract_drift", "scro: no signed pg policy version is in force"),
      )
    }

    const callAction = classifyPgActionV1(action)
    const evaluation = evaluatePgAction(currentPolicy.policy, callAction)
    const resourceRef = `${action.operation.resource_type}:${action.operation.resource_id}`
    const sql = yield* SqlClient.SqlClient
    const audit = yield* Audit

    return yield* Effect.gen(function* () {
      const authority = yield* AuthorizeAuthorityContext
      const unchangedBasis = Effect.gen(function* () {
        if (!(yield* authorizeAuthorityStillValidInTx(authority.confirmed))) return false
        return (yield* currentPgPolicyVersion(sql)) === capturedVersion
      })

      if (evaluation.mode === "deny") {
        yield* audit.record({
          kind: "decision",
          gate: pgGateId,
          agentId: action.identity.agent_id,
          data: {
            decision: "deny",
            reason: evaluation.reason,
            actionId: action.operation.action_id,
            requestId: action.operation.request_id,
          },
        })
        return Response.json(
          denyDecision(
            action.operation.action_id,
            action.operation.request_id,
            403,
            evaluation.reason,
            evaluation.message ?? "scro: denied by pg policy",
          ),
        )
      }

      if (evaluation.mode === "allow" && action.operation.kind === "read") {
        const now = yield* Clock.currentTimeMillis
        const deadlineMs = now + dispatchWindowMs
        const allowed = yield* sql
          .withTransaction(
            Effect.gen(function* () {
              if (request.signal.aborted) return false
              if (!(yield* unchangedBasis)) return false
              yield* insertActionDispatchInTx(sql, {
                actionId: action.operation.action_id,
                requestId: action.operation.request_id,
                gate: pgGateId,
                agentId: action.identity.agent_id,
                instanceId: action.identity.instance_id ?? null,
                tenantId: action.identity.tenant_id,
                tokenId: action.identity.token_id,
                credentialId: action.operation.credential_id,
                targetId: action.identity.target_id,
                targetRevision: action.identity.target_revision,
                operationId: action.operation.operation_id,
                requestedRole: action.operation.requested_role,
                resourceRef,
                policyVersion: capturedVersion,
                opSha256: action.state.op_sha256,
                sqlRevision: action.state.sql_revision,
                idempotencyKeySha256: action.state.idempotency_key_sha256 ?? "",
                requestCommitment: action.state.request_commitment,
                approvalId: null,
                authorizedAt: now,
                dispatchDeadlineMs: deadlineMs,
              })
              return true
            }),
          )
          .pipe(Effect.orDie)
        if (!allowed) {
          return Response.json(
            denyDecision(
              action.operation.action_id,
              action.operation.request_id,
              503,
              "start-over-uncertain",
              "scro: authorization basis changed before dispatch",
            ),
          )
        }
        const permitHash = yield* actionPermitHash(
          action.operation.action_id,
          action.operation.credential_id,
          action.operation.credential_stamp,
          capturedVersion,
          action.state.request_commitment,
        )
        yield* audit.record({
          kind: "decision",
          gate: pgGateId,
          agentId: action.identity.agent_id,
          data: {
            decision: "allow",
            reason: "policy",
            actionId: action.operation.action_id,
            requestId: action.operation.request_id,
            policyVersion: capturedVersion,
          },
        })
        const reply: ActionV1Decision = {
          schema: actionV1DecisionSchema,
          decision: "allow",
          action_id: action.operation.action_id,
          request_id: action.operation.request_id,
          credential_id: action.operation.credential_id,
          credential_stamp: action.operation.credential_stamp,
          policy_version: capturedVersion,
          dispatch_deadline_ms: deadlineMs,
          permit_hash: permitHash,
        }
        return Response.json(reply)
      }

      // Mutations are strictly single-use: zero grant lookup.
      if (action.operation.kind === "mutation" && action.authority.grant_mode !== "single_use_only") {
        return Response.json(
          denyDecision(action.operation.action_id, action.operation.request_id, 403, "grant_forbidden", "scro: pg.mutation requires grant_mode single_use_only"),
        )
      }
      if (action.operation.kind === "mutation") {
        const dup = yield* hasDispatchedOrSettledIdempotencyKey(sql, {
          tenantId: action.identity.tenant_id,
          targetId: action.identity.target_id,
          operationId: action.operation.operation_id,
          idempotencyKeySha256: action.state.idempotency_key_sha256 ?? "",
        })
        if (dup) {
          return Response.json(
            denyDecision(
              action.operation.action_id,
              action.operation.request_id,
              409,
              "duplicate_idempotency_key",
              "scro: mutation with this idempotency key was already dispatched or settled",
            ),
          )
        }
      }

      const approvals = yield* pgStores.approvals
      yield* pgGate.expireOverdue
      const signals = yield* ApprovalSignals
      const fingerprint = pgActionFingerprint(callAction)
      const denyKey = pgStandingDenyKey(callAction)
      const now = yield* Clock.currentTimeMillis

      // Enforce standing 1-hour deny cool-off before consuming, granting, opening, or holding.
      const standing = yield* approvals.findDenied(fingerprint, denyKey, now)
      if (Option.isSome(standing)) {
        return Response.json(
          denyDecision(
            action.operation.action_id,
            action.operation.request_id,
            403,
            "denied_by_person",
            `scro: denied by the person (${standing.value.id}); retry later`,
            { approvalId: standing.value.id, approvalUrl: `${config.origin}/approvals/${standing.value.id}` },
          ),
        )
      }

      // For pg.read configured to ask, honor an active covering pg grant before opening an approval.
      if (
        action.operation.kind === "read" &&
        evaluation.mode === "ask" &&
        action.authority.grant_mode === "policy_or_grant"
      ) {
        const grants = yield* pgStores.grants
        const groupId = groupOf(action.identity.instance_id)
        const activeGrants = yield* grants.active(action.identity.agent_id, now, groupId)
        const uses = coveringPgGrants(
          currentPolicy.policy,
          { mode: "ask", actions: [{ action: callAction, mode: "ask", because: { _tag: "Rules", rules: [] } }] },
          activeGrants,
          { agentId: action.identity.agent_id, instanceId: action.identity.instance_id, now },
        )
        if (uses !== undefined && uses.length > 0) {
          const deadlineMs = now + dispatchWindowMs
          const grantOutcome = yield* sql
            .withTransaction(
              Effect.gen(function* () {
                if (request.signal.aborted) return "aborted" as const
                if (!(yield* unchangedBasis)) return "authority_changed" as const
                if (!(yield* grants.use(uses, now))) return "unavailable" as const
                for (const u of uses) {
                  yield* audit.record({
                    kind: "grant.use",
                    gate: pgGateId,
                    agentId: action.identity.agent_id,
                    grantId: u.id,
                    data: { count: u.count, actionId: action.operation.action_id, requestId: action.operation.request_id },
                  })
                }
                yield* insertActionDispatchInTx(sql, {
                  actionId: action.operation.action_id,
                  requestId: action.operation.request_id,
                  gate: pgGateId,
                  agentId: action.identity.agent_id,
                  instanceId: action.identity.instance_id ?? null,
                  tenantId: action.identity.tenant_id,
                  tokenId: action.identity.token_id,
                  credentialId: action.operation.credential_id,
                  targetId: action.identity.target_id,
                  targetRevision: action.identity.target_revision,
                  operationId: action.operation.operation_id,
                  requestedRole: action.operation.requested_role,
                  resourceRef,
                  policyVersion: capturedVersion,
                  opSha256: action.state.op_sha256,
                  sqlRevision: action.state.sql_revision,
                  idempotencyKeySha256: action.state.idempotency_key_sha256 ?? "",
                  requestCommitment: action.state.request_commitment,
                  approvalId: null,
                  authorizedAt: now,
                  dispatchDeadlineMs: deadlineMs,
                })
                return "granted" as const
              }),
            )
            .pipe(Effect.orDie)
          if (grantOutcome === "granted") {
            const firstGrantId = uses[0]?.id
            const permitHash = yield* actionPermitHash(
              action.operation.action_id,
              action.operation.credential_id,
              action.operation.credential_stamp,
              capturedVersion,
              action.state.request_commitment,
            )
            const reply: ActionV1Decision = {
              schema: actionV1DecisionSchema,
              decision: "allow",
              action_id: action.operation.action_id,
              request_id: action.operation.request_id,
              credential_id: action.operation.credential_id,
              credential_stamp: action.operation.credential_stamp,
              policy_version: capturedVersion,
              ...(firstGrantId === undefined ? {} : { grant_id: firstGrantId }),
              dispatch_deadline_ms: deadlineMs,
              permit_hash: permitHash,
            }
            return Response.json(reply)
          }
          if (grantOutcome === "authority_changed") {
            return Response.json(
              denyDecision(
                action.operation.action_id,
                action.operation.request_id,
                503,
                "start-over-uncertain",
                "scro: authorization basis changed before grant dispatch",
              ),
            )
          }
          if (grantOutcome === "aborted") {
            return Response.json(
              denyDecision(
                action.operation.action_id,
                action.operation.request_id,
                403,
                "abandoned",
                "scro: caller disconnected before grant dispatch",
              ),
            )
          }
        }
      }

      const actionBytes = new TextEncoder().encode(canonAction.success)
      const digestBuf = yield* Effect.promise(() => crypto.subtle.digest("SHA-256", actionBytes))
      const bodyShaHex = Array.from(new Uint8Array(digestBuf), (b) => b.toString(16).padStart(2, "0")).join("")
      const hmacHex = yield* bodyHmac(bodyKey(secretStr), bodyShaHex)

      const tryConsumeApproved = (approvalId: string, holdDeadlineMs?: number) =>
        Effect.gen(function* () {
          const postHoldTargets = yield* proxyTargets.list.pipe(Effect.option)
          if (Option.isNone(postHoldTargets)) {
            return Response.json(
              denyDecision(
                action.operation.action_id,
                action.operation.request_id,
                503,
                "targets_unavailable",
                "scro: enrolled pg.target.v1 list is unavailable; refusing fail-closed",
              ),
            )
          }
          if (!matchesProxyTarget(postHoldTargets.value, action)) {
            return Response.json(
              denyDecision(
                action.operation.action_id,
                action.operation.request_id,
                403,
                "contract_drift",
                "scro: action does not match enrolled pg.target.v1 bundle",
              ),
            )
          }
          const consumed = yield* consumeAndDispatchInTx({
            approvalId,
            action,
            capturedPolicyVersion: capturedVersion,
            signal: request.signal,
            resourceRef,
            ...(holdDeadlineMs === undefined ? {} : { holdDeadlineMs }),
          })
          if (consumed._tag === "Consumed") {
            const permitHash = yield* actionPermitHash(
              action.operation.action_id,
              action.operation.credential_id,
              action.operation.credential_stamp,
              capturedVersion,
              action.state.request_commitment,
            )
            const reply: ActionV1Decision = {
              schema: actionV1DecisionSchema,
              decision: "allow",
              action_id: action.operation.action_id,
              request_id: action.operation.request_id,
              credential_id: action.operation.credential_id,
              credential_stamp: action.operation.credential_stamp,
              policy_version: capturedVersion,
              approval_id: approvalId,
              dispatch_deadline_ms: consumed.dispatchDeadlineMs,
              permit_hash: permitHash,
            }
            return Response.json(reply)
          }
          if (consumed._tag === "DuplicateIdempotency") {
            return Response.json(
              denyDecision(
                action.operation.action_id,
                action.operation.request_id,
                409,
                "duplicate_idempotency_key",
                "scro: mutation with this idempotency key was already dispatched or settled",
              ),
            )
          }
          if (consumed._tag === "BasisChanged") {
            return Response.json(
              denyDecision(
                action.operation.action_id,
                action.operation.request_id,
                consumed.reason === "authority_changed" ? 503 : 403,
                consumed.reason === "authority_changed" ? "start-over-uncertain" : "contract_drift",
                `scro: authorization basis changed (${consumed.reason})`,
              ),
            )
          }
          if (consumed._tag === "Expired") {
            yield* pgGate.expireOverdue
            return Response.json(
              denyDecision(
                action.operation.action_id,
                action.operation.request_id,
                403,
                "expired",
                `scro: approval ${approvalId} expired; retry to ask again`,
                { approvalId, approvalUrl: `${config.origin}/approvals/${approvalId}` },
              ),
            )
          }
          if (consumed._tag === "HoldTimedOut") {
            const approvalUrl = `${config.origin}/approvals/${approvalId}`
            return Response.json(
              denyDecision(
                action.operation.action_id,
                action.operation.request_id,
                403,
                "pending_approval",
                `scro: approval required (${approvalId}) — approve in scro and retry with identical arguments`,
                { pendingApproval: true, approvalId, approvalUrl },
              ),
            )
          }
          return Response.json(
            denyDecision(action.operation.action_id, action.operation.request_id, 409, "approval_unavailable", "scro: approval is no longer available"),
          )
        })

      const existingApproved = yield* approvals.findApproved(fingerprint, now)
      if (Option.isSome(existingApproved)) {
        return yield* tryConsumeApproved(existingApproved.value.id)
      }

      const intent = buildPgIntentFromAction({
        agentId: action.identity.agent_id,
        ...(action.identity.instance_id === undefined ? {} : { instanceId: action.identity.instance_id }),
        ...(action.identity.display_hint === undefined ? {} : { displayHint: action.identity.display_hint }),
        requestId: action.operation.request_id,
        url: `https://pg.scro.agent/mcp/${action.identity.target_id}`,
        bodyHmac: hmacHex,
        action: callAction,
        credential: { id: action.operation.credential_id },
      })
      const intentText = canonicalJson(intent)
      if (Result.isFailure(intentText)) {
        return Response.json(
          denyDecision(action.operation.action_id, action.operation.request_id, 500, "intent_error", "scro: failed to build approval intent"),
        )
      }

      type OpenOutcome =
        | { readonly _tag: "AuthorityChanged" }
        | { readonly _tag: "CapPending" }
        | { readonly _tag: "CapHeld" }
        | { readonly _tag: "Ready"; readonly approvalId: string; readonly created: boolean }

      const opened: OpenOutcome = yield* sql
        .withTransaction(
          Effect.gen(function* () {
            if (!(yield* unchangedBasis)) return { _tag: "AuthorityChanged" } as const
            const existingPending = yield* approvals.findPending(fingerprint)
            if (Option.isSome(existingPending)) {
              yield* approvals.joined(existingPending.value.id, action.operation.request_id, intentText.success, fingerprint)
              return { _tag: "Ready", approvalId: existingPending.value.id, created: false } as const
            }
            const pending = yield* approvals.pendingIds(action.identity.agent_id)
            if (pending.length >= pendingApprovalsCap) return { _tag: "CapPending" } as const
            const held = yield* Effect.filter(pending, signals.held)
            if (held.length >= heldApprovalsPerAgent) return { _tag: "CapHeld" } as const
            const createdRecord = yield* approvals.create({
              agentId: action.identity.agent_id,
              instanceId: action.identity.instance_id ?? null,
              displayHint: action.identity.display_hint ?? null,
              fingerprint,
              denyKey,
              subject: pgIntentSubject(intent),
              intentText: intentText.success,
              intent,
              requestId: action.operation.request_id,
              agentAddr: action.identity.agent_addr,
              now,
            })
            return { _tag: "Ready", approvalId: createdRecord.id, created: true } as const
          }),
        )
        .pipe(Effect.orDie)

      if (opened._tag === "AuthorityChanged") {
        return Response.json(
          denyDecision(
            action.operation.action_id,
            action.operation.request_id,
            503,
            "start-over-uncertain",
            "scro: authorization basis changed before opening approval",
          ),
        )
      }
      if (opened._tag === "CapPending") {
        return Response.json(
          denyDecision(
            action.operation.action_id,
            action.operation.request_id,
            429,
            "pending-cap",
            `scro: machine ${action.identity.agent_id} already has ${pendingApprovalsCap} requests pending the person's approval`,
          ),
        )
      }
      if (opened._tag === "CapHeld") {
        return Response.json(
          denyDecision(
            action.operation.action_id,
            action.operation.request_id,
            429,
            "pending-cap",
            `scro: machine ${action.identity.agent_id} already has ${heldApprovalsPerAgent} requests waiting for the person's approval`,
          ),
        )
      }

      const approvalId = opened.approvalId
      if (opened.created) {
        const rec = yield* approvals.find(approvalId)
        if (Option.isSome(rec)) {
          yield* pgGate.opened(rec.value)
        }
      }

      const approvalUrl = `${config.origin}/approvals/${approvalId}`
      const holdDeadlineMs = pgGate.module.holdMillis > 0 ? (yield* Clock.currentTimeMillis) + pgGate.module.holdMillis : undefined
      const wakeResult: "woken" | "aborted" | "timeout" =
        holdDeadlineMs === undefined
          ? "timeout"
          : yield* Effect.scoped(
              Effect.gen(function* () {
                yield* signals.hold(approvalId)
                const waiter = yield* signals.listen(approvalId)
                const abortDeferred = yield* Deferred.make<void>()
                const onAbort = () => {
                  Effect.runFork(Deferred.succeed(abortDeferred, undefined))
                }
                request.signal.addEventListener("abort", onAbort, { once: true })
                if (request.signal.aborted) {
                  onAbort()
                }
                return yield* awaitUntilWallClockDeadline(
                  holdDeadlineMs,
                  Effect.raceFirst(
                    Deferred.await(waiter).pipe(Effect.as<"woken">("woken")),
                    Deferred.await(abortDeferred).pipe(Effect.as<"aborted">("aborted")),
                  ),
                ).pipe(
                  Effect.map(Option.getOrElse((): "woken" | "aborted" | "timeout" => "timeout")),
                  Effect.ensuring(
                    Effect.sync(() => {
                      request.signal.removeEventListener("abort", onAbort)
                    }),
                  ),
                )
              }),
            )

      yield* pgGate.expireOverdue
      if (!request.signal.aborted) {
        const updated = yield* approvals.find(approvalId)
        if (Option.isSome(updated)) {
          if (updated.value.state._tag === "Expired") {
            return Response.json(
              denyDecision(action.operation.action_id, action.operation.request_id, 403, "expired", `scro: approval ${approvalId} expired; retry to ask again`, { approvalId, approvalUrl }),
            )
          }
          if (updated.value.state._tag === "Denied") {
            return Response.json(
              denyDecision(action.operation.action_id, action.operation.request_id, 403, "denied_by_person", "scro: approval was denied by the person", { approvalId, approvalUrl }),
            )
          }
          if (updated.value.state._tag === "Approved") {
            const postHoldNow = yield* Clock.currentTimeMillis
            const approvalEnd = approvalDeadline(updated.value.state)
            if (approvalEnd !== undefined && postHoldNow >= approvalEnd) {
              yield* pgGate.expireOverdue
              return Response.json(
                denyDecision(action.operation.action_id, action.operation.request_id, 403, "expired", `scro: approval ${approvalId} expired; retry to ask again`, { approvalId, approvalUrl }),
              )
            }
            if (wakeResult === "woken" && holdDeadlineMs !== undefined && postHoldNow < holdDeadlineMs) {
              return yield* tryConsumeApproved(approvalId, holdDeadlineMs)
            }
          }
        }
      }
      return Response.json(
        denyDecision(
          action.operation.action_id,
          action.operation.request_id,
          403,
          "pending_approval",
          `scro: approval required (${approvalId}) — approve in scro and retry with identical arguments`,
          { pendingApproval: true, approvalId, approvalUrl },
        ),
      )
    }).pipe(
      Effect.provideService(AuthorizeAuthorityContext, AuthorizeAuthorityContext.of({ confirmed: confirmedAuthority })),
    )
  })

export const actionOutcome = (request: Request) =>
  Effect.gen(function* () {
    const config = yield* WebConfig
    if (config.seamSecret === undefined) {
      return Response.json({ error: "SCRO_GATE_SEAM_SECRET is not set" }, { status: 503 })
    }
    if (!bearerMatches(request.headers.get("authorization"), config.seamSecret)) {
      return Response.json({ error: "Unauthorized" }, { status: 401, headers: { "www-authenticate": "Bearer" } })
    }
    const decoded = yield* readStrictJson(request, ActionOutcomeReport, 16 * 1024)
    if (Option.isNone(decoded)) {
      return Response.json({ error: "invalid action.v1.outcome payload" }, { status: 400 })
    }
    const executions = yield* ActionExecutions
    const ok = yield* executions.recordOutcome(decoded.value)
    if (!ok) {
      return Response.json({ error: "action execution not found or already settled" }, { status: 409 })
    }
    return Response.json({ ok: true })
  })
