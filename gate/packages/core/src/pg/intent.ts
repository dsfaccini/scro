/**
 * Intent v3 schema and helpers for `pg` gate approvals.
 * Matches `IntentRequestV3` and `IntentFact` so Vault UI's `bodyHmac`,
 * `D50` challenge digest, `sameRequest`, and `restartCheck` work unchanged.
 */
import { Effect, Option, Result, Schema } from "effect"
import type { GatheredIntent } from "../gate-module"
import { canonicalJson } from "../intent"
import { AgentText, IntentFact, IntentRequestV3, parseIntentWith } from "../intent-schema"
import { Mode } from "../mode"
import { pgActions, type PgActionName } from "./actions"
import type { PgCallAction } from "./classify"
import { PgCredential } from "./policy"

export const PgIntentAction = Schema.Struct({
  action: Schema.Literals(["pg.read", "pg.mutation"]),
  mode: Schema.optionalKey(Mode),
  targetId: Schema.String,
  targetRevision: Schema.Int,
  environment: Schema.optionalKey(Schema.String),
  endpointHostPortDb: Schema.optionalKey(Schema.String),
  tenantLabel: Schema.optionalKey(Schema.String),
  operationId: Schema.String,
  opSha256: Schema.String,
  sqlRevision: Schema.String,
  expectedObjectSha256: Schema.String,
  contractSha256: Schema.String,
  tlsCaSha256: Schema.String,
  tenantId: Schema.String,
  requestedRole: Schema.Literals(["read", "exec"]),
  resourceType: Schema.String,
  resourceId: Schema.String,
  expectedRevision: Schema.optionalKey(Schema.String),
  idempotencyKeySha256: Schema.optionalKey(Schema.String),
  displayEffect: Schema.String,
  displayArgsJson: Schema.String,
  actionId: Schema.String,
  requestCommitment: Schema.String,
})
export type PgIntentAction = typeof PgIntentAction.Type

export const PgIntent = Schema.Struct({
  version: Schema.Literal(3),
  gate: Schema.Literal("pg"),
  agentId: Schema.NonEmptyString,
  instanceId: Schema.optionalKey(Schema.NonEmptyString),
  displayHint: Schema.optionalKey(Schema.String),
  credential: PgCredential,
  request: IntentRequestV3,
  actions: Schema.Array(PgIntentAction),
  facts: Schema.Array(IntentFact),
  agentText: Schema.Array(AgentText),
})
export type PgIntent = typeof PgIntent.Type

export const parsePgIntent = parseIntentWith(PgIntent)

export const pgIntentSubject = (intent: PgIntent): string => {
  const first = intent.actions[0]
  return first === undefined ? "pg" : `${first.targetId}:${first.operationId}`
}

export const pgIntentSummary = (intent: PgIntent): string => {
  const first = intent.actions[0]
  return first === undefined ? "PostgreSQL operation" : first.displayEffect
}

export const pgIntentMatchesCredential = (intent: PgIntent, credential: PgCredential): boolean =>
  intent.credential.id === credential.id

export const pgIntentSignedActions = (intent: PgIntent): ReadonlyArray<PgIntentAction> => intent.actions

export const gatherPgIntent = (): Effect.Effect<GatheredIntent> =>
  Effect.succeed({ facts: [], agentText: [], unreviewable: [] })

export const buildPgIntentFromAction = (input: {
  readonly agentId: string
  readonly instanceId?: string
  readonly displayHint?: string
  readonly requestId: string
  readonly url: string
  readonly bodyHmac: string
  readonly action: PgCallAction
  readonly credential: PgCredential
}): PgIntent => {
  const a = input.action
  const resourceValue =
    a.resourceType !== "" && a.resourceId !== ""
      ? `${a.resourceType}:${a.resourceId}`
      : a.resourceId !== ""
        ? a.resourceId
        : a.resourceType
  const facts: Array<IntentFact> = [
    ...(a.environment === "" ? [] : [{ key: "pg:environment", label: "Environment", value: a.environment, code: true }]),
    { key: "pg:target", label: "Target", value: `${a.targetId}@rev${a.targetRevision}`, code: true },
    ...(a.endpointHostPortDb === "" ? [] : [{ key: "pg:endpoint", label: "Database", value: a.endpointHostPortDb, code: true }]),
    ...(a.tenantLabel === "" ? [] : [{ key: "pg:tenant", label: "Tenant", value: a.tenantLabel, code: false }]),
    ...(resourceValue === "" ? [] : [{ key: "pg:resource", label: "Resource", value: resourceValue, code: true }]),
    { key: "pg:operation", label: "Operation", value: a.operationId, code: true },
    { key: "pg:role", label: "Role", value: a.requestedRole, code: true },
    ...(a.expectedRevision === undefined
      ? []
      : [{ key: "pg:expected_revision", label: "Expected revision", value: a.expectedRevision, code: true }]),
    { key: "pg:sql_revision", label: "SQL revision", value: a.sqlRevision, code: true },
    { key: "pg:contract_digest", label: "Contract digest", value: a.contractSha256, code: true },
    { key: "pg:op_digest", label: "Operation digest", value: a.opSha256, code: true },
    { key: "pg:tls_ca", label: "TLS CA SHA-256", value: a.tlsCaSha256, code: true },
    ...(a.idempotencyKeySha256 === undefined
      ? []
      : [{ key: "pg:idem_digest", label: "Idempotency digest", value: a.idempotencyKeySha256, code: true }]),
    { key: "pg:args", label: "Arguments", value: a.displayArgsJson, code: true },
  ]
  return {
    version: 3,
    gate: "pg",
    agentId: input.agentId,
    ...(input.instanceId === undefined ? {} : { instanceId: input.instanceId }),
    ...(input.displayHint === undefined ? {} : { displayHint: input.displayHint }),
    credential: { id: input.credential.id },
    request: {
      method: "POST",
      url: input.url,
      sentUrl: input.url,
      bodyHmac: input.bodyHmac,
      bodyTruncated: false,
    },
    actions: [
      {
        action: a.action,
        mode: "ask",
        targetId: a.targetId,
        targetRevision: a.targetRevision,
        environment: a.environment,
        endpointHostPortDb: a.endpointHostPortDb,
        tenantLabel: a.tenantLabel,
        operationId: a.operationId,
        opSha256: a.opSha256,
        sqlRevision: a.sqlRevision,
        expectedObjectSha256: a.expectedObjectSha256,
        contractSha256: a.contractSha256,
        tlsCaSha256: a.tlsCaSha256,
        tenantId: a.tenantId,
        requestedRole: a.requestedRole,
        resourceType: a.resourceType,
        resourceId: a.resourceId,
        ...(a.expectedRevision === undefined ? {} : { expectedRevision: a.expectedRevision }),
        ...(a.idempotencyKeySha256 === undefined ? {} : { idempotencyKeySha256: a.idempotencyKeySha256 }),
        displayEffect: a.displayEffect,
        displayArgsJson: a.displayArgsJson,
        actionId: a.actionId,
        requestCommitment: a.requestCommitment,
      },
    ],
    facts,
    agentText:
      input.displayHint === undefined || input.displayHint.trim() === ""
        ? []
        : [{ key: "agent:display_hint", label: "Agent note", text: input.displayHint }],
  }
}

export const pgIntentCallAction = (intent: PgIntent): PgCallAction | undefined => {
  const a = intent.actions[0]
  if (a === undefined) return undefined
  return {
    action: a.action,
    targets: { target: a.targetId, operation: a.operationId },
    unresolved: [],
    targetId: a.targetId,
    targetRevision: a.targetRevision,
    environment: a.environment ?? "",
    endpointHostPortDb: a.endpointHostPortDb ?? "",
    tlsCaSha256: a.tlsCaSha256,
    tenantId: a.tenantId,
    tenantLabel: a.tenantLabel ?? "",
    operationId: a.operationId,
    mcpToolName: a.operationId,
    kind: a.action === "pg.mutation" ? "mutation" : "read",
    requestedRole: a.requestedRole,
    credentialId: intent.credential.id,
    credentialStamp: "",
    contractSha256: a.contractSha256,
    opSha256: a.opSha256,
    sqlRevision: a.sqlRevision,
    expectedObjectSha256: a.expectedObjectSha256,
    resourceType: a.resourceType,
    resourceId: a.resourceId,
    ...(a.expectedRevision === undefined ? {} : { expectedRevision: a.expectedRevision }),
    ...(a.idempotencyKeySha256 === undefined ? {} : { idempotencyKeySha256: a.idempotencyKeySha256 }),
    displayEffect: a.displayEffect,
    displayArgsJson: a.displayArgsJson,
    actionId: a.actionId,
    requestCommitment: a.requestCommitment,
  }
}

export const pgRecheckDifference = (
  intent: PgIntent,
  actions: ReadonlyArray<PgCallAction>,
  credential: PgCredential,
): Option.Option<{ readonly what: string }> => {
  const signed = intent.actions[0]
  const current = actions[0]
  if (signed === undefined || current === undefined) {
    return Option.some({ what: "action missing" })
  }
  if (intent.credential.id !== credential.id) {
    return Option.some({ what: "credential changed" })
  }
  if (
    signed.action !== current.action ||
    signed.targetId !== current.targetId ||
    signed.targetRevision !== current.targetRevision ||
    (signed.environment !== undefined && signed.environment !== current.environment) ||
    (signed.endpointHostPortDb !== undefined && signed.endpointHostPortDb !== current.endpointHostPortDb) ||
    signed.operationId !== current.operationId ||
    signed.opSha256 !== current.opSha256 ||
    signed.contractSha256 !== current.contractSha256 ||
    signed.sqlRevision !== current.sqlRevision ||
    signed.expectedObjectSha256 !== current.expectedObjectSha256 ||
    signed.tlsCaSha256 !== current.tlsCaSha256 ||
    signed.tenantId !== current.tenantId ||
    signed.expectedRevision !== current.expectedRevision ||
    signed.idempotencyKeySha256 !== current.idempotencyKeySha256 ||
    signed.requestCommitment !== current.requestCommitment
  ) {
    return Option.some({ what: "action commitment changed" })
  }
  return Option.none()
}

export const pgRecheckSigned = (
  signed: ReadonlyArray<PgIntentAction | PgCallAction>,
  fresh: ReadonlyArray<PgCallAction>,
): string | undefined => {
  const s = signed[0]
  const f = fresh[0]
  if (s === undefined || f === undefined) return "action missing"
  if (
    s.action !== f.action ||
    s.targetId !== f.targetId ||
    s.targetRevision !== f.targetRevision ||
    (s.environment !== undefined && s.environment !== f.environment) ||
    (s.endpointHostPortDb !== undefined && s.endpointHostPortDb !== f.endpointHostPortDb) ||
    s.operationId !== f.operationId ||
    s.opSha256 !== f.opSha256 ||
    s.contractSha256 !== f.contractSha256 ||
    s.sqlRevision !== f.sqlRevision ||
    s.expectedObjectSha256 !== f.expectedObjectSha256 ||
    s.tlsCaSha256 !== f.tlsCaSha256 ||
    s.tenantId !== f.tenantId ||
    s.expectedRevision !== f.expectedRevision ||
    s.idempotencyKeySha256 !== f.idempotencyKeySha256 ||
    s.requestCommitment !== f.requestCommitment
  ) {
    return "action commitment changed"
  }
  return undefined
}

export const pgStandingDenyKey = (action: PgCallAction): string =>
  `pg:${action.targetId}:${action.operationId}:${action.resourceId}`

export const pgStandingDenyKeyFor = (agentId: string, actions: ReadonlyArray<PgCallAction>): string => {
  const first = actions[0]
  return first === undefined ? `pg:${agentId}` : `${agentId}:${pgStandingDenyKey(first)}`
}

export const pgActionFingerprint = (action: PgCallAction): string => {
  const canon = canonicalJson({
    gate: "pg",
    tenantId: action.tenantId,
    targetId: action.targetId,
    targetRevision: action.targetRevision,
    operationId: action.operationId,
    opSha256: action.opSha256,
    contractSha256: action.contractSha256,
    sqlRevision: action.sqlRevision,
    expectedRevision: action.expectedRevision ?? "",
    idempotencyKeySha256: action.idempotencyKeySha256 ?? "",
    args: action.displayArgsJson,
  })
  return Result.isSuccess(canon) ? canon.success : action.requestCommitment
}

export const pgActionLabel = (action: PgActionName): string => pgActions[action].description
