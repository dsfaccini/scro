/**
 * Classifier for `pg` gate actions (from `action.v1` or synthetic authorize calls).
 */
import { Effect, Result } from "effect"
import type { ActionV1 } from "../action-v1"
import type { AuthorizeRequest } from "../authorize-request"
import type { ClassifiedCall, Unclassified } from "../gate-module"
import { canonicalJson } from "../intent"
import type { ClassifiedShape } from "../policy"
import type { PgActionName } from "./actions"

export type PgTargetKind = "target" | "operation"

export interface PgCallAction extends ClassifiedShape<PgTargetKind> {
  readonly action: PgActionName
  readonly targets: Readonly<Partial<Record<PgTargetKind, string>>>
  readonly unresolved: ReadonlyArray<PgTargetKind>
  readonly targetId: string
  readonly targetRevision: number
  readonly environment: string
  readonly endpointHostPortDb: string
  readonly tlsCaSha256: string
  readonly tenantId: string
  readonly tenantLabel: string
  readonly operationId: string
  readonly mcpToolName: string
  readonly kind: "read" | "mutation"
  readonly requestedRole: "read" | "exec"
  readonly credentialId: string
  readonly credentialStamp: string
  readonly contractSha256: string
  readonly opSha256: string
  readonly sqlRevision: string
  readonly expectedObjectSha256: string
  readonly resourceType: string
  readonly resourceId: string
  readonly expectedRevision?: string
  readonly idempotencyKeySha256?: string
  readonly displayEffect: string
  readonly displayArgsJson: string
  readonly actionId: string
  readonly requestCommitment: string
}

const canonicalDisplayArgs = (value: unknown): string => {
  const res = canonicalJson(value)
  return Result.isSuccess(res) ? res.success : JSON.stringify(value)
}

export const classifyPgActionV1 = (action: ActionV1): PgCallAction => ({
  action: action.operation.kind === "mutation" ? "pg.mutation" : "pg.read",
  targets: { target: action.identity.target_id, operation: action.operation.operation_id },
  unresolved: [],
  targetId: action.identity.target_id,
  targetRevision: action.identity.target_revision,
  environment: action.identity.environment,
  endpointHostPortDb: action.identity.endpoint_host_port_db,
  tlsCaSha256: action.state.tls_ca_sha256,
  tenantId: action.identity.tenant_id,
  tenantLabel: action.identity.tenant_label,
  operationId: action.operation.operation_id,
  mcpToolName: action.operation.mcp_tool_name,
  kind: action.operation.kind,
  requestedRole: action.operation.requested_role,
  credentialId: action.operation.credential_id,
  credentialStamp: action.operation.credential_stamp,
  contractSha256: action.state.contract_sha256,
  opSha256: action.state.op_sha256,
  sqlRevision: action.state.sql_revision,
  expectedObjectSha256: action.state.expected_object_sha256,
  resourceType: action.operation.resource_type,
  resourceId: action.operation.resource_id,
  ...(action.state.expected_revision === undefined ? {} : { expectedRevision: action.state.expected_revision }),
  ...(action.state.idempotency_key_sha256 === undefined ? {} : { idempotencyKeySha256: action.state.idempotency_key_sha256 }),
  displayEffect: action.operation.display_effect,
  displayArgsJson: canonicalDisplayArgs(action.operation.display_args),
  actionId: action.operation.action_id,
  requestCommitment: action.state.request_commitment,
})

/**
 * The HTTP `/v1/authorize` entry point always refuses `pg` calls because
 * PostgreSQL operations must arrive on `POST /v1/authorize-action`.
 */
export const classifyPgHttp = (_call: AuthorizeRequest): Effect.Effect<ClassifiedCall<PgCallAction>, Unclassified> =>
  Effect.fail({
    code: "pg_non_http",
    message: "pg gate accepts action.v1 calls on POST /v1/authorize-action only",
  })

export const pgTargetKinds: ReadonlyArray<PgTargetKind> = ["target", "operation"]
