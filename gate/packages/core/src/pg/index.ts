import type { GateTypes } from "../gate-module"
import type { GrantLimit, GrantOf } from "../grant"
import type { PgCallAction, PgTargetKind } from "./classify"
import type { PgIntent, PgIntentAction } from "./intent"
import type { PgCredential, PgPolicy, PgPolicyEdit, PgRule } from "./policy"

export interface PgGrantScope {
  readonly agentId: string
  readonly groupId?: string
  readonly action: "pg.read"
  readonly targetId: string
  readonly operationId: string
  readonly limit: GrantLimit
}

export type PgGrant = GrantOf<PgGrantScope>

export interface PgGateTypes extends GateTypes {
  readonly targetKey: PgTargetKind
  readonly classified: PgCallAction
  readonly signed: PgIntentAction
  readonly rule: PgRule
  readonly policy: PgPolicy
  readonly credential: PgCredential
  readonly intent: PgIntent
  readonly grantScope: PgGrantScope
  readonly grant: PgGrant
  readonly lookups: never
  readonly edit: PgPolicyEdit
}

export * from "./actions"
export * from "./classify"
export * from "./intent"
export * from "./policy"
export * from "./present"
