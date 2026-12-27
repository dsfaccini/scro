import type { GateTypes } from "../gate-module"
import type { PgCallAction, PgTargetKind } from "./classify"
import type { PgGrant, PgGrantScope } from "./grant"
import type { PgIntent, PgIntentAction } from "./intent"
import type { PgCredential, PgPolicy, PgPolicyEdit, PgRule } from "./policy"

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
export * from "./grant"
export * from "./intent"
export * from "./policy"
export * from "./present"
