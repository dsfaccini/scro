import type { GateTypes } from "../gate-module"
import type { PolarCallAction, PolarTargetKind } from "./classify"
import type { PolarGrant, PolarGrantScope } from "./grant"
import type { PolarIntent, PolarIntentAction } from "./intent"
import type { PolarResolver } from "./items"
import type { PolarCredential, PolarPolicy, PolarPolicyEdit, PolarRule } from "./policy"

export interface PolarGateTypes extends GateTypes {
  readonly targetKey: PolarTargetKind
  readonly classified: PolarCallAction
  readonly signed: PolarIntentAction
  readonly rule: PolarRule
  readonly policy: PolarPolicy
  readonly credential: PolarCredential
  readonly intent: PolarIntent
  readonly grantScope: PolarGrantScope
  readonly grant: PolarGrant
  readonly lookups: PolarResolver
  readonly edit: PolarPolicyEdit
}

export { polarAmount, polarHost } from "../route/polar"
export * from "./actions"
export * from "./classify"
export * from "./grant"
export * from "./intent"
export * from "./items"
export * from "./policy"
export * from "./present"
export * from "./scope-axes"
