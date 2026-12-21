import type { GateTypes } from "../gate-module"
import type { HetznerCallAction, HetznerResolver, HetznerTargetKind } from "./classify"
import type { HetznerGrant, HetznerGrantScope } from "./grant"
import type { HetznerIntent, HetznerIntentAction } from "./intent"
import type { HetznerCredential, HetznerPolicy, HetznerPolicyEdit, HetznerRule } from "./policy"

export interface HetznerGateTypes extends GateTypes {
  readonly targetKey: HetznerTargetKind
  readonly classified: HetznerCallAction
  readonly signed: HetznerIntentAction
  readonly rule: HetznerRule
  readonly policy: HetznerPolicy
  readonly credential: HetznerCredential
  readonly intent: HetznerIntent
  readonly grantScope: HetznerGrantScope
  readonly grant: HetznerGrant
  readonly lookups: HetznerResolver
  readonly edit: HetznerPolicyEdit
}

export * from "./actions"
export * from "./classify"
export * from "./grant"
export * from "./intent"
export * from "./policy"
export * from "./present"
export * from "./scope-axes"
