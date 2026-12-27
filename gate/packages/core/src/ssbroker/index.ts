import type { GateTypes } from "../gate-module"
import type { SsbrokerCallAction, SsbrokerTargetKind } from "./classify"
import type { SsbrokerGrant, SsbrokerGrantScope } from "./grant"
import type { SsbrokerIntent, SsbrokerIntentAction } from "./intent"
import type { SsbrokerCredential, SsbrokerPolicy, SsbrokerPolicyEdit, SsbrokerRule } from "./policy"

export interface SsbrokerGateTypes extends GateTypes {
  readonly targetKey: SsbrokerTargetKind
  readonly classified: SsbrokerCallAction
  readonly signed: SsbrokerIntentAction
  readonly rule: SsbrokerRule
  readonly policy: SsbrokerPolicy
  readonly credential: SsbrokerCredential
  readonly intent: SsbrokerIntent
  readonly grantScope: SsbrokerGrantScope
  readonly grant: SsbrokerGrant
  readonly lookups: never
  readonly edit: SsbrokerPolicyEdit
}

export * from "./actions"
export * from "./classify"
export * from "./grant"
export * from "./intent"
export * from "./policy"
export * from "./present"
export * from "./scope-axes"
