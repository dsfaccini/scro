import type { GateTypes } from "../gate-module"
import type { SlackCallAction, SlackTargetKind } from "./classify"
import type { SlackGrant, SlackGrantScope } from "./grant"
import type { SlackIntent, SlackIntentAction } from "./intent"
import type { SlackResolver } from "./lookups"
import type { SlackCredential, SlackPolicy, SlackPolicyEdit, SlackRule } from "./policy"

export interface SlackGateTypes extends GateTypes {
  readonly targetKey: SlackTargetKind
  readonly classified: SlackCallAction
  readonly signed: SlackIntentAction
  readonly rule: SlackRule
  readonly policy: SlackPolicy
  readonly credential: SlackCredential
  readonly intent: SlackIntent
  readonly grantScope: SlackGrantScope
  readonly grant: SlackGrant
  readonly lookups: SlackResolver
  readonly edit: SlackPolicyEdit
}

export * from "./actions"
export * from "./arguments"
export * from "./classify"
export * from "./grant"
export * from "./intent"
export * from "./lookups"
export * from "./message"
export * from "./methods"
export * from "./policy"
export * from "./present"
export * from "./scope-axes"
export * from "./words"
