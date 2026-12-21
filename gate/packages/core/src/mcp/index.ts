import type { GateTypes } from "../gate-module"
import type { McpCallAction, McpTargetKind } from "./classify"
import type { McpGrant, McpGrantScope } from "./grant"
import type { McpIntent, McpIntentAction } from "./intent"
import type { McpCredential, McpPolicy, McpPolicyEdit, McpRule } from "./policy"

export interface McpGateTypes extends GateTypes {
  readonly targetKey: McpTargetKind
  readonly classified: McpCallAction
  readonly signed: McpIntentAction
  readonly rule: McpRule
  readonly policy: McpPolicy
  readonly credential: McpCredential
  readonly intent: McpIntent
  readonly grantScope: McpGrantScope
  readonly grant: McpGrant
  readonly lookups: never
  readonly edit: McpPolicyEdit
}

export * from "./actions"
export * from "./classify"
export * from "./extensions"
export * from "./grant"
export * from "./intent"
export * from "./json"
export * from "./policy"
export * from "./present"
export * from "./scope-axes"
