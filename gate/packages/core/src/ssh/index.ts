import type { GateTypes } from "../gate-module"
import type { SshCallAction, SshTargetKind } from "./classify"
import type { SshGrant, SshGrantScope } from "./grant"
import type { SshIntent, SshIntentAction } from "./intent"
import type { SshCredential, SshPolicy, SshPolicyEdit, SshRule } from "./policy"

export interface SshGateTypes extends GateTypes {
  readonly targetKey: SshTargetKind
  readonly classified: SshCallAction
  readonly signed: SshIntentAction
  readonly rule: SshRule
  readonly policy: SshPolicy
  readonly credential: SshCredential
  readonly intent: SshIntent
  readonly grantScope: SshGrantScope
  readonly grant: SshGrant
  readonly lookups: never
  readonly edit: SshPolicyEdit
}

export * from "./actions"
export * from "./approver"
export * from "./classify"
export * from "./grant"
export * from "./intent"
export * from "./policy"
export * from "./present"
