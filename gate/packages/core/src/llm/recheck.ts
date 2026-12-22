/**
 * Signed action shape, re-check difference, and standing deny key for the
 * shared direct LLM gate (`decisions/llm-gate.md`).
 */
import { Result } from "effect"
import { canonicalJson } from "../intent"
import type { LlmActionName } from "./actions"
import type { LlmCallAction, LlmTargetKind } from "./classify"
import type { LlmProvider } from "./model"

export interface LlmSignedAction {
  readonly action: LlmActionName
  readonly operationId: string
  readonly operation?: string
  readonly provider: LlmProvider
  readonly model?: string
  readonly targets: Readonly<Partial<Record<LlmTargetKind, string>>>
  readonly unknown: ReadonlyArray<LlmTargetKind>
}

export const llmSignedAction = (action: LlmCallAction | LlmSignedAction): LlmSignedAction => ({
  action: action.action,
  operationId: action.operationId,
  ...(action.operation === undefined ? {} : { operation: action.operation }),
  provider: action.provider,
  ...(action.model === undefined ? {} : { model: action.model }),
  targets: action.targets,
  unknown: action.unknown,
})

const actionSignature = (a: LlmSignedAction): string =>
  Result.getOrElse(
    canonicalJson({
      action: a.action,
      operationId: a.operationId,
      ...(a.operation === undefined ? {} : { operation: a.operation }),
      provider: a.provider,
      ...(a.model === undefined ? {} : { model: a.model }),
      unknown: [...a.unknown].toSorted(),
    }),
    () => "",
  )

/** Returns a human-readable difference if the re-classified call changed from what the person signed, else `undefined`. */
export const llmRecheckDifference = (
  before: ReadonlyArray<LlmSignedAction>,
  fresh: ReadonlyArray<LlmCallAction>,
): string | undefined => {
  if (before.length !== fresh.length) {
    return `action count changed from ${before.length} to ${fresh.length}`
  }
  const a = before.map((x) => actionSignature(llmSignedAction(x))).toSorted()
  const b = fresh.map((x) => actionSignature(llmSignedAction(x))).toSorted()
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return "the request actions or target model changed since approval"
  }
  return undefined
}

export const llmStandingDenyKey = (agentId: string, actions: ReadonlyArray<LlmSignedAction>): string =>
  Result.getOrElse(
    canonicalJson({
      agentId: agentId.toLowerCase(),
      actions: actions.map((a) => ({
        action: a.action,
        operationId: a.operationId,
        provider: a.provider,
        ...(a.model === undefined ? {} : { model: a.model }),
      })),
    }),
    () => "",
  )
