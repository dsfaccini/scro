/**
 * Composable grants for the shared direct LLM gate (`decisions/llm-gate.md`).
 *
 * - `llm.invoke` (with definite known model): `exact`, `anyOperation`,
 *   `modelFamily` (OpenRouter structural `vendor/*` ONLY), `anyModel`.
 * - `llm.tool_invoke`: `exact` or `anyOperation` (scoped to `provider` + `model`
 *   when known).
 * - `llm.file_write` / `llm.job_create`: `exact` (scoped to `provider`).
 * - `llm.read` / `llm.token_mint` / `llm.other`: `grantCap: "none"`.
 * - Actions with `unknown` including `"model"` get NO grant.
 */
import { Result, Schema } from "effect"
import { coveringGrantsWith, fitsCap, GrantError, grantGroupContains, grantGroupMatches, GrantLimit, grantSchema, grantStatus, type GrantUse, groupOf } from "../grant"
import { canonicalJson } from "../intent"
import type { LlmCallAction } from "./classify"
import { llmModelFamily, LlmProvider } from "./model"
import { LlmActionNameSchema, type LlmDecision, llmGrantCapFor, type LlmPolicy } from "./policy"

export const llmGrantWidths = ["exact", "anyOperation", "modelFamily", "anyModel"] as const
export const LlmGrantWidth = Schema.Literals(llmGrantWidths)
export type LlmGrantWidth = typeof LlmGrantWidth.Type

export const LlmTargetsSchema = Schema.Struct({
  provider: LlmProvider,
  model: Schema.optionalKey(Schema.NonEmptyString),
})
export type LlmTargets = typeof LlmTargetsSchema.Type

export const LlmGrantScope = Schema.Struct({
  agentId: Schema.NonEmptyString,
  groupId: Schema.optionalKey(Schema.NonEmptyString),
  action: LlmActionNameSchema,
  width: LlmGrantWidth,
  /** Exact operation id for `width === "exact"`. */
  operationId: Schema.optionalKey(Schema.NonEmptyString),
  targets: LlmTargetsSchema,
  limit: GrantLimit,
}).check(
  Schema.makeFilter((scope) => {
    if (scope.width !== "exact" && scope.operationId !== undefined) {
      return `a ${scope.width} grant must omit operationId`
    }
    if (scope.width === "modelFamily") {
      if (scope.action !== "llm.invoke") return `${scope.action} gets no modelFamily grant`
      if (scope.targets.provider !== "openrouter") return "modelFamily grants apply to OpenRouter only"
      if (scope.targets.model === undefined || !scope.targets.model.endsWith("/*")) {
        return "a modelFamily grant must scope targets.model to vendor/*"
      }
      if (llmModelFamily("openrouter", `${scope.targets.model.slice(0, -1)}probe`) !== scope.targets.model) {
        return "a modelFamily grant must name a valid structural OpenRouter vendor/* prefix"
      }
    }
    if (scope.width === "anyModel") {
      if (scope.action !== "llm.invoke") return `${scope.action} gets no anyModel grant`
      if (scope.targets.model !== undefined) return "an anyModel grant must omit targets.model"
    }
    return undefined
  }),
)
export type LlmGrantScope = typeof LlmGrantScope.Type

export const LlmGrant = grantSchema(LlmGrantScope)
export type LlmGrant = typeof LlmGrant.Type

export const isLlmModelAction = (action: Pick<LlmCallAction, "action" | "model" | "unknown">): boolean =>
  (action.action === "llm.invoke" || action.action === "llm.tool_invoke") &&
  action.model !== undefined &&
  !action.unknown.includes("model")

export const llmGrantIssue = (action: LlmCallAction): string | undefined =>
  action.unknown.includes("model")
    ? `${action.action} names a model scro could not read, so it gets no grant`
    : action.action === "llm.invoke" && action.model === undefined
      ? "llm.invoke has no verified model target, so it gets no grant"
      : undefined

export const llmGrantWidthsFor = (action: LlmCallAction): ReadonlyArray<LlmGrantWidth> => {
  if (llmGrantIssue(action) !== undefined) return []
  if (action.action === "llm.invoke" && action.model !== undefined) {
    const family = llmModelFamily(action.provider, action.model)
    return family === undefined ? ["exact", "anyOperation", "anyModel"] : ["exact", "anyOperation", "modelFamily", "anyModel"]
  }
  if (action.action === "llm.tool_invoke" && action.model !== undefined) {
    return ["exact", "anyOperation"]
  }
  return ["exact"]
}

const targetsAt = (action: LlmCallAction, width: LlmGrantWidth): LlmTargets => {
  if (width === "anyModel") return { provider: action.provider }
  if (width === "modelFamily") {
    const family = llmModelFamily(action.provider, action.model)
    return { provider: action.provider, ...(family === undefined ? {} : { model: family }) }
  }
  return { provider: action.provider, ...(action.model === undefined ? {} : { model: action.model }) }
}

export const llmGrantScopeOf = (options: {
  readonly agentId: string
  readonly groupId?: string | undefined
  readonly action: LlmCallAction
  readonly width: LlmGrantWidth
  readonly limit: GrantLimit
}): LlmGrantScope | undefined => {
  const { agentId, groupId, action, width, limit } = options
  if (!llmGrantWidthsFor(action).includes(width)) return undefined
  return {
    agentId,
    ...(groupId === undefined ? {} : { groupId }),
    action: action.action,
    width,
    ...(width === "exact" ? { operationId: action.operationId } : {}),
    targets: targetsAt(action, width),
    limit,
  }
}

export const llmGrantScopeFor = (
  policy: Pick<LlmPolicy, "grantCaps">,
  options: {
    readonly agentId: string
    readonly groupId?: string | undefined
    readonly action: LlmCallAction
    readonly width: LlmGrantWidth
    readonly limit: GrantLimit
  },
): Result.Result<LlmGrantScope, GrantError> => {
  const { action, width, limit } = options
  const cap = llmGrantCapFor(policy, action.action, width)
  if (cap === "none") return Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted at ${width}` }))
  const issue = llmGrantIssue(action)
  if (issue !== undefined) return Result.fail(new GrantError({ reason: "not-grantable", message: issue }))
  if (!fitsCap(limit, cap)) {
    return Result.fail(new GrantError({ reason: "cap-exceeded", message: `${action.action} grants at width ${width} are capped at ${cap.minutes} min and ${cap.uses} uses` }))
  }
  const scope = llmGrantScopeOf(options)
  return scope === undefined
    ? Result.fail(new GrantError({ reason: "not-grantable", message: `${action.action} cannot be granted at ${width}` }))
    : Result.succeed(scope)
}

export const checkedLlmGrant = (
  policy: Pick<LlmPolicy, "grantCaps">,
  options: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: LlmCallAction },
  scope: LlmGrantScope,
  signedText: string,
): Result.Result<LlmGrantScope, GrantError> => {
  if (scope.groupId !== undefined && scope.groupId !== groupOf(options.instanceId)) {
    return Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant names another session or group" }))
  }
  return Result.flatMap(llmGrantScopeFor(policy, { ...options, groupId: scope.groupId, width: scope.width, limit: scope.limit }), (expected) =>
    Result.getOrUndefined(canonicalJson(expected)) === signedText
      ? Result.succeed(expected)
      : Result.fail(new GrantError({ reason: "scope-mismatch", message: "the grant is not one the policy in force offers for this approval" })),
  )
}

const sameTargets = (a: LlmTargets, b: LlmTargets): boolean => a.provider === b.provider && a.model === b.model

export const llmGrantCovers = (
  policy: Pick<LlmPolicy, "grantCaps">,
  grant: LlmGrant,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly action: LlmCallAction; readonly now: number },
): boolean => {
  const { scope } = grant
  const { action } = request
  if ((scope.width === "modelFamily" || scope.width === "anyModel") && !isLlmModelAction(action)) return false
  return (
    grantStatus(grant, request.now) === "active" &&
    fitsCap(scope.limit, llmGrantCapFor(policy, scope.action, scope.width)) &&
    scope.agentId.toLowerCase() === request.agentId.toLowerCase() &&
    grantGroupMatches(scope.groupId, request.instanceId) &&
    scope.action === action.action &&
    llmGrantWidthsFor(action).includes(scope.width) &&
    (scope.width !== "exact" || scope.operationId === action.operationId) &&
    sameTargets(scope.targets, targetsAt(action, scope.width))
  )
}

export const coveringLlmGrants = (
  policy: Pick<LlmPolicy, "grantCaps">,
  decision: LlmDecision,
  grants: ReadonlyArray<LlmGrant>,
  request: { readonly agentId: string; readonly instanceId?: string | undefined; readonly now: number },
): ReadonlyArray<GrantUse> | undefined =>
  coveringGrantsWith((grant: LlmGrant, action: LlmCallAction) => llmGrantCovers(policy, grant, { ...request, action }), decision, grants)

export const llmGrantContains = (outer: LlmGrantScope, inner: LlmGrantScope): boolean => {
  if (
    outer.agentId.toLowerCase() !== inner.agentId.toLowerCase() ||
    !grantGroupContains(outer.groupId, inner.groupId) ||
    outer.action !== inner.action ||
    outer.targets.provider !== inner.targets.provider
  ) {
    return false
  }
  if (outer.width === "anyModel") return true
  if (outer.width === "modelFamily") {
    if (inner.width === "anyModel") return false
    if (inner.width === "modelFamily") return outer.targets.model === inner.targets.model
    return outer.targets.model !== undefined && llmModelFamily(inner.targets.provider, inner.targets.model) === outer.targets.model
  }
  if (outer.width === "anyOperation") {
    return (inner.width === "anyOperation" || inner.width === "exact") && outer.targets.model === inner.targets.model
  }
  return inner.width === "exact" && outer.operationId === inner.operationId && sameTargets(outer.targets, inner.targets)
}
