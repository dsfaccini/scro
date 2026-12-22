import type { GrantLimit, ScopeAxis, ScopeAxisTone } from "@scro/core"
import type { ApprovalOptions, ForAWhileWidth, StopAskingReach } from "./approval-api"

/** One option in a Degrees of Freedom (DoF) segmented switch. */
export interface DofOption {
  readonly id: string
  readonly label: string
  readonly active: boolean
  /** Locked options stay visible as dashed segments and explain why via tooltip without changing selection. */
  readonly lockedReason?: string
  /** Target width key when selecting this option (undefined when locked). */
  readonly widthKey?: string
  /** Optional Stop-asking reach key when switching axes in `From now on` mode. */
  readonly reachKey?: string
  /** Optional "New" badge for recently added widths. */
  readonly badge?: string
}

/** One independent DoF segmented switch rendered beneath the live signed sentence. */
export interface DofSwitch {
  readonly id: string
  readonly label: string
  /** Pattern A non-semantic entity color token derived from the gate-owned `ScopeAxis`. */
  readonly tone: ScopeAxisTone
  readonly options: ReadonlyArray<DofOption>
}

/** Compact secondary chip-toggle row (keeps <= 2 primary segmented switches on phone). */
export interface ComposableSecondaryToggle {
  readonly id: "operation" | "key"
  readonly label: string
  readonly tone: ScopeAxisTone
  readonly lockedActiveLabel?: string
  readonly lockedActiveReason?: string
  readonly options: ReadonlyArray<DofOption>
}

/** Shared descriptor state for multi-axis composable gates (AWS Bedrock, GCP `vertex.invoke`, Cloudflare `ai.invoke`, Direct LLM `llm.invoke`). */
export interface ComposableDofState {
  readonly kind: "bedrock" | "vertex" | "cloudflare" | "llm"
  readonly action: string
  readonly hasModelAxis: boolean
  readonly hasWhereAxis: boolean
  readonly hasBaseModel: boolean
  readonly hasAnyModel: boolean
  readonly hasAnyWhere: boolean
  readonly hasAnyOp: boolean
  readonly hasKeyPrefix: boolean
  readonly model: "exact" | "baseModel" | "any"
  readonly where: "exact" | "any"
  readonly op: "exact" | "any"
  readonly keyPrefix: boolean
  readonly modelTone: ScopeAxisTone
  readonly whereTone: ScopeAxisTone
  readonly opTone: ScopeAxisTone
  readonly whereKind: "region" | "location"
  readonly scopeWord: "account" | "project" | "provider"
  readonly scopeValue: string
  readonly exactOp: string
  readonly modelName: string | undefined
  readonly baseModelName: string | undefined
  readonly whereName: string
  readonly bucketText: string
  readonly secondaryTargetName: string | undefined
  readonly switches: ReadonlyArray<DofSwitch>
  readonly secondary: ComposableSecondaryToggle | null
  readonly widthKeyFor: (model: "exact" | "baseModel" | "any", where: "exact" | "any", op: "exact" | "any", keyPrefix?: boolean) => string
  readonly reachKeyFor: (model: "exact" | "baseModel" | "any", where: "exact" | "any") => StopAskingReach["reach"]
}

const isBedrockComposableWidths = (widths: ReadonlyArray<ForAWhileWidth>): boolean =>
  widths.some(
    (w) =>
      w.key === "exactAnyOp" ||
      w.key === "exactAnyRegion" ||
      w.key === "baseModel" ||
      w.key === "baseModelAnyRegion" ||
      w.key === "anyModel" ||
      w.key === "anyModelAnyRegion",
  ) && !widths.some((w) => w.key === "exactAnyLocation" || w.key === "anyModelAnyLocation")

const isVertexComposableWidths = (widths: ReadonlyArray<ForAWhileWidth>, scopeAxes: ReadonlyArray<ScopeAxis> | undefined): boolean =>
  widths.some((w) => w.key === "exactAnyLocation" || w.key === "anyModelAnyLocation") ||
  (widths.some((w) => w.key === "exactAnyOp") && (scopeAxes?.some((a) => a.id === "location") ?? false))

const isCloudflareComposableWidths = (widths: ReadonlyArray<ForAWhileWidth>, scopeAxes: ReadonlyArray<ScopeAxis> | undefined): boolean =>
  widths.some((w) => w.key === "modelFamily" || w.key === "anyModel") &&
  widths.some((w) => w.key === "anyOperation") &&
  (scopeAxes?.some((a) => a.id === "model") ?? false) &&
  !(scopeAxes?.some((a) => a.id === "region" || a.id === "location" || a.id === "provider") ?? false)

const isLlmComposableWidths = (widths: ReadonlyArray<ForAWhileWidth>, scopeAxes: ReadonlyArray<ScopeAxis> | undefined): boolean =>
  widths.some((w) => w.key === "modelFamily" || w.key === "anyModel") &&
  widths.some((w) => w.key === "anyOperation") &&
  (scopeAxes?.some((a) => a.id === "model") ?? false) &&
  (scopeAxes?.some((a) => a.id === "provider") ?? false)

const axisById = (scopeAxes: ReadonlyArray<ScopeAxis> | undefined, id: string): ScopeAxis | undefined =>
  scopeAxes?.find((a) => a.id === id)

export const bedrockAxesOfKey = (
  key: string,
): { readonly model: "exact" | "baseModel" | "any"; readonly where: "exact" | "any"; readonly op: "exact" | "any"; readonly keyPrefix: boolean } => {
  switch (key) {
    case "keyPrefix":
      return { model: "exact", where: "exact", op: "exact", keyPrefix: true }
    case "exactAnyOp":
      return { model: "exact", where: "exact", op: "any", keyPrefix: false }
    case "exactAnyRegion":
      return { model: "exact", where: "any", op: "any", keyPrefix: false }
    case "baseModel":
      return { model: "baseModel", where: "exact", op: "any", keyPrefix: false }
    case "baseModelAnyRegion":
      return { model: "baseModel", where: "any", op: "any", keyPrefix: false }
    case "anyModel":
      return { model: "any", where: "exact", op: "any", keyPrefix: false }
    case "anyModelAnyRegion":
      return { model: "any", where: "any", op: "any", keyPrefix: false }
    default:
      return { model: "exact", where: "exact", op: "exact", keyPrefix: false }
  }
}

export const bedrockKeyForAxes = (
  model: "exact" | "baseModel" | "any",
  region: "exact" | "any",
  op: "exact" | "any",
  keyPrefix = false,
): string => {
  if (model === "any") return region === "any" ? "anyModelAnyRegion" : "anyModel"
  if (model === "baseModel") return region === "any" ? "baseModelAnyRegion" : "baseModel"
  if (region === "any") return "exactAnyRegion"
  if (keyPrefix) return "keyPrefix"
  return op === "any" ? "exactAnyOp" : "exact"
}

export const bedrockReachForAxes = (
  model: "exact" | "baseModel" | "any",
  region: "exact" | "any",
): StopAskingReach["reach"] => {
  if (model === "any") return region === "any" ? "anyModelAnyRegion" : "anyModel"
  if (model === "baseModel") return region === "any" ? "baseModelAnyRegion" : "baseModel"
  return region === "any" ? "exactAnyRegion" : "exact"
}

export const vertexAxesOfKey = (
  key: string,
): { readonly model: "exact" | "baseModel" | "any"; readonly where: "exact" | "any"; readonly op: "exact" | "any"; readonly keyPrefix: boolean } => {
  switch (key) {
    case "exactAnyOp":
      return { model: "exact", where: "exact", op: "any", keyPrefix: false }
    case "exactAnyLocation":
      return { model: "exact", where: "any", op: "any", keyPrefix: false }
    case "anyModel":
      return { model: "any", where: "exact", op: "any", keyPrefix: false }
    case "anyModelAnyLocation":
      return { model: "any", where: "any", op: "any", keyPrefix: false }
    default:
      return { model: "exact", where: "exact", op: "exact", keyPrefix: false }
  }
}

export const vertexKeyForAxes = (
  model: "exact" | "baseModel" | "any",
  location: "exact" | "any",
  op: "exact" | "any",
): string => {
  if (model === "any") return location === "any" ? "anyModelAnyLocation" : "anyModel"
  if (location === "any") return "exactAnyLocation"
  return op === "any" ? "exactAnyOp" : "exact"
}

export const vertexReachForAxes = (
  model: "exact" | "baseModel" | "any",
  location: "exact" | "any",
): StopAskingReach["reach"] => {
  if (model === "any") return location === "any" ? "anyModelAnyLocation" : "anyModel"
  return location === "any" ? "exactAnyLocation" : "exact"
}

export const cloudflareAxesOfKey = (
  key: string,
): { readonly model: "exact" | "baseModel" | "any"; readonly where: "exact" | "any"; readonly op: "exact" | "any"; readonly keyPrefix: boolean } => {
  switch (key) {
    case "anyOperation":
      return { model: "exact", where: "exact", op: "any", keyPrefix: false }
    case "modelFamily":
      return { model: "baseModel", where: "exact", op: "any", keyPrefix: false }
    case "anyModel":
      return { model: "any", where: "exact", op: "any", keyPrefix: false }
    default:
      return { model: "exact", where: "exact", op: "exact", keyPrefix: false }
  }
}

export const cloudflareKeyForAxes = (
  model: "exact" | "baseModel" | "any",
  _where: "exact" | "any",
  op: "exact" | "any",
): string => {
  if (model === "any") return "anyModel"
  if (model === "baseModel") return "modelFamily"
  return op === "any" ? "anyOperation" : "exact"
}

export const cloudflareReachForAxes = (
  model: "exact" | "baseModel" | "any",
  _where: "exact" | "any",
): StopAskingReach["reach"] => {
  if (model === "any") return "anyModel"
  if (model === "baseModel") return "modelFamily"
  return "exact"
}

const parseBedrockLabels = (widths: ReadonlyArray<ForAWhileWidth>, scopeAxes: ReadonlyArray<ScopeAxis> | undefined) => {
  const exact = widths.find((w) => w.key === "exact")
  const base = widths.find((w) => w.key === "baseModel" || w.key === "baseModelAnyRegion")
  const exactReach = exact?.reach ?? ""
  const match =
    /^run\s+([^\s(]+)\s+\((bedrock\.(?:invoke|async_invoke))\)\s+on\s+(guardrail\s+)?(.+?)(?:\s+to\s+s3:\/\/([^/]+)\/(\S+))?\s+in\s+(\S+)\s+of\s+account\s+(\d{12})$/.exec(
      exactReach,
    )
  const baseMatch = base === undefined ? null : /\bon\s+([^\s]+)\s+\(any region prefix\)/.exec(base.reach)
  const modelAxis = axisById(scopeAxes, "model")
  const regionAxis = axisById(scopeAxes, "region")
  const opAxis = axisById(scopeAxes, "operation")
  const isGuardrail = match?.[3] !== undefined || axisById(scopeAxes, "guardrail") !== undefined
  const bucket = match?.[5]
  const key = match?.[6]
  return {
    action: match?.[2] ?? (widths.some((w) => w.key === "keyPrefix") ? "bedrock.async_invoke" : "bedrock.invoke"),
    exactOp: opAxis?.options.find((o) => o.id === "exact")?.label ?? match?.[1] ?? "op",
    modelName: isGuardrail ? undefined : (modelAxis?.options.find((o) => o.id === "exact")?.label ?? match?.[4]),
    baseModelName: modelAxis?.options.find((o) => o.id === "baseModel")?.label ?? baseMatch?.[1],
    whereName: regionAxis?.options.find((o) => o.id === "exact")?.label ?? match?.[7] ?? "This region",
    scopeValue: match?.[8] ?? "",
    bucketText: bucket !== undefined ? (key !== undefined ? `s3://${bucket}/${key}` : `bucket ${bucket}`) : "",
    secondaryTargetName: isGuardrail ? (axisById(scopeAxes, "guardrail")?.options[0]?.label ?? match?.[4]) : undefined,
  }
}

const parseVertexLabels = (widths: ReadonlyArray<ForAWhileWidth>, scopeAxes: ReadonlyArray<ScopeAxis> | undefined) => {
  const exact = widths.find((w) => w.key === "exact")
  const exactReach = exact?.reach ?? ""
  const match =
    /^run\s+([^\s(]+)\s+\((vertex\.invoke)\)\s+on\s+(endpoint\s+)?(.+?)\s+in\s+(\S+)(?:\s+of\s+project\s+(\S+))?$/.exec(
      exactReach,
    )
  const modelAxis = axisById(scopeAxes, "model")
  const locationAxis = axisById(scopeAxes, "location")
  const opAxis = axisById(scopeAxes, "operation")
  const isEndpoint = match?.[3] !== undefined || axisById(scopeAxes, "endpoint") !== undefined
  return {
    action: "vertex.invoke",
    exactOp: opAxis?.options.find((o) => o.id === "exact")?.label ?? match?.[1] ?? "method",
    modelName: isEndpoint ? undefined : (modelAxis?.options.find((o) => o.id === "exact")?.label ?? match?.[4]),
    baseModelName: undefined,
    whereName: locationAxis?.options.find((o) => o.id === "exact")?.label ?? match?.[5] ?? "This location",
    scopeValue: match?.[6] ?? "",
    bucketText: "",
    secondaryTargetName: isEndpoint ? (axisById(scopeAxes, "endpoint")?.options[0]?.label ?? match?.[4]) : undefined,
  }
}

const parseCloudflareLabels = (widths: ReadonlyArray<ForAWhileWidth>, scopeAxes: ReadonlyArray<ScopeAxis> | undefined) => {
  const exact = widths.find((w) => w.key === "exact")
  const match = /\bin account\s+(\S+)/.exec(exact?.reach ?? "")
  const modelAxis = axisById(scopeAxes, "model")
  const opAxis = axisById(scopeAxes, "operation")
  return {
    action: "ai.invoke",
    exactOp: opAxis?.options.find((o) => o.id === "exact")?.label ?? "op",
    modelName: modelAxis?.options.find((o) => o.id === "exact")?.label,
    baseModelName: modelAxis?.options.find((o) => o.id === "modelFamily")?.label,
    whereName: "",
    scopeValue: match?.[1] ?? "",
    bucketText: "",
    secondaryTargetName: undefined,
  }
}

const parseLlmLabels = (widths: ReadonlyArray<ForAWhileWidth>, scopeAxes: ReadonlyArray<ScopeAxis> | undefined) => {
  const exact = widths.find((w) => w.key === "exact")
  const match = /\bon\s+([a-z]+)$/.exec(exact?.reach ?? "")
  const modelAxis = axisById(scopeAxes, "model")
  const opAxis = axisById(scopeAxes, "operation")
  return {
    action: "llm.invoke",
    exactOp: opAxis?.options.find((o) => o.id === "exact")?.label ?? "op",
    modelName: modelAxis?.options.find((o) => o.id === "exact")?.label,
    baseModelName: modelAxis?.options.find((o) => o.id === "modelFamily")?.label,
    whereName: "",
    scopeValue: match?.[1] ?? "",
    bucketText: "",
    secondaryTargetName: undefined,
  }
}

/**
 * Builds Pattern A composable controls from gate-owned `ScopeAxis` descriptors
 * (with zero hardcoded per-gate color maps in `web/`). Supports AWS Bedrock
 * (`bedrock.invoke`, `bedrock.async_invoke`), GCP (`vertex.invoke`), and
 * Cloudflare Workers AI (`ai.invoke`).
 */
export const buildComposableDofState = (
  options: ApprovalOptions,
  activeKey: string,
  isPolicy: boolean,
): ComposableDofState | null => {
  const { forAWhile, stopAsking, scopeAxes } = options
  if (forAWhile === null) return null
  const isLlm = isLlmComposableWidths(forAWhile.widths, scopeAxes)
  const isCloudflare = !isLlm && isCloudflareComposableWidths(forAWhile.widths, scopeAxes)
  const isVertex = !isLlm && !isCloudflare && isVertexComposableWidths(forAWhile.widths, scopeAxes)
  const isBedrock = !isLlm && !isCloudflare && !isVertex && isBedrockComposableWidths(forAWhile.widths)
  if (!isLlm && !isCloudflare && !isVertex && !isBedrock) return null

  const widths = forAWhile.widths
  const byWidth = new Map(widths.map((w) => [w.key, w]))
  const byReach = new Map((stopAsking?.reaches ?? []).map((r) => [r.reach, r]))

  const hasBaseModel =
    isLlm || isCloudflare
      ? byWidth.has("modelFamily") || byReach.has("modelFamily")
      : isBedrock && (byWidth.has("baseModel") || byWidth.has("baseModelAnyRegion") || byReach.has("baseModel") || byReach.has("baseModelAnyRegion"))
  const hasAnyModel =
    isLlm || isCloudflare
      ? byWidth.has("anyModel") || byReach.has("anyModel")
      : isVertex
        ? byWidth.has("anyModel") || byWidth.has("anyModelAnyLocation") || byReach.has("anyModel") || byReach.has("anyModelAnyLocation")
        : byWidth.has("anyModel") || byWidth.has("anyModelAnyRegion") || byReach.has("anyModel") || byReach.has("anyModelAnyRegion")
  const hasModelAxis = hasBaseModel || hasAnyModel
  const hasWhereAxis = !isLlm && !isCloudflare
  const hasAnyWhere =
    isLlm || isCloudflare
      ? false
      : isVertex
        ? byWidth.has("exactAnyLocation") || byWidth.has("anyModelAnyLocation") || byReach.has("exactAnyLocation")
        : byWidth.has("exactAnyRegion") || byWidth.has("baseModelAnyRegion") || byWidth.has("anyModelAnyRegion") || byReach.has("exactAnyRegion")

  if (isPolicy && !hasModelAxis && !byReach.has("exact") && !byReach.has(isVertex ? "exactAnyLocation" : "exactAnyRegion")) {
    return null
  }

  const anyOpWidthKey = isLlm || isCloudflare ? "anyOperation" : "exactAnyOp"
  const hasAnyOp = byWidth.has(anyOpWidthKey)
  const hasKeyPrefix = isBedrock && byWidth.has("keyPrefix")

  const parsed = isLlm || isCloudflare ? cloudflareAxesOfKey(activeKey) : isVertex ? vertexAxesOfKey(activeKey) : bedrockAxesOfKey(activeKey)
  const model: "exact" | "baseModel" | "any" =
    !hasModelAxis
      ? "exact"
      : parsed.model === "baseModel" && !hasBaseModel
        ? "exact"
        : parsed.model === "any" && !hasAnyModel
          ? "exact"
          : parsed.model
  const where: "exact" | "any" = parsed.where === "any" && hasAnyWhere ? "any" : "exact"
  const opLocked = isPolicy || model !== "exact" || where !== "exact"
  const op: "exact" | "any" = opLocked ? "any" : parsed.op

  const labels = isLlm
    ? parseLlmLabels(widths, scopeAxes)
    : isCloudflare
      ? parseCloudflareLabels(widths, scopeAxes)
      : isVertex
        ? parseVertexLabels(widths, scopeAxes)
        : parseBedrockLabels(widths, scopeAxes)
  const modelAxis = axisById(scopeAxes, "model") ?? axisById(scopeAxes, isVertex ? "endpoint" : "guardrail")
  const whereAxis = axisById(scopeAxes, isVertex ? "location" : "region")
  const opAxis = axisById(scopeAxes, hasKeyPrefix ? "key" : "operation")

  const modelTone: ScopeAxisTone = modelAxis?.tone ?? "a"
  const whereTone: ScopeAxisTone = whereAxis?.tone ?? "b"
  const opTone: ScopeAxisTone = opAxis?.tone ?? "c"

  const widthKeyFor =
    isLlm || isCloudflare
      ? (m: "exact" | "baseModel" | "any", w: "exact" | "any", o: "exact" | "any") => cloudflareKeyForAxes(m, w, o)
      : isVertex
        ? (m: "exact" | "baseModel" | "any", w: "exact" | "any", o: "exact" | "any") => vertexKeyForAxes(m, w, o)
        : bedrockKeyForAxes
  const reachKeyFor = isLlm || isCloudflare ? cloudflareReachForAxes : isVertex ? vertexReachForAxes : bedrockReachForAxes

  const linkFor = (
    nextModel: "exact" | "baseModel" | "any",
    nextWhere: "exact" | "any",
  ): { readonly widthKey?: string; readonly reachKey?: string; readonly lockedReason?: string } => {
    const reachKey = reachKeyFor(nextModel, nextWhere)
    const widthKey = widthKeyFor(nextModel, nextWhere, opLocked ? "any" : parsed.op, !opLocked && parsed.keyPrefix)
    if (isPolicy) {
      return byReach.has(reachKey)
        ? { reachKey }
        : { lockedReason: "Your policy in force keeps this scope asking." }
    }
    const target = byWidth.has(widthKey) ? widthKey : widthKeyFor(nextModel, nextWhere, "exact", false)
    return byWidth.has(target) ? { widthKey: target } : { lockedReason: "This scope is not offered by the policy in force." }
  }

  const switches: Array<DofSwitch> = []
  if (hasModelAxis) {
    const modelOptions: Array<DofOption> = [
      { id: "model-exact", label: labels.modelName ?? "This model", active: model === "exact", ...linkFor("exact", where) },
      ...(hasBaseModel
        ? [{ id: isLlm || isCloudflare ? "model-family" : "model-base", label: labels.baseModelName ?? (isLlm || isCloudflare ? "Model family" : "Base model"), active: model === "baseModel", ...linkFor("baseModel", where) }]
        : []),
      ...(hasAnyModel ? [{ id: "model-any", label: "Any model", active: model === "any", ...linkFor("any", where) }] : []),
    ]
    switches.push({ id: "model", label: modelAxis?.label ?? "Model", tone: modelTone, options: modelOptions })
  }
  if (hasAnyWhere) {
    switches.push({
      id: isVertex ? "location" : "region",
      label: whereAxis?.label ?? (isVertex ? "Location" : "Region"),
      tone: whereTone,
      options: [
        { id: "where-exact", label: labels.whereName, active: where === "exact", ...linkFor(model, "exact") },
        { id: "where-any", label: isVertex ? "Any location" : "Any region", active: where === "any", ...linkFor(model, "any") },
      ],
    })
  }

  const opNoun = isVertex ? "method" : "op"
  const anyOpLabel = `Any ${labels.action} ${opNoun}`
  const secondary: ComposableSecondaryToggle | null = hasAnyOp
    ? {
        id: "operation",
        label: opAxis?.label ?? "Operation",
        tone: opTone,
        ...(opLocked
          ? {
              lockedActiveLabel: anyOpLabel,
              lockedActiveReason: isPolicy
                ? `Policy rules match ${labels.action} as an action, not an individual ${opNoun}.`
                : isLlm || isCloudflare
                  ? `Widening model also covers any ${labels.action} ${opNoun}.`
                  : `Widening model or ${isVertex ? "location" : "region"} also covers any ${labels.action} ${opNoun}.`,
              options: [],
            }
          : {
              options: [
                { id: "op-exact", label: labels.exactOp, active: op === "exact", widthKey: "exact" },
                { id: "op-any", label: anyOpLabel, active: op === "any", widthKey: anyOpWidthKey },
              ],
            }),
      }
    : hasKeyPrefix
      ? {
          id: "key",
          label: opAxis?.label ?? "Output key",
          tone: opTone,
          ...(isPolicy || model !== "exact" || where !== "exact"
            ? {
                lockedActiveLabel: isPolicy ? "Bucket-wide in policy" : "This key only",
                lockedActiveReason: isPolicy
                  ? "Policy rules match the output bucket rather than a single key."
                  : "Widening model or region keeps the output key pinned to this request.",
                options: [],
              }
            : {
                options: [
                  { id: "key-exact", label: "This key", active: !parsed.keyPrefix, widthKey: "exact" },
                  { id: "key-prefix", label: "Same key prefix", active: parsed.keyPrefix, widthKey: "keyPrefix" },
                ],
              }),
        }
      : null

  return {
    kind: isLlm ? "llm" : isCloudflare ? "cloudflare" : isVertex ? "vertex" : "bedrock",
    action: labels.action,
    hasModelAxis,
    hasWhereAxis,
    hasBaseModel,
    hasAnyModel,
    hasAnyWhere,
    hasAnyOp,
    hasKeyPrefix,
    model,
    where,
    op,
    keyPrefix: !opLocked && parsed.keyPrefix,
    modelTone,
    whereTone,
    opTone,
    whereKind: isVertex ? "location" : "region",
    scopeWord: isLlm ? "provider" : isVertex ? "project" : "account",
    scopeValue: labels.scopeValue,
    exactOp: labels.exactOp,
    modelName: labels.modelName,
    baseModelName: labels.baseModelName,
    whereName: labels.whereName,
    bucketText: labels.bucketText,
    secondaryTargetName: labels.secondaryTargetName,
    switches,
    secondary,
    widthKeyFor,
    reachKeyFor,
  }
}

/** Backwards-compatible alias for Bedrock tests and callers. */
export const buildBedrockDofState = buildComposableDofState

/**
 * A mail send's two switches, whom and with which attachments, over the grant
 * widths and the "from now on" reaches, which share their keys: `key` is the
 * width or the reach picked. `null` for any other approval.
 */
export const buildMailSwitches = (options: ApprovalOptions, key: string): ReadonlyArray<DofSwitch> | null => {
  const recipient = axisById(options.scopeAxes, "recipient")
  const attachments = axisById(options.scopeAxes, "attachments")
  if (recipient === undefined || attachments === undefined) return null
  const offered = new Set<string>([...(options.forAWhile?.widths ?? []).map((w) => w.key), ...(options.stopAsking?.reaches ?? []).map((r) => r.reach)])
  const anyone = key === "internalDomain" || key === "internalDomainAnyAttachments"
  const anyFiles = key === "anyAttachments" || key === "internalDomainAnyAttachments"
  const keyFor = (toAnyone: boolean, withAny: boolean) =>
    toAnyone ? (withAny ? "internalDomainAnyAttachments" : "internalDomain") : withAny ? "anyAttachments" : "exact"
  const switchOf = (axis: ScopeAxis, wide: boolean, target: (isAny: boolean) => string): DofSwitch => ({
    id: axis.id,
    label: axis.label,
    tone: axis.tone,
    options: axis.options.map((option) => {
      const isAny = option.id === "any"
      const to = target(isAny)
      return {
        id: `${axis.id}-${option.id}`,
        label: option.label,
        active: isAny === wide,
        ...(option.lockedReason !== undefined || !offered.has(to)
          ? { lockedReason: option.lockedReason ?? "This scope is not offered by the policy in force." }
          : { widthKey: to, reachKey: to }),
      }
    }),
  })
  return [
    // One option is no choice: the sentence above names the address.
    ...(recipient.options.length < 2 ? [] : [switchOf(recipient, anyone, (isAny) => keyFor(isAny, anyFiles))]),
    switchOf(attachments, anyFiles, (isAny) => keyFor(anyone, isAny)),
  ]
}

/** The gate's axis whose options name grant widths, which the one switch of a two-width offer is labelled by. */
const widthAxisOf = (scopeAxes: ReadonlyArray<ScopeAxis> | undefined): ScopeAxis | undefined =>
  scopeAxes?.find((a) => a.options.some((o) => o.widthKey !== undefined))

/** Whether the offer's one switch says nothing about a "from now on" rule, which cannot name what it narrows. */
export const switchIsGrantOnly = (scopeAxes: ReadonlyArray<ScopeAxis> | undefined): boolean => widthAxisOf(scopeAxes)?.appliesToStopAsking === false

/** The active width's effective cap (`minutes` + `uses`). */
export const widthCapOf = (forAWhile: NonNullable<ApprovalOptions["forAWhile"]>, width: ForAWhileWidth | undefined): GrantLimit => {
  if (width?.cap !== undefined) return width.cap
  return {
    minutes: Math.max(0, ...(width?.durations ?? forAWhile.durations)),
    uses: width?.uses ?? forAWhile.uses,
  }
}

const isRerunWidths = (widths: ReadonlyArray<ForAWhileWidth>): boolean =>
  widths.some((w) => w.key === "anyWorkflow" || w.key === "anyRef") ||
  widths.some((w) => w.key === "wholeRepo" && w.chip === "Any rerun")

const rerunWorkflowLabel = (widths: ReadonlyArray<ForAWhileWidth>): string => {
  const anyRef = widths.find((w) => w.key === "anyRef")
  const match = anyRef === undefined ? null : /^rerun\s+(.+?)\s+(?:started by\s+.+?\s+)?on any branch/i.exec(anyRef.reach)
  if (match?.[1] !== undefined) return match[1]
  const exact = widths.find((w) => w.key === "exact")
  const exactMatch = exact === undefined ? null : /^rerun\s+(.+?)\s+(?:started by\s+.+?\s+)?on\s+/i.exec(exact.reach)
  if (exactMatch?.[1] !== undefined) return exactMatch[1]
  return "This workflow"
}

const rerunTargetLabel = (widths: ReadonlyArray<ForAWhileWidth>): string => {
  const exact = widths.find((w) => w.key === "exact")
  const prMatch = exact === undefined ? null : /#(\d+)/.exec(exact.chip)
  if (prMatch?.[1] !== undefined) return `#${prMatch[1]}`
  const anyWf = widths.find((w) => w.key === "anyWorkflow")
  const anyWfPr = anyWf === undefined ? null : /#(\d+)/.exec(anyWf.chip)
  if (anyWfPr?.[1] !== undefined) return `#${anyWfPr[1]}`
  return "This branch"
}

const isDefaultBranchPush = (widths: ReadonlyArray<ForAWhileWidth>): boolean =>
  widths.length === 1 && widths[0]?.reach.startsWith("push to ") === true && !widths.some((w) => w.key === "wholeRepo")

const isPrMergeOnly = (widths: ReadonlyArray<ForAWhileWidth>): boolean =>
  widths.length === 1 && widths[0]?.key === "anyPr" && widths[0]?.reach.startsWith("merge any PR into ") === true

const slackPlaces = ["thread", "conversation", "anyPublic"] as const

const isSlackPlaceWidths = (widths: ReadonlyArray<ForAWhileWidth>): boolean =>
  widths.length > 0 && widths.every((w) => slackPlaces.some((place) => w.key.startsWith(place)))

/** The "From now on" reach that names the same place as a Slack width; a rule covers one action, so edits drop out. */
export const slackPolicyReach = (options: ApprovalOptions, widthKey: string): StopAskingReach | undefined =>
  options.forAWhile === null || !isSlackPlaceWidths(options.forAWhile.widths)
    ? undefined
    : options.stopAsking?.reaches.find((r) => r.reach === widthKey.replace("PostEdit", ""))

const noThreadRule = "A rule cannot name one thread."
const noPlaceRule = "No rule for this place would stop the asking."

/** The "From now on" pick the switches show in place of a grant width. */
export interface PolicyPick {
  readonly reaches: ReadonlyArray<StopAskingReach>
  readonly reach: StopAskingReach["reach"]
}

/**
 * A Slack message's two switches: where, and whether edits count too. A thread
 * lies in one conversation, so both share the first switch. With `policy`, the
 * same switches pick the rule's place.
 */
const slackSwitches = (
  widths: ReadonlyArray<ForAWhileWidth>,
  widthKey: string,
  scopeAxes: ReadonlyArray<ScopeAxis> | undefined,
  policy: PolicyPick | undefined,
): ReadonlyArray<DofSwitch> => {
  const activeWidthKey = policy?.reach ?? widthKey
  const suffix = activeWidthKey.endsWith("Broadcast") ? "Broadcast" : ""
  const withEdits = activeWidthKey.includes("PostEdit")
  const activePlace = slackPlaces.find((place) => activeWidthKey.startsWith(place)) ?? "conversation"
  const keyOf = (place: string, edits: boolean) => `${place}${edits ? "PostEdit" : ""}${suffix}`
  const widthOf = (key: string) => widths.find((w) => w.key === key)
  const places = slackPlaces.flatMap((place): ReadonlyArray<DofOption> => {
    const width = widthOf(keyOf(place, withEdits)) ?? widthOf(keyOf(place, false))
    if (width === undefined) return []
    const shown = { id: place, label: width.chip, active: place === activePlace }
    if (policy === undefined) return [{ ...shown, widthKey: width.key }]
    const reach = policy.reaches.find((r) => r.reach === `${place}${suffix}`)
    return [reach === undefined ? { ...shown, lockedReason: place === "thread" ? noThreadRule : noPlaceRule } : { ...shown, reachKey: reach.reach }]
  })
  const both = widthOf(keyOf(activePlace, true))
  const conversation = axisById(scopeAxes, "conversation")
  const action = axisById(scopeAxes, "action")
  return [
    ...(places.length > 1 ? [{ id: "conversation", label: conversation?.label ?? "Conversation", tone: conversation?.tone ?? "a", options: places }] : []),
    ...(widths.some((w) => w.key.includes("PostEdit"))
      ? [
          {
            id: "action",
            label: action?.label ?? "Action",
            tone: action?.tone ?? "c",
            options: [
              { id: "this", label: "This action", active: !withEdits, ...(policy === undefined ? { widthKey: keyOf(activePlace, false) } : { reachKey: policy.reach }) },
              {
                id: "postEdit",
                label: "Post and edit",
                active: withEdits,
                ...(policy !== undefined
                  ? { lockedReason: "A rule covers one action." }
                  : both === undefined
                    ? { lockedReason: "A grant for one thread covers posts, not edits." }
                    : { widthKey: both.key }),
              },
            ],
          },
        ]
      : []),
  ]
}

/**
 * Factor an approval's offered grant widths into 0–2 color-linked DoF switches,
 * reading labels and tones from gate-owned `scopeAxes` when supplied.
 */
export const buildDofSwitches = (
  forAWhile: NonNullable<ApprovalOptions["forAWhile"]>,
  activeWidthKey: string,
  scopeAxes?: ReadonlyArray<ScopeAxis>,
  policy?: PolicyPick,
): ReadonlyArray<DofSwitch> => {
  const { widths } = forAWhile
  if (widths.length === 0) return []
  const byKey = new Map(widths.map((w) => [w.key, w]))

  if (isSlackPlaceWidths(widths)) return slackSwitches(widths, activeWidthKey, scopeAxes, policy)

  if (isRerunWidths(widths)) {
    const wfAxis = axisById(scopeAxes, "workflow")
    const targetAxis = axisById(scopeAxes, "target")
    const anyWfActive = activeWidthKey === "anyWorkflow" || activeWidthKey === "wholeRepo"
    const anyBranchActive = activeWidthKey === "anyRef" || activeWidthKey === "wholeRepo"
    const wfName = rerunWorkflowLabel(widths)
    const targetName = rerunTargetLabel(widths)

    const resolveKey = (wantAnyWf: boolean, wantAnyBranch: boolean): string =>
      wantAnyWf ? (wantAnyBranch ? "wholeRepo" : "anyWorkflow") : wantAnyBranch ? "anyRef" : "exact"

    const wfThisKey = resolveKey(false, anyBranchActive)
    const wfAnyKey = resolveKey(true, anyBranchActive)
    const targetThisKey = resolveKey(anyWfActive, false)
    const targetAnyKey = resolveKey(anyWfActive, true)

    return [
      {
        id: "workflow",
        label: wfAxis?.label ?? "Workflow",
        tone: wfAxis?.tone ?? "a",
        options: [
          {
            id: "wf-this",
            label: wfName,
            active: !anyWfActive,
            ...(byKey.has(wfThisKey) ? { widthKey: wfThisKey } : { lockedReason: "This workflow combination is not offered by the policy in force." }),
          },
          {
            id: "wf-any",
            label: "Any workflow",
            active: anyWfActive,
            ...(byKey.has(wfAnyKey)
              ? { widthKey: wfAnyKey }
              : { lockedReason: "Any workflow requires an open same-repo PR so scro can keep out tag runs." }),
          },
        ],
      },
      {
        id: "target",
        label: targetAxis?.label ?? "Target",
        tone: targetAxis?.tone ?? "b",
        options: [
          {
            id: "target-this",
            label: targetName,
            active: !anyBranchActive,
            ...(byKey.has(targetThisKey)
              ? { widthKey: targetThisKey }
              : { lockedReason: "This target combination is not offered by the policy in force." }),
          },
          {
            id: "target-any",
            label: "Any branch",
            active: anyBranchActive,
            ...(byKey.has(targetAnyKey)
              ? { widthKey: targetAnyKey }
              : { lockedReason: "Any branch is not offered by the policy in force." }),
          },
        ],
      },
    ]
  }

  if (isDefaultBranchPush(widths)) {
    const only = widths[0]
    if (only === undefined) return []
    const branchLabel = only.chip === "Any commit" ? "This branch" : only.chip
    return [
      {
        id: "target",
        label: "Branch",
        tone: "b",
        options: [
          { id: only.key, label: branchLabel, active: true, widthKey: only.key },
          {
            id: "wholeRepo-locked",
            label: "Any branch",
            active: false,
            lockedReason: "Default-branch pushes stay isolated from other branches so a grant for feature work cannot push to the default branch.",
          },
        ],
      },
    ]
  }

  if (isPrMergeOnly(widths)) {
    const only = widths[0]
    if (only === undefined) return []
    const baseMatch = /^merge any PR into (.+?) of /i.exec(only.reach)
    const base = baseMatch?.[1] ?? "base"
    return [
      {
        id: "target",
        label: "Target",
        tone: "b",
        options: [
          { id: only.key, label: `Any PR into ${base}`, active: true, widthKey: only.key },
          {
            id: "wholeRepo-locked",
            label: "Any PR in repo",
            active: false,
            lockedReason: "Merges into other base branches (such as release/*) ask separately.",
          },
        ],
      },
    ]
  }

  if (widths.length === 1) {
    return []
  }

  const primaryAxis = widthAxisOf(scopeAxes) ?? scopeAxes?.find((a) => a.placement !== "secondary")
  return [
    {
      id: "target",
      label: primaryAxis?.label ?? (widths.some((w) => w.key === "namePrefix") ? "Server" : "Scope"),
      tone: primaryAxis?.tone ?? "b",
      options: widths.map((w) => ({
        id: w.key,
        label: w.chip,
        active: w.key === activeWidthKey,
        widthKey: w.key,
      })),
    },
  ]
}

/**
 * Determine whether `From now on` is eligible for the currently selected entity width.
 * For `workflow.rerun`, permanent rules keep workflow + trigger on any branch (`anyRef`),
 * never an ephemeral `#<pr>` (`exact` / `anyWorkflow`) or unrestricted `wholeRepo`.
 * A Slack rule names a conversation or any public channel, never one thread.
 */
export const policyEligibility = (
  options: ApprovalOptions,
  activeWidthKey: string | null,
): { readonly eligible: true } | { readonly eligible: false; readonly reason: string; readonly switchToKey?: string; readonly switchLabel?: string } => {
  if (options.stopAsking === null) {
    return { eligible: false, reason: "No policy rule can stop asking for this request." }
  }
  const forAWhile = options.forAWhile
  if (forAWhile === null || activeWidthKey === null) {
    return { eligible: true }
  }
  if (isRerunWidths(forAWhile.widths)) {
    if (activeWidthKey === "anyRef") return { eligible: true }
    const hasAnyRef = forAWhile.widths.some((w) => w.key === "anyRef")
    const reason =
      activeWidthKey === "wholeRepo"
        ? "Permanent rerun rules keep a workflow and trigger instead of allowing any rerun."
        : "Permanent rules cannot name a single PR or branch. Select this workflow on any branch to allow it from now on."
    return hasAnyRef
      ? { eligible: false, reason, switchToKey: "anyRef", switchLabel: "Switch to any branch" }
      : { eligible: false, reason }
  }
  if (isSlackPlaceWidths(forAWhile.widths) && slackPolicyReach(options, activeWidthKey) === undefined) {
    const reason = activeWidthKey === "thread" ? noThreadRule : noPlaceRule
    const target = forAWhile.widths.find((w) => slackPolicyReach(options, w.key) !== undefined)
    return target === undefined ? { eligible: false, reason } : { eligible: false, reason, switchToKey: target.key, switchLabel: `Switch to ${target.chip}` }
  }
  return { eligible: true }
}

/** Whether a grant width represents a Hetzner `namePrefix` paired create+delete grant. */
export const isPairedDeleteWidth = (width: ForAWhileWidth | undefined): boolean =>
  width?.key === "namePrefix" ||
  width?.tone === "warning" ||
  (width?.reach.toLowerCase().includes("only servers this grant created") ?? false)

/**
 * A compact one-line summary for an approval sentence when showing `Once`:
 * e.g. `laptop may do this request once.`
 */
export const onceActionSummary = (onceLabel: string): string => {
  const lowered = onceLabel.trim().toLowerCase()
  if (lowered.startsWith("this ")) return lowered
  return "this request only"
}
