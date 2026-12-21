import type { GrantLimit } from "@scro/core"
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
  /** Visual entity link tone: `a` = indigo, `b` = teal, `c` = violet. */
  readonly tone: "a" | "b" | "c"
  readonly options: ReadonlyArray<DofOption>
}

/** Compact secondary chip-toggle row for Bedrock `Operation` / `Output key` (keeps <= 2 primary segmented switches on phone). */
export interface BedrockSecondaryToggle {
  readonly id: "operation" | "key"
  readonly label: string
  readonly lockedActiveLabel?: string
  readonly options: ReadonlyArray<DofOption>
}

export interface BedrockAxisLabels {
  readonly action: string
  readonly exactOp: string
  readonly modelName: string | undefined
  readonly baseModelName: string | undefined
  readonly regionName: string
  readonly account: string
  readonly bucketText: string
  readonly guardrailName: string | undefined
}

export interface BedrockDofState {
  readonly hasModelAxis: boolean
  readonly hasBaseModel: boolean
  readonly hasAnyModel: boolean
  readonly hasAnyRegion: boolean
  readonly hasAnyOp: boolean
  readonly hasKeyPrefix: boolean
  readonly model: "exact" | "baseModel" | "any"
  readonly region: "exact" | "any"
  readonly op: "exact" | "any"
  readonly keyPrefix: boolean
  readonly labels: BedrockAxisLabels
  readonly switches: ReadonlyArray<DofSwitch>
  readonly secondary: BedrockSecondaryToggle | null
}

/** Whether `widths` come from AWS Bedrock composable scopes (`bedrock.invoke`, `bedrock.async_invoke`). */
export const isBedrockComposableWidths = (widths: ReadonlyArray<ForAWhileWidth>): boolean =>
  widths.some(
    (w) =>
      w.key === "exactAnyOp" ||
      w.key === "exactAnyRegion" ||
      w.key === "baseModel" ||
      w.key === "baseModelAnyRegion" ||
      w.key === "anyModel" ||
      w.key === "anyModelAnyRegion",
  )

const parseBedrockLabels = (widths: ReadonlyArray<ForAWhileWidth>): BedrockAxisLabels => {
  const exact = widths.find((w) => w.key === "exact")
  const base = widths.find((w) => w.key === "baseModel" || w.key === "baseModelAnyRegion")
  const exactReach = exact?.reach ?? ""
  const match =
    /^run\s+([^\s(]+)\s+\((bedrock\.(?:invoke|async_invoke))\)\s+on\s+(guardrail\s+)?(.+?)(?:\s+to\s+s3:\/\/([^/]+)\/(\S+))?\s+in\s+(\S+)\s+of\s+account\s+(\d{12})$/.exec(
      exactReach,
    )
  const baseMatch = base === undefined ? null : /\bon\s+([^\s]+)\s+\(any region prefix\)/.exec(base.reach)
  const exactOp = match?.[1] ?? "op"
  const action = match?.[2] ?? (widths.some((w) => w.key === "keyPrefix") ? "bedrock.async_invoke" : "bedrock.invoke")
  const isGuardrail = match?.[3] !== undefined
  const targetName = match?.[4]
  const bucket = match?.[5]
  const key = match?.[6]
  return {
    action,
    exactOp,
    modelName: isGuardrail ? undefined : targetName,
    baseModelName: baseMatch?.[1],
    regionName: match?.[7] ?? "This region",
    account: match?.[8] ?? "",
    bucketText: bucket !== undefined ? (key !== undefined ? `s3://${bucket}/${key}` : `bucket ${bucket}`) : "",
    guardrailName: isGuardrail ? targetName : undefined,
  }
}

export const bedrockAxesOfKey = (
  key: string,
): { readonly model: "exact" | "baseModel" | "any"; readonly region: "exact" | "any"; readonly op: "exact" | "any"; readonly keyPrefix: boolean } => {
  switch (key) {
    case "keyPrefix":
      return { model: "exact", region: "exact", op: "exact", keyPrefix: true }
    case "exactAnyOp":
      return { model: "exact", region: "exact", op: "any", keyPrefix: false }
    case "exactAnyRegion":
      return { model: "exact", region: "any", op: "any", keyPrefix: false }
    case "baseModel":
      return { model: "baseModel", region: "exact", op: "any", keyPrefix: false }
    case "baseModelAnyRegion":
      return { model: "baseModel", region: "any", op: "any", keyPrefix: false }
    case "anyModel":
      return { model: "any", region: "exact", op: "any", keyPrefix: false }
    case "anyModelAnyRegion":
      return { model: "any", region: "any", op: "any", keyPrefix: false }
    default:
      return { model: "exact", region: "exact", op: "exact", keyPrefix: false }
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

/**
 * Builds Pattern A composable controls for AWS Bedrock (`<= 2` primary
 * segmented switches: `Model` and `Region`, plus compact secondary chip-toggle
 * for `Operation` or `Output key`). Omits `Model` completely on guardrail-only
 * `bedrock.invoke` calls, and flips `Operation` to locked `"Any <action> op"`
 * whenever Model/Region widens or `From now on` is active (Q1).
 */
export const buildBedrockDofState = (
  options: ApprovalOptions,
  activeKey: string,
  isPolicy: boolean,
): BedrockDofState | null => {
  const { forAWhile, stopAsking } = options
  if (forAWhile === null || !isBedrockComposableWidths(forAWhile.widths)) return null
  const widths = forAWhile.widths
  const byWidth = new Map(widths.map((w) => [w.key, w]))
  const byReach = new Map((stopAsking?.reaches ?? []).map((r) => [r.reach, r]))
  const hasBaseModel = byWidth.has("baseModel") || byWidth.has("baseModelAnyRegion") || byReach.has("baseModel") || byReach.has("baseModelAnyRegion")
  const hasAnyModel = byWidth.has("anyModel") || byWidth.has("anyModelAnyRegion") || byReach.has("anyModel") || byReach.has("anyModelAnyRegion")
  const hasModelAxis = hasBaseModel || hasAnyModel
  // Guardrail-only `bedrock.invoke` falls back to standard Stop-asking chips when `From now on` is active.
  if (isPolicy && !hasModelAxis && !byReach.has("exact") && !byReach.has("exactAnyRegion")) return null
  const hasAnyRegion = byWidth.has("exactAnyRegion") || byWidth.has("baseModelAnyRegion") || byWidth.has("anyModelAnyRegion") || byReach.has("exactAnyRegion")
  const hasAnyOp = byWidth.has("exactAnyOp")
  const hasKeyPrefix = byWidth.has("keyPrefix")
  const labels = parseBedrockLabels(widths)
  const parsed = bedrockAxesOfKey(activeKey)
  const model: "exact" | "baseModel" | "any" =
    !hasModelAxis ? "exact" : parsed.model === "baseModel" && !hasBaseModel ? "exact" : parsed.model === "any" && !hasAnyModel ? "exact" : parsed.model
  const region: "exact" | "any" = parsed.region === "any" && hasAnyRegion ? "any" : "exact"
  const opLocked = isPolicy || model !== "exact" || region !== "exact"
  const op: "exact" | "any" = opLocked ? "any" : parsed.op

  const linkFor = (nextModel: "exact" | "baseModel" | "any", nextRegion: "exact" | "any"): { readonly widthKey?: string; readonly reachKey?: string; readonly lockedReason?: string } => {
    const reachKey = bedrockReachForAxes(nextModel, nextRegion)
    const widthKey = bedrockKeyForAxes(nextModel, nextRegion, opLocked ? "any" : parsed.op, !opLocked && parsed.keyPrefix)
    if (isPolicy) {
      return byReach.has(reachKey)
        ? { reachKey }
        : { lockedReason: "Your policy in force keeps this scope asking." }
    }
    const target = byWidth.has(widthKey) ? widthKey : bedrockKeyForAxes(nextModel, nextRegion, "exact", false)
    return byWidth.has(target) ? { widthKey: target } : { lockedReason: "This scope is not offered by the policy in force." }
  }

  const switches: Array<DofSwitch> = []
  if (hasModelAxis) {
    const modelOptions: Array<DofOption> = [
      { id: "model-exact", label: labels.modelName ?? "This profile", active: model === "exact", ...linkFor("exact", region) },
      ...(hasBaseModel
        ? [{ id: "model-base", label: labels.baseModelName ?? "Base model", active: model === "baseModel", ...linkFor("baseModel", region) }]
        : []),
      ...(hasAnyModel ? [{ id: "model-any", label: "Any model", active: model === "any", ...linkFor("any", region) }] : []),
    ]
    switches.push({ id: "model", label: "Model", tone: "a", options: modelOptions })
  }
  if (hasAnyRegion) {
    switches.push({
      id: "region",
      label: "Region",
      tone: "b",
      options: [
        { id: "region-exact", label: labels.regionName, active: region === "exact", ...linkFor(model, "exact") },
        { id: "region-any", label: "Any region", active: region === "any", ...linkFor(model, "any") },
      ],
    })
  }

  const secondary: BedrockSecondaryToggle | null = hasAnyOp
    ? {
        id: "operation",
        label: "Operation",
        ...(opLocked
          ? {
              lockedActiveLabel: `Any ${labels.action} op`,
              options: [],
            }
          : {
              options: [
                { id: "op-exact", label: labels.exactOp, active: op === "exact", widthKey: "exact" },
                { id: "op-any", label: `Any ${labels.action} op`, active: op === "any", widthKey: "exactAnyOp" },
              ],
            }),
      }
    : hasKeyPrefix
      ? {
          id: "key",
          label: "Output key",
          ...(isPolicy || model !== "exact" || region !== "exact"
            ? { lockedActiveLabel: isPolicy ? "Bucket-wide in policy" : "This key only", options: [] }
            : {
                options: [
                  { id: "key-exact", label: "This key", active: !parsed.keyPrefix, widthKey: "exact" },
                  { id: "key-prefix", label: "Same key prefix", active: parsed.keyPrefix, widthKey: "keyPrefix" },
                ],
              }),
        }
      : null

  return {
    hasModelAxis,
    hasBaseModel,
    hasAnyModel,
    hasAnyRegion,
    hasAnyOp,
    hasKeyPrefix,
    model,
    region,
    op,
    keyPrefix: !opLocked && parsed.keyPrefix,
    labels,
    switches,
    secondary,
  }
}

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

/**
 * Factor an approval's offered grant widths into 0–2 color-linked DoF switches.
 * - `workflow.rerun`: 2 orthogonal switches (`Workflow` indigo × `Target` teal).
 * - Single-axis widths (`git.push`, `pr.merge`, `label.*`, Hetzner `namePrefix`, etc.): 1 switch (`Target` teal).
 * - Single-width actions with no meaningful locked sibling (`worker.deploy`, etc.): 0 switches.
 */
export const buildDofSwitches = (forAWhile: NonNullable<ApprovalOptions["forAWhile"]>, activeWidthKey: string): ReadonlyArray<DofSwitch> => {
  const { widths } = forAWhile
  if (widths.length === 0) return []
  const byKey = new Map(widths.map((w) => [w.key, w]))

  if (isRerunWidths(widths)) {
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
        label: "Workflow",
        tone: "a",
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
        label: "Target",
        tone: "b",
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

  return [
    {
      id: "target",
      label: widths.some((w) => w.key === "namePrefix") ? "Server" : "Scope",
      tone: "b",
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
