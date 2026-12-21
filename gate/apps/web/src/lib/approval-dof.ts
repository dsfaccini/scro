import type { GrantLimit } from "@scro/core"
import type { ApprovalOptions, ForAWhileWidth } from "./approval-api"

/** One option in a Degrees of Freedom (DoF) segmented switch. */
export interface DofOption {
  readonly id: string
  readonly label: string
  readonly active: boolean
  /** Locked options stay visible as dashed segments and explain why via tooltip without changing selection. */
  readonly lockedReason?: string
  /** Target width key when selecting this option (undefined when locked). */
  readonly widthKey?: string
  /** Optional "New" badge for recently added widths. */
  readonly badge?: string
}

/** One independent DoF segmented switch rendered beneath the live signed sentence. */
export interface DofSwitch {
  readonly id: string
  readonly label: string
  /** Visual entity link tone: `a` = indigo (action/workflow), `b` = teal (target/PR/branch/prefix). */
  readonly tone: "a" | "b"
  readonly options: ReadonlyArray<DofOption>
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
