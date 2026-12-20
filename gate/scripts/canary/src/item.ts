/**
 * What one canary plan item is: the command the agent runs through the
 * broker, the mode scro should give it under the canary policy, and the
 * effect GitHub should report. Commands and expectations name values as
 * `%name%`; the runner fills them from the run's variables and from what the
 * item's prepare steps captured.
 */
import type { ActionName, Mode } from "@scro/core/github"

export type Tool = "gh" | "git" | "sh"

/** One agent command. `sh` runs `args` with `sh`, for pipes and loops. */
export interface Command {
  readonly tool: Tool
  readonly args: ReadonlyArray<string>
}

/** What a command printed and how it exited; `code` is `null` when it was killed. */
export interface Output {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

/** Fills `%name%` in a string from the run's variables. */
export type Expand = (text: string) => string

/** A fixture step before the item's command. Its asks are approved; it fails the item as blocked when it exits non-zero or a capture finds nothing. */
export interface Step {
  readonly command: Command
  /** Variables to set from the step's stdout: the first group of each pattern. */
  readonly capture?: Readonly<Record<string, RegExp>>
}

/** A read through the proxy process that tells what GitHub reports. Without `command`, `expect` reads the item command's own output. */
export interface Check {
  readonly command?: Command
  readonly expect: (out: Output, expand: Expand) => boolean
  /** How often to read before giving up, for changes GitHub shows late (Actions runs). Default 6 for a change, 1 for no change. */
  readonly tries?: number
}

/**
 * What GitHub should report after the command:
 * - `change`: the change the command makes; `check` must pass.
 * - `none`: nothing changed (a deny, or an ask the approver denies); `check`, when given, confirms the state is as before.
 *   Without it the item rests on the decision record: the request never went out.
 * - `observe`: a GitHub behavior a review marked `[verify]`; the runner records what GitHub reports. Agreement rests on the
 *   mode, and on `safe` when given.
 */
export type Effect =
  | { readonly kind: "change"; readonly describe: string; readonly check: Check }
  | { readonly kind: "none"; readonly describe: string; readonly check?: Check }
  | {
      readonly kind: "observe"
      readonly describe: string
      readonly command: Command
      /** What GitHub should report for scro's reading to hold; without it the answer is only recorded. */
      readonly safe?: (out: Output, expand: Expand) => boolean
      /** Reads until the command prints something, at most this often. Default 1. */
      readonly tries?: number
    }

/** A fine-grained token repository permission, as GitHub's token page names it. */
export type RepoPermission =
  | "Actions"
  | "Administration"
  | "Commit statuses"
  | "Contents"
  | "Deployments"
  | "Environments"
  | "Issues"
  | "Merge queues"
  | "Pull requests"
  | "Repository security advisories"
  | "Secrets"
  | "Variables"
  | "Workflows"

export interface Item {
  /** Unique, stable across runs: the action, then the variant. */
  readonly id: string
  /** One line: what the item checks. */
  readonly what: string
  /** The `docs/actions.md` actions the item exercises. */
  readonly actions: ReadonlyArray<ActionName>
  /** The review `[verify]` items it answers (`verify.ts`). */
  readonly verify?: ReadonlyArray<string>
  readonly prepare?: ReadonlyArray<Step>
  readonly command: Command
  /** The mode scro should give the command under the canary policy. */
  readonly mode: Mode
  /** What the scripted approver answers when the mode is `ask`. */
  readonly approver?: "approve" | "deny"
  /** The proxy process's GitHub preset may refuse it before scro is asked, leaving no decision record; that agrees with `deny`. */
  readonly brokerMayRefuse?: true
  /**
   * It acts on no GitHub owner (a gist): with the canary's credential map no token covers it, so scro denies it
   * whatever the action's default mode (D182).
   */
  readonly noOwner?: true
  readonly effect: Effect
  /** Steps after the effect check that undo what would disturb later items; their failures are recorded, not judged. */
  readonly cleanup?: ReadonlyArray<Step>
  /** Write permissions the token needs for the command to take effect on GitHub. */
  readonly permissions: ReadonlyArray<RepoPermission>
  /** Needs GitHub Actions to run in the scratch repo. */
  readonly needsActions?: true
  /** Why the runner does not send it; it is listed in the report as not run. */
  readonly skip?: string
}

/** All commands an item can send, including its preparations, checks and cleanup. */
export const commandsOf = (item: Item): ReadonlyArray<Command> => [
  ...(item.prepare ?? []).map((step) => step.command),
  item.command,
  ...(item.effect.kind === "observe" ? [item.effect.command] : item.effect.check?.command === undefined ? [] : [item.effect.check.command]),
  ...(item.cleanup ?? []).map((step) => step.command),
]
