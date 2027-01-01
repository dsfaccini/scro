/**
 * Managed `gh` CLI shim configuration (`scro setup gh`).
 *
 * Runs the real installed GitHub CLI (`gh`) through `scro run`, loading this
 * machine's scro env file (proxy settings, proxy CA, and placeholder `GH_TOKEN`)
 * while forwarding arguments, stdio, working directory, and exit status.
 */
import type { Effect } from "effect"
import type { AgentMachine } from "../intake/source"
import type { KeyInput } from "../keys/key-input"
import {
  type ManageShimOutcome,
  type ShimChoice,
  type ShimConfig,
  type ShimMutationHooks,
  manageShim,
  renderNestedFrameGuard,
  renderPosixShim,
  shellArg,
  shimHeaderPrefix,
} from "./managed-shim"

export const ghShimHeaderPrefix = shimHeaderPrefix("gh")
export const ghShimVersion = "v2"

const ghShimOptions = {
  command: "gh",
  headerComment: [
    "Installed by `scro setup gh`.",
    "Runs the real installed GitHub CLI (gh) through `scro run`.",
  ],
  missingTargetMessage: "scro: real gh CLI not found on PATH; install GitHub CLI (https://cli.github.com)",
  execRealBlock: `${renderNestedFrameGuard("gh")}
exec "$_scro" run -- "$_real" "$@"`,
}

/** Exact complete bytes of the v1 managed `gh` shim retained for exact-byte upgrade. */
export const ghShimScriptV1: string = renderPosixShim({ ...ghShimOptions, version: "v1" })

/** Exact complete bytes of the current shipped managed `gh` shim. */
export const ghShimScript: string = renderPosixShim({ ...ghShimOptions, version: ghShimVersion, leadingScroFlags: true })

export const formatGhManualCommand = (resolvedTargetPath: string | undefined): string =>
  resolvedTargetPath === undefined ? "scro run -- gh" : `scro run -- ${shellArg(resolvedTargetPath)}`

export const ghShimConfig: ShimConfig = {
  command: "gh",
  setupSubcommand: "scro setup gh",
  script: ghShimScript,
  previousShipped: [ghShimScriptV1],
  outsideScroNote:
    "Without the managed shim, running plain `gh` can run outside scro unless the environment is already set up for it.",
  formatManualCommand: formatGhManualCommand,
  installSummary: "It runs the real installed gh CLI through scro run.",
  missingTargetNote:
    "No other gh executable was found on PATH yet. Install GitHub CLI (https://cli.github.com) before running gh.",
}

/** Installs, declines, upgrades, or removes the managed `gh` shim. */
export const setupGhShim = (input: {
  readonly dir?: string | undefined
  readonly remove: boolean
  readonly choice: ShimChoice
  readonly hooks?: ShimMutationHooks | undefined
  readonly previousShipped?: ReadonlyArray<string> | undefined
}): Effect.Effect<ManageShimOutcome, never, AgentMachine | KeyInput> =>
  manageShim(
    input.previousShipped === undefined ? ghShimConfig : { ...ghShimConfig, previousShipped: input.previousShipped },
    { dir: input.dir, remove: input.remove, choice: input.choice, hooks: input.hooks },
  )
