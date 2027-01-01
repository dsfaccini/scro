/**
 * Managed `railway` CLI shim configuration (`scro setup railway`).
 *
 * Runs the real installed Railway CLI (`railway`) through `scro run`, loading
 * this machine's scro env file (proxy settings, proxy CA,
 * `RAILWAY_NO_TELEMETRY`, `RAILWAY_HTTP_TIMEOUT`, and placeholder
 * `RAILWAY_API_TOKEN` / `RAILWAY_TOKEN`) while forwarding arguments, stdio,
 * working directory, and exit status.
 */
import { Effect } from "effect"
import type { AgentMachine } from "../intake/source"
import type { KeyInput } from "../keys/key-input"
import {
  type ManageShimOutcome,
  type ShimChoice,
  type ShimConfig,
  type ShimMutationHooks,
  manageShim,
  preflightShimDir,
  renderNestedFrameGuard,
  renderPosixShim,
  shellArg,
  shimHeaderPrefix,
} from "./managed-shim"

export const railwayShimHeaderPrefix = shimHeaderPrefix("railway")
export const railwayShimVersion = "v2"

const railwayShimOptions = {
  command: "railway",
  headerComment: [
    "Installed by `scro setup railway`.",
    "Runs the real installed Railway CLI (railway) through `scro run`.",
  ],
  missingTargetMessage:
    "scro: real railway CLI not found on PATH; install Railway CLI (https://docs.railway.com/guides/cli)",
  execRealBlock: `${renderNestedFrameGuard("railway")}
exec "$_scro" run -- "$_real" "$@"`,
}

/** Exact complete bytes of the v1 managed `railway` shim retained for exact-byte upgrade. */
export const railwayShimScriptV1: string = renderPosixShim({ ...railwayShimOptions, version: "v1" })

/** Exact complete bytes of the current shipped managed `railway` shim. */
export const railwayShimScript: string = renderPosixShim({
  ...railwayShimOptions,
  version: railwayShimVersion,
  leadingScroFlags: true,
})

export const formatRailwayManualCommand = (resolvedTargetPath: string | undefined): string =>
  resolvedTargetPath === undefined ? "scro run -- railway" : `scro run -- ${shellArg(resolvedTargetPath)}`

export const railwayShimConfig: ShimConfig = {
  command: "railway",
  setupSubcommand: "scro setup railway",
  script: railwayShimScript,
  previousShipped: [railwayShimScriptV1],
  outsideScroNote:
    "Without the managed shim, running plain `railway` can run outside scro unless the environment is already set up for it.",
  formatManualCommand: formatRailwayManualCommand,
  installSummary: "It runs the real installed railway CLI through scro run.",
  missingTargetNote:
    "No other railway executable was found on PATH yet. Install Railway CLI (https://docs.railway.com/guides/cli) before running railway.",
}

/** Installs, declines, upgrades, or removes the managed `railway` shim. */
export const setupRailwayShim = (input: {
  readonly dir?: string | undefined
  readonly remove: boolean
  readonly choice: ShimChoice
  readonly hooks?: ShimMutationHooks | undefined
  readonly previousShipped?: ReadonlyArray<string> | undefined
}): Effect.Effect<ManageShimOutcome, never, AgentMachine | KeyInput> =>
  Effect.gen(function* () {
    const dirError = yield* preflightShimDir(input.dir)
    if (dirError !== undefined) {
      return { action: "unchanged", path: input.dir ?? "~/.local/bin/railway", lines: [], refused: dirError }
    }
    return yield* manageShim(
      input.previousShipped === undefined
        ? railwayShimConfig
        : { ...railwayShimConfig, previousShipped: input.previousShipped },
      { dir: input.dir, remove: input.remove, choice: input.choice, hooks: input.hooks },
    )
  })
