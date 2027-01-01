/**
 * Managed `hcloud` CLI shim configuration (`scro setup hcloud`).
 *
 * Runs the real installed Hetzner Cloud CLI (`hcloud`) through `scro run`,
 * loading this machine's scro env file (proxy settings, proxy CA, and
 * placeholder `HCLOUD_TOKEN`) while forwarding arguments, stdio, working
 * directory, and exit status.
 */
import { lstat, stat } from "node:fs/promises"
import { dirname, isAbsolute, resolve } from "node:path"
import { Effect } from "effect"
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

export const hcloudShimHeaderPrefix = shimHeaderPrefix("hcloud")
export const hcloudShimVersion = "v2"

const hcloudShimOptions = {
  command: "hcloud",
  headerComment: [
    "Installed by `scro setup hcloud`.",
    "Runs the real installed Hetzner Cloud CLI (hcloud) through `scro run`.",
  ],
  missingTargetMessage:
    "scro: real hcloud CLI not found on PATH; install Hetzner Cloud CLI (https://github.com/hetznercloud/cli)",
  execRealBlock: `${renderNestedFrameGuard("hcloud")}
exec "$_scro" run -- "$_real" "$@"`,
}

/** Exact complete bytes of the v1 managed `hcloud` shim retained for exact-byte upgrade. */
export const hcloudShimScriptV1: string = renderPosixShim({ ...hcloudShimOptions, version: "v1" })

/** Exact complete bytes of the current shipped managed `hcloud` shim. */
export const hcloudShimScript: string = renderPosixShim({
  ...hcloudShimOptions,
  version: hcloudShimVersion,
  leadingScroFlags: true,
})

export const formatHcloudManualCommand = (resolvedTargetPath: string | undefined): string =>
  resolvedTargetPath === undefined ? "scro run -- hcloud" : `scro run -- ${shellArg(resolvedTargetPath)}`

export const hcloudShimConfig: ShimConfig = {
  command: "hcloud",
  setupSubcommand: "scro setup hcloud",
  script: hcloudShimScript,
  previousShipped: [hcloudShimScriptV1],
  outsideScroNote:
    "Without the managed shim, running plain `hcloud` can run outside scro unless the environment is already set up for it.",
  formatManualCommand: formatHcloudManualCommand,
  installSummary: "It runs the real installed hcloud CLI through scro run.",
  missingTargetNote:
    "No other hcloud executable was found on PATH yet. Install Hetzner Cloud CLI (https://github.com/hetznercloud/cli) before running hcloud.",
}

const preflightHcloudShimDir = (dir: string | undefined) =>
  Effect.gen(function* () {
    if (dir === undefined) return undefined
    if (dir === "" || !isAbsolute(dir)) {
      return `--dir must be an absolute path without control characters; got ${JSON.stringify(dir)}.`
    }
    for (let i = 0; i < dir.length; i += 1) {
      const code = dir.charCodeAt(i)
      if (code <= 0x1f || code === 0x7f) {
        return `--dir must be an absolute path without control characters; got ${JSON.stringify(dir)}.`
      }
    }
    const targetDir = resolve(dir)
    const dirProblem = yield* Effect.promise(async (): Promise<string | undefined> => {
      let current = targetDir
      for (;;) {
        const linkInfo = await lstat(current).catch((err: unknown) => {
          const code = err instanceof Error && "code" in err ? String(err.code) : undefined
          return code === "ENOENT" ? ("missing" as const) : ("uninspectable" as const)
        })
        if (linkInfo === "uninspectable") return `Refused to manage shim: could not inspect ${dir}. Nothing written.`
        if (linkInfo === "missing") {
          const parent = dirname(current)
          if (parent === current) return undefined
          current = parent
          continue
        }
        const isExact = current === targetDir
        if (linkInfo.isSymbolicLink()) {
          const targetInfo = await stat(current).catch((err: unknown) => {
            const code = err instanceof Error && "code" in err ? String(err.code) : undefined
            return code === "ENOENT" ? ("broken" as const) : ("uninspectable" as const)
          })
          if (targetInfo === "uninspectable") return `Refused to manage shim: could not inspect ${dir}. Nothing written.`
          if (targetInfo === "broken") {
            return isExact
              ? `Refused to manage shim: ${dir} is a broken symlink. Nothing written.`
              : `Refused to manage shim: ${dir} has a broken symlink ancestor (${current}). Nothing written.`
          }
          if (!targetInfo.isDirectory()) {
            return isExact
              ? `Refused to manage shim: ${dir} is not a directory. Nothing written.`
              : `Refused to manage shim: ${dir} has a non-directory ancestor (${current}). Nothing written.`
          }
          return undefined
        }
        if (!linkInfo.isDirectory()) {
          return isExact
            ? `Refused to manage shim: ${dir} is not a directory. Nothing written.`
            : `Refused to manage shim: ${dir} has a non-directory ancestor (${current}). Nothing written.`
        }
        return undefined
      }
    })
    return dirProblem
  })

/** Installs, declines, upgrades, or removes the managed `hcloud` shim. */
export const setupHcloudShim = (input: {
  readonly dir?: string | undefined
  readonly remove: boolean
  readonly choice: ShimChoice
  readonly hooks?: ShimMutationHooks | undefined
  readonly previousShipped?: ReadonlyArray<string> | undefined
}): Effect.Effect<ManageShimOutcome, never, AgentMachine | KeyInput> =>
  Effect.gen(function* () {
    const dirError = yield* preflightHcloudShimDir(input.dir)
    if (dirError !== undefined) {
      return { action: "unchanged", path: input.dir ?? "~/.local/bin/hcloud", lines: [], refused: dirError }
    }
    return yield* manageShim(
      input.previousShipped === undefined ? hcloudShimConfig : { ...hcloudShimConfig, previousShipped: input.previousShipped },
      { dir: input.dir, remove: input.remove, choice: input.choice, hooks: input.hooks },
    )
  })
