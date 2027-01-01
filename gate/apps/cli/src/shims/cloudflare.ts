/**
 * Managed Cloudflare CLI shim configuration (`scro setup cloudflare`).
 *
 * Manages the `wrangler` shim, running the real installed Wrangler CLI through
 * `scro run` (loading this machine's scro env file with proxy settings, proxy
 * CA, and placeholder `CLOUDFLARE_API_TOKEN` / `CF_API_TOKEN`) while
 * forwarding arguments, stdio, working directory, and exit status.
 *
 * Intentionally withholds a managed `cf` shim: the `cf` basename collides with
 * non-Cloudflare CLIs (such as Cloud Foundry `cf`), and Cloudflare's `cf`
 * launcher delegates from the working directory to project-local
 * `node_modules/cf` with the inherited environment. Existing `cf` binaries on
 * `PATH` are preserved untouched.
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

export const wranglerShimHeaderPrefix = shimHeaderPrefix("wrangler")
export const wranglerShimVersion = "v2"

const wranglerShimOptions = {
  command: "wrangler",
  headerComment: [
    "Installed by `scro setup cloudflare`.",
    "Runs the real installed Wrangler CLI (wrangler) through `scro run`.",
  ],
  missingTargetMessage:
    "scro: real wrangler CLI not found on PATH; install Wrangler (https://developers.cloudflare.com/workers/wrangler/install-and-update/)",
  execRealBlock: `${renderNestedFrameGuard("wrangler")}
exec "$_scro" run -- "$_real" "$@"`,
}

/** Exact complete bytes of the v1 managed `wrangler` shim retained for exact-byte upgrade. */
export const wranglerShimScriptV1: string = renderPosixShim({ ...wranglerShimOptions, version: "v1" })

/** Exact complete bytes of the current shipped managed `wrangler` shim. */
export const wranglerShimScript: string = renderPosixShim({
  ...wranglerShimOptions,
  version: wranglerShimVersion,
  leadingScroFlags: true,
})

export const formatWranglerManualCommand = (resolvedTargetPath: string | undefined): string =>
  resolvedTargetPath === undefined ? "scro run -- wrangler" : `scro run -- ${shellArg(resolvedTargetPath)}`

export const wranglerShimConfig: ShimConfig = {
  command: "wrangler",
  setupSubcommand: "scro setup cloudflare",
  script: wranglerShimScript,
  previousShipped: [wranglerShimScriptV1],
  outsideScroNote:
    "Without the managed shim, running plain `wrangler` can run outside scro unless the environment is already set up for it.",
  formatManualCommand: formatWranglerManualCommand,
  installSummary: "It runs the real installed wrangler CLI through scro run.",
  missingTargetNote:
    "No other wrangler executable was found on PATH yet. Install Wrangler (https://developers.cloudflare.com/workers/wrangler/install-and-update/) before running wrangler.",
}

/**
 * Note printed during `scro setup cloudflare` install and decline paths
 * explaining why no managed `cf` shim is installed and how to run verified
 * Cloudflare `cf` manually through `scro run`.
 */
export const cfShimWithheldNote =
  "Managed cf shim withheld: cf collides with non-Cloudflare CLIs (such as Cloud Foundry cf) and Cloudflare's cf launcher delegates to project-local node_modules/cf with the inherited environment. Existing cf commands on PATH are left untouched; run a verified Cloudflare cf manually with: scro run -- /path/to/cloudflare-cf (checking any local node_modules/cf first)."

/**
 * Manual logout guidance emitted by `scro doctor` for a saved `cf` OAuth
 * profile file. Intentionally withholds a copyable direct-logout command
 * because `cf` can name another program (such as Cloud Foundry) and logout
 * depends on the config directory, profile name, and OAuth/proxy environment.
 */
export const cfLogoutWithheldFix =
  "Automatic direct-logout command withheld because cf can name another program (such as Cloud Foundry) and logout depends on the config directory, profile name, and OAuth/proxy environment. Delete this file directly (and revoke the OAuth session in Cloudflare if needed), or verify you are running Cloudflare's absolute cf binary outside scro in a clean environment targeting this config directory and profile."

/**
 * Manual logout guidance emitted by `scro doctor` for a saved Wrangler OAuth
 * profile file. Intentionally withholds a copyable direct-logout command
 * because Wrangler honors Node startup and Cloudflare OAuth/proxy environment
 * variables and logout depends on the config directory, profile name, and
 * storage backend.
 */
export const wranglerLogoutWithheldFix =
  "Automatic direct-logout command withheld because Wrangler honors Node startup and Cloudflare OAuth/proxy environment variables and logout depends on the config directory, profile name, and storage backend. Delete this file directly (and revoke the OAuth session in Cloudflare if needed), or verify you are running the real absolute Wrangler binary outside scro in a clean environment (no proxy, token, OAuth endpoint, or Node startup variables) targeting this config directory and profile."

const preflightCloudflareShimDir = (dir: string | undefined) =>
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

/** Installs, declines, upgrades, or removes the managed `wrangler` shim (withholding `cf`). */
export const setupCloudflareShim = (input: {
  readonly dir?: string | undefined
  readonly remove: boolean
  readonly choice: ShimChoice
  readonly hooks?: ShimMutationHooks | undefined
  readonly previousShipped?: ReadonlyArray<string> | undefined
}): Effect.Effect<ManageShimOutcome, never, AgentMachine | KeyInput> =>
  Effect.gen(function* () {
    const dirError = yield* preflightCloudflareShimDir(input.dir)
    if (dirError !== undefined) {
      return { action: "unchanged", path: input.dir ?? "~/.local/bin/wrangler", lines: [], refused: dirError }
    }
    const wranglerCfg =
      input.previousShipped === undefined
        ? wranglerShimConfig
        : { ...wranglerShimConfig, previousShipped: input.previousShipped }
    const outcome = yield* manageShim(wranglerCfg, {
      dir: input.dir,
      remove: input.remove,
      choice: input.choice,
      hooks: input.hooks,
    })
    if (outcome.refused !== undefined || input.remove) return outcome
    return { ...outcome, lines: [...outcome.lines, cfShimWithheldNote] }
  })
