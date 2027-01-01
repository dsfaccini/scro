/**
 * Managed `gcloud` CLI shim configuration (`scro setup gcloud`).
 *
 * Runs the real installed Google Cloud CLI (`gcloud`) through `scro run`,
 * loading this machine's scro env file (proxy settings, `SSL_CERT_FILE`,
 * `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`, `CLOUDSDK_AUTH_ACCESS_TOKEN`, and
 * `GOOGLE_OAUTH_ACCESS_TOKEN` placeholders) while forwarding arguments, stdio,
 * working directory, and exit status.
 */
import { lstat, stat } from "node:fs/promises"
import { dirname, isAbsolute, resolve } from "node:path"
import { Effect } from "effect"
import { AgentMachine, displayPath } from "../intake/source"
import type { KeyInput } from "../keys/key-input"
import {
  type ManageShimOutcome,
  type ShimChoice,
  type ShimConfig,
  type ShimMutationHooks,
  defaultShimDir,
  manageShim,
  renderNestedFrameGuard,
  renderPosixShim,
  shellArg,
  shimHeaderPrefix,
} from "./managed-shim"

export const gcloudShimHeaderPrefix = shimHeaderPrefix("gcloud")
export const gcloudShimVersion = "v2"

const errorCode = (error: unknown) => (error instanceof Error && "code" in error ? error.code : undefined)

/**
 * Preflights the shim destination directory (syntax and filesystem type,
 * including dangling symlinks and broken or non-directory ancestors) before
 * `scro setup gcloud` touches gcloud config, ADC, or access token files.
 * Mutation-time checks in `manageShim` still run afterwards.
 */
export const preflightGcloudShimDir = (dir: string | undefined): Effect.Effect<string | undefined, never, AgentMachine> =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    if (dir !== undefined) {
      if (dir === "" || !isAbsolute(dir)) {
        return `--dir must be an absolute path without control characters; got ${JSON.stringify(dir)}.`
      }
      for (let i = 0; i < dir.length; i += 1) {
        const code = dir.charCodeAt(i)
        if (code <= 0x1f || code === 0x7f) {
          return `--dir must be an absolute path without control characters; got ${JSON.stringify(dir)}.`
        }
      }
    } else if (machine.home === "" || !isAbsolute(machine.home)) {
      return "HOME is not set to an absolute path. Set HOME or pass --dir <path>, then run scro setup gcloud again."
    }
    const targetDir = dir === undefined ? defaultShimDir(machine.home) : resolve(dir)
    const shownDir = displayPath(targetDir, machine.home)
    const dirProblem = yield* Effect.promise(async (): Promise<string | undefined> => {
      let current = targetDir
      for (;;) {
        const linkInfo = await lstat(current).catch((error: unknown) =>
          errorCode(error) === "ENOENT" ? ("missing" as const) : ("uninspectable" as const),
        )
        if (linkInfo === "uninspectable") return `${shownDir}: could not be inspected. Nothing written.`
        if (linkInfo === "missing") {
          const parent = dirname(current)
          if (parent === current) return undefined
          current = parent
          continue
        }
        const isExact = current === targetDir
        if (linkInfo.isSymbolicLink()) {
          const targetInfo = await stat(current).catch((error: unknown) =>
            errorCode(error) === "ENOENT" ? ("broken" as const) : ("uninspectable" as const),
          )
          if (targetInfo === "uninspectable") return `${shownDir}: could not be inspected. Nothing written.`
          if (targetInfo === "broken") {
            return isExact
              ? `${shownDir} is a broken symlink. Nothing written.`
              : `${shownDir} has a broken symlink ancestor (${displayPath(current, machine.home)}). Nothing written.`
          }
          if (!targetInfo.isDirectory()) {
            return isExact
              ? `${shownDir} exists and is not a directory. Nothing written.`
              : `${shownDir} has a non-directory ancestor (${displayPath(current, machine.home)}). Nothing written.`
          }
          return undefined
        }
        if (!linkInfo.isDirectory()) {
          return isExact
            ? `${shownDir} exists and is not a directory. Nothing written.`
            : `${shownDir} has a non-directory ancestor (${displayPath(current, machine.home)}). Nothing written.`
        }
        return undefined
      }
    })
    return dirProblem
  })

/**
 * Scopes a managed-shim refusal message to the shim step after
 * `setupGcloudConfig` has already completed, making prior gcloud config/ADC
 * mutations explicit instead of claiming "Nothing written."
 */
export const scopeGcloudShimRefusal = (refused: string, configChanged: boolean): string => {
  const note = configChanged ? "No shim written (gcloud config/ADC updated above)." : "No shim written (gcloud config/ADC unchanged)."
  if (refused.endsWith(" Nothing written.")) return `${refused.slice(0, -"Nothing written.".length)}${note}`
  if (refused.endsWith(" Nothing changed.")) return `${refused.slice(0, -"Nothing changed.".length)}${note}`
  return `${refused} ${note}`
}

/**
 * Scopes only the leading decline status sentence to the shim step, preserving
 * interpolated directory/executable paths and the copyable manual command
 * verbatim even when a path contains "Nothing written.".
 */
export const scopeGcloudShimLines = (lines: ReadonlyArray<string>): ReadonlyArray<string> =>
  lines.map((line, index) =>
    index === 0 && line.startsWith("Skipped installing the managed gcloud shim at ") && line.endsWith(" Nothing written.")
      ? `${line.slice(0, -"Nothing written.".length)}No shim written.`
      : line,
  )

const gcloudShimOptions = {
  command: "gcloud",
  headerComment: [
    "Installed by `scro setup gcloud`.",
    "Runs the real installed Google Cloud CLI (gcloud) through `scro run`.",
  ],
  missingTargetMessage:
    "scro: real gcloud CLI not found on PATH; install Google Cloud CLI (https://cloud.google.com/sdk/docs/install)",
  execRealBlock: `${renderNestedFrameGuard("gcloud")}
exec "$_scro" run -- "$_real" "$@"`,
}

/** Exact complete bytes of the v1 managed `gcloud` shim retained for exact-byte upgrade. */
export const gcloudShimScriptV1: string = renderPosixShim({ ...gcloudShimOptions, version: "v1" })

/** Exact complete bytes of the current shipped managed `gcloud` shim. */
export const gcloudShimScript: string = renderPosixShim({
  ...gcloudShimOptions,
  version: gcloudShimVersion,
  leadingScroFlags: true,
})

export const formatGcloudManualCommand = (resolvedTargetPath: string | undefined): string =>
  resolvedTargetPath === undefined ? "scro run -- gcloud" : `scro run -- ${shellArg(resolvedTargetPath)}`

const gcloudRevokeNote =
  "revokes every saved CLI user account's tokens on Google's servers as well as locally — pass a specific account instead of --all to revoke only one; leaves a separate vaulted ADC login intact; through the proxy process the revoke is refused"

/**
 * Manual revocation guidance emitted by `scro doctor` for a saved gcloud login
 * store. Intentionally withholds a copyable direct-revoke one-liner because
 * `gcloud` loads user and installation-wide properties files (which can
 * override cleared proxy environment variables and change before a pasted
 * command executes) and honors Python interpreter/startup variables from the
 * invoking shell.
 */
export const gcloudRevokeWithheldFix =
  `Automatic direct-revoke command withheld because gcloud loads proxy settings from user and installation-wide properties files (which can override cleared environment variables and change before a copied command runs) and honors Python startup variables. Verify no [proxy] properties remain in gcloud's user config, legacy properties, or SDK installation properties, then run your absolute gcloud binary directly outside scro in a clean environment (no proxy, token, or Python startup variables, empty CLOUDSDK_AUTH_ACCESS_TOKEN_FILE= to override auth/access_token_file, and CLOUDSDK_CONFIG and CLOUDSDK_ACTIVE_CONFIG_NAME bound to this store) to revoke saved CLI accounts (auth revoke --all ${gcloudRevokeNote}).`

export const gcloudShimConfig: ShimConfig = {
  command: "gcloud",
  setupSubcommand: "scro setup gcloud",
  script: gcloudShimScript,
  previousShipped: [gcloudShimScriptV1],
  outsideScroNote:
    "Without the managed shim, running plain `gcloud` can run outside scro unless the environment is already set up for it.",
  formatManualCommand: formatGcloudManualCommand,
  installSummary: "It runs the real installed gcloud CLI through scro run.",
  missingTargetNote:
    "No other gcloud executable was found on PATH yet. Install Google Cloud CLI (https://cloud.google.com/sdk/docs/install) before running gcloud.",
}

/** Installs, declines, upgrades, or removes the managed `gcloud` shim. */
export const setupGcloudShim = (input: {
  readonly dir?: string | undefined
  readonly remove: boolean
  readonly choice: ShimChoice
  readonly hooks?: ShimMutationHooks | undefined
  readonly previousShipped?: ReadonlyArray<string> | undefined
}): Effect.Effect<ManageShimOutcome, never, AgentMachine | KeyInput> =>
  manageShim(
    input.previousShipped === undefined ? gcloudShimConfig : { ...gcloudShimConfig, previousShipped: input.previousShipped },
    { dir: input.dir, remove: input.remove, choice: input.choice, hooks: input.hooks },
  )
