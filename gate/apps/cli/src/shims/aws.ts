/**
 * Managed `aws` CLI shim configuration (`scro setup aws`).
 *
 * Runs the real installed AWS CLI (`aws`) through `scro run`, loading this
 * machine's scro env file (proxy settings, `SSL_CERT_FILE`, `AWS_CA_BUNDLE`,
 * AWS region/checksum/STS settings, and placeholder AWS credentials) while
 * forwarding arguments, stdio, working directory, and exit status.
 */
import { stat } from "node:fs/promises"
import { isAbsolute, resolve } from "node:path"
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

export const awsShimHeaderPrefix = shimHeaderPrefix("aws")
export const awsShimVersion = "v2"

const errorCode = (error: unknown) => (error instanceof Error && "code" in error ? error.code : undefined)

/**
 * Preflights the shim destination directory (syntax and filesystem type) before
 * `scro setup aws` touches the AWS config file. Mutation-time checks in
 * `manageShim` still run afterwards.
 */
export const preflightAwsShimDir = (dir: string | undefined): Effect.Effect<string | undefined, never, AgentMachine> =>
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
      return "HOME is not set to an absolute path. Set HOME or pass --dir <path>, then run scro setup aws again."
    }
    const targetDir = dir === undefined ? defaultShimDir(machine.home) : resolve(dir)
    const shownDir = displayPath(targetDir, machine.home)
    const dirInfo = yield* Effect.promise(() =>
      stat(targetDir).catch((error: unknown) => (errorCode(error) === "ENOENT" ? undefined : "could not be inspected")),
    )
    if (typeof dirInfo === "string") return `${shownDir}: ${dirInfo}. Nothing written.`
    if (dirInfo !== undefined && !dirInfo.isDirectory()) return `${shownDir} exists and is not a directory. Nothing written.`
    return undefined
  })

/**
 * Scopes a managed-shim refusal message to the shim step after `setupAwsConfig`
 * has already completed, making a prior AWS config mutation explicit instead of
 * claiming "Nothing written."
 */
export const scopeAwsShimRefusal = (refused: string, configChanged: boolean): string => {
  const note = configChanged ? "No shim written (AWS config was updated above)." : "No shim written (AWS config unchanged)."
  if (refused.endsWith(" Nothing written.")) return `${refused.slice(0, -"Nothing written.".length)}${note}`
  if (refused.endsWith(" Nothing changed.")) return `${refused.slice(0, -"Nothing changed.".length)}${note}`
  return `${refused} ${note}`
}

/**
 * Scopes only the leading decline status sentence to the shim step, preserving
 * interpolated directory/executable paths and the copyable manual command
 * verbatim even when a path contains "Nothing written.".
 */
export const scopeAwsShimLines = (lines: ReadonlyArray<string>): ReadonlyArray<string> =>
  lines.map((line, index) =>
    index === 0 && line.startsWith("Skipped installing the managed aws shim at ") && line.endsWith(" Nothing written.")
      ? `${line.slice(0, -"Nothing written.".length)}No shim written.`
      : line,
  )

const awsShimOptions = {
  command: "aws",
  headerComment: [
    "Installed by `scro setup aws`.",
    "Runs the real installed AWS CLI (aws) through `scro run`.",
  ],
  missingTargetMessage:
    "scro: real aws CLI not found on PATH; install AWS CLI (https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html)",
  execRealBlock: `${renderNestedFrameGuard("aws")}
exec "$_scro" run -- "$_real" "$@"`,
}

/** Exact complete bytes of the v1 managed `aws` shim retained for exact-byte upgrade. */
export const awsShimScriptV1: string = renderPosixShim({ ...awsShimOptions, version: "v1" })

/** Exact complete bytes of the current shipped managed `aws` shim. */
export const awsShimScript: string = renderPosixShim({ ...awsShimOptions, version: awsShimVersion, leadingScroFlags: true })

export const formatAwsManualCommand = (resolvedTargetPath: string | undefined): string =>
  resolvedTargetPath === undefined ? "scro run -- aws" : `scro run -- ${shellArg(resolvedTargetPath)}`

export const awsShimConfig: ShimConfig = {
  command: "aws",
  setupSubcommand: "scro setup aws",
  script: awsShimScript,
  previousShipped: [awsShimScriptV1],
  outsideScroNote:
    "Without the managed shim, running plain `aws` can run outside scro unless the environment is already set up for it.",
  formatManualCommand: formatAwsManualCommand,
  installSummary: "It runs the real installed aws CLI through scro run.",
  missingTargetNote:
    "No other aws executable was found on PATH yet. Install AWS CLI (https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) before running aws.",
}

/** Installs, declines, upgrades, or removes the managed `aws` shim. */
export const setupAwsShim = (input: {
  readonly dir?: string | undefined
  readonly remove: boolean
  readonly choice: ShimChoice
  readonly hooks?: ShimMutationHooks | undefined
  readonly previousShipped?: ReadonlyArray<string> | undefined
}): Effect.Effect<ManageShimOutcome, never, AgentMachine | KeyInput> =>
  manageShim(
    input.previousShipped === undefined ? awsShimConfig : { ...awsShimConfig, previousShipped: input.previousShipped },
    { dir: input.dir, remove: input.remove, choice: input.choice, hooks: input.hooks },
  )
