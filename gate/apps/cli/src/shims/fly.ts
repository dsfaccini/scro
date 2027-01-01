/**
 * Managed Fly.io CLI shim configuration (`scro setup fly`).
 *
 * Manages paired `fly` and `flyctl` shims that run the real installed Fly.io
 * CLI through `scro run` (loading this machine's scro env file with proxy
 * settings, proxy CA, `FLY_SEND_METRICS=0`, `FLY_NO_UPDATE_CHECK=1`, and
 * placeholder `FLY_ACCESS_TOKEN` / `FLY_API_TOKEN`) while forwarding arguments,
 * stdio, working directory, and exit status.
 *
 * Binary resolution:
 * - `fly` prefers a non-shim `flyctl` on `PATH` and falls back to a non-shim
 *   `fly` (so ordinary `fly` commands work even when only `flyctl` is
 *   installed, while avoiding a colliding non-Fly.io `fly` such as Concourse
 *   CI's `fly` whenever `flyctl` is present).
 * - `flyctl` resolves only a non-shim `flyctl` on `PATH` and never falls back
 *   to `fly`.
 * - Both shims share the `SCRO_FLY_SHIM_*` nested-frame guard so cross-command
 *   cycles (`fly` -> `flyctl` -> `fly`) are refused while legitimate nested
 *   calls with distinct arguments succeed.
 */
import { access, constants, realpath, stat } from "node:fs/promises"
import { isAbsolute, join, resolve } from "node:path"
import { Effect } from "effect"
import { AgentMachine, displayPath } from "../intake/source"
import { KeyInput } from "../keys/key-input"
import {
  type ManageShimOutcome,
  type ShimChoice,
  type ShimConfig,
  type ShimMutationHooks,
  defaultShimDir,
  inspectShimPath,
  isManagedShimCandidate,
  manageShim,
  preflightShimDir,
  renderNestedFrameGuard,
  renderPosixShim,
  shellArg,
  shellPathEntry,
  shimHeaderPrefix,
} from "./managed-shim"

export const flyShimHeaderPrefix = shimHeaderPrefix("fly")
export const flyctlShimHeaderPrefix = shimHeaderPrefix("flyctl")
export const flyShimVersion = "v2"

const flySkipPrefixes: ReadonlyArray<string> = [flyShimHeaderPrefix, flyctlShimHeaderPrefix]

const flyShimOptions = {
  command: "fly",
  headerComment: [
    "Installed by `scro setup fly`.",
    "Runs the real installed Fly.io CLI (flyctl / fly) through `scro run`.",
  ],
  preflightBlock: `if [ "\${SCRO_FLYCTL_SHIM_ACTIVE:-}" = "1" ]; then
  printf 'scro: fly shim recursion detected; check PATH so the real flyctl CLI can be found\\n' >&2
  exit 126
fi`,
  resolveCommands: ["flyctl", "fly"],
  skipHeaderPrefixes: flySkipPrefixes,
  missingTargetMessage:
    "scro: real flyctl or fly CLI not found on PATH; install flyctl (https://fly.io/docs/flyctl/install/)",
  execRealBlock: `${renderNestedFrameGuard("fly")}
exec "$_scro" run -- "$_real" "$@"`,
}

/** Exact complete bytes of the v1 managed `fly` shim retained for exact-byte upgrade. */
export const flyShimScriptV1: string = renderPosixShim({ ...flyShimOptions, version: "v1" })

/** Exact complete bytes of the current shipped managed `fly` shim. */
export const flyShimScript: string = renderPosixShim({
  ...flyShimOptions,
  version: flyShimVersion,
  leadingScroFlags: true,
})

const flyctlShimOptions = {
  command: "flyctl",
  headerComment: [
    "Installed by `scro setup fly`.",
    "Runs the real installed Fly.io CLI (flyctl) through `scro run`.",
  ],
  preflightBlock: `if [ "\${SCRO_FLY_SHIM_ACTIVE:-}" = "1" ]; then
  printf 'scro: flyctl shim recursion detected; check PATH so the real flyctl CLI can be found\\n' >&2
  exit 126
fi`,
  resolveCommands: ["flyctl"],
  skipHeaderPrefixes: flySkipPrefixes,
  missingTargetMessage:
    "scro: real flyctl CLI not found on PATH; install flyctl (https://fly.io/docs/flyctl/install/)",
  execRealBlock: `${renderNestedFrameGuard("fly")}
exec "$_scro" run -- "$_real" "$@"`,
}

/** Exact complete bytes of the v1 managed `flyctl` shim retained for exact-byte upgrade. */
export const flyctlShimScriptV1: string = renderPosixShim({ ...flyctlShimOptions, version: "v1" })

/** Exact complete bytes of the current shipped managed `flyctl` shim. */
export const flyctlShimScript: string = renderPosixShim({
  ...flyctlShimOptions,
  version: flyShimVersion,
  leadingScroFlags: true,
})

export const formatFlyManualCommand = (resolvedTargetPath: string | undefined): string =>
  resolvedTargetPath === undefined ? "scro run -- flyctl" : `scro run -- ${shellArg(resolvedTargetPath)}`

const flyOutsideScroNote =
  "Without the managed shims, running plain `fly` or `flyctl` can run outside scro unless the environment is already set up for it."

const flyMissingTargetNote =
  "No other flyctl or fly executable was found on PATH yet. Install flyctl (https://fly.io/docs/flyctl/install/) before running fly or flyctl."

export const flyShimConfig: ShimConfig = {
  command: "fly",
  setupSubcommand: "scro setup fly",
  script: flyShimScript,
  previousShipped: [flyShimScriptV1],
  outsideScroNote: flyOutsideScroNote,
  formatManualCommand: formatFlyManualCommand,
  installSummary: "It runs the real installed Fly.io CLI (flyctl / fly) through scro run.",
  missingTargetNote: flyMissingTargetNote,
}

export const flyctlShimConfig: ShimConfig = {
  command: "flyctl",
  setupSubcommand: "scro setup fly",
  script: flyctlShimScript,
  previousShipped: [flyctlShimScriptV1],
  outsideScroNote: flyOutsideScroNote,
  formatManualCommand: formatFlyManualCommand,
  installSummary: "It runs the real installed Fly.io CLI (flyctl) through scro run.",
  missingTargetNote:
    "No other flyctl executable was found on PATH yet. Install flyctl (https://fly.io/docs/flyctl/install/) before running flyctl.",
}

export interface FlyShimHooks {
  readonly fly?: ShimMutationHooks | undefined
  readonly flyctl?: ShimMutationHooks | undefined
}

export interface FlyPreviousShipped {
  readonly fly?: ReadonlyArray<string> | undefined
  readonly flyctl?: ReadonlyArray<string> | undefined
}

export interface ManageFlyShimsOutcome extends ManageShimOutcome {
  /** Path of the managed `flyctl` shim with `~` for the home directory. */
  readonly flyctlPath: string
  readonly flyctlShadowedBy?: string
  readonly flyctlBackupPath?: string
  readonly shims?: {
    readonly fly: ManageShimOutcome
    readonly flyctl: ManageShimOutcome
  }
}

const removeCommandHint = (dir: string | undefined): string =>
  dir === undefined ? "scro setup fly --remove" : `scro setup fly --dir ${shellArg(dir)} --remove`

const isExecutableFile = async (path: string): Promise<boolean> => {
  const info = await stat(path).catch(() => undefined)
  if (info === undefined || !info.isFile()) return false
  return access(path, constants.X_OK).then(
    () => true,
    () => false,
  )
}

const isAnyFlyManagedShim = async (path: string): Promise<boolean> =>
  (await isManagedShimCandidate(path, "fly")) || (await isManagedShimCandidate(path, "flyctl"))

interface FlyPathScan {
  readonly onPath: boolean
  readonly flyShadowedBy?: string
  readonly flyctlShadowedBy?: string
  readonly resolvedFlyctl?: string
  readonly resolvedFly?: string
}

const canonicalDir = (dir: string): Promise<string> => realpath(dir).catch(() => resolve(dir))

const scanFlyPath = (
  dir: string,
  flyShimPath: string,
  flyctlShimPath: string,
  pathEnv: string,
  cwd: string,
  options?: { readonly includeDestinationDir?: boolean },
) =>
  Effect.promise(async (): Promise<FlyPathScan> => {
    const includeDestinationDir = options?.includeDestinationDir === true
    const normalizedDir = await canonicalDir(dir)
    const normalizedFly = await realpath(flyShimPath).catch(() => resolve(flyShimPath))
    const normalizedFlyctl = await realpath(flyctlShimPath).catch(() => resolve(flyctlShimPath))
    const entries = pathEnv.split(":").filter((entry) => entry !== "")
    let onPath = false
    let flyShadowedBy: string | undefined
    let flyctlShadowedBy: string | undefined
    let resolvedFlyctl: string | undefined
    let resolvedFly: string | undefined

    for (const rawEntry of entries) {
      const resolvedEntry = isAbsolute(rawEntry) ? resolve(rawEntry) : resolve(cwd, rawEntry)
      const entryDir = await canonicalDir(resolvedEntry)
      if (entryDir === normalizedDir) {
        onPath = true
        if (!includeDestinationDir) continue
      }

      const flyctlCandidate = join(resolvedEntry, "flyctl")
      let skipFlyctl = false
      if (!includeDestinationDir) {
        const canonical = await realpath(flyctlCandidate).catch(() => resolve(flyctlCandidate))
        if (canonical === normalizedFlyctl || canonical === normalizedFly) skipFlyctl = true
      }
      if (!skipFlyctl && (await isExecutableFile(flyctlCandidate)) && !(await isAnyFlyManagedShim(flyctlCandidate))) {
        if (resolvedFlyctl === undefined) resolvedFlyctl = flyctlCandidate
        if (!onPath && flyctlShadowedBy === undefined) flyctlShadowedBy = flyctlCandidate
      }

      const flyCandidate = join(resolvedEntry, "fly")
      let skipFly = false
      if (!includeDestinationDir) {
        const canonical = await realpath(flyCandidate).catch(() => resolve(flyCandidate))
        if (canonical === normalizedFly || canonical === normalizedFlyctl) skipFly = true
      }
      if (!skipFly && (await isExecutableFile(flyCandidate)) && !(await isAnyFlyManagedShim(flyCandidate))) {
        if (resolvedFly === undefined) resolvedFly = flyCandidate
        if (!onPath && flyShadowedBy === undefined) flyShadowedBy = flyCandidate
      }
    }

    return {
      onPath,
      ...(flyShadowedBy === undefined ? {} : { flyShadowedBy }),
      ...(flyctlShadowedBy === undefined ? {} : { flyctlShadowedBy }),
      ...(resolvedFlyctl === undefined ? {} : { resolvedFlyctl }),
      ...(resolvedFly === undefined ? {} : { resolvedFly }),
    }
  })

const flyPathNotes = (
  dir: string,
  shownDir: string,
  shownFlyPath: string,
  shownFlyctlPath: string,
  home: string,
  scan: FlyPathScan,
): ReadonlyArray<string> => {
  const notes: Array<string> = []
  if (!scan.onPath) {
    notes.push(
      `Add ${shownDir} before the real flyctl and fly binaries on PATH, for example: export PATH=${shellPathEntry(dir, home)}:"$PATH"`,
    )
  } else {
    if (scan.flyShadowedBy !== undefined) {
      notes.push(
        `${displayPath(scan.flyShadowedBy, home)} appears before ${shownFlyPath} on PATH; put ${shownDir} earlier on PATH so fly uses the managed shim.`,
      )
    }
    if (scan.flyctlShadowedBy !== undefined) {
      notes.push(
        `${displayPath(scan.flyctlShadowedBy, home)} appears before ${shownFlyctlPath} on PATH; put ${shownDir} earlier on PATH so flyctl uses the managed shim.`,
      )
    }
  }
  if (scan.resolvedFlyctl === undefined && scan.resolvedFly === undefined) {
    notes.push(flyMissingTargetNote)
  } else if (scan.resolvedFlyctl === undefined && scan.resolvedFly !== undefined) {
    notes.push(
      `No other flyctl executable was found on PATH (only ${displayPath(scan.resolvedFly, home)}); fly will run that executable through scro, while flyctl requires a flyctl binary on PATH.`,
    )
  }
  return notes
}

const refuseFly = (
  path: string,
  flyctlPath: string,
  refused: string,
  extra?: {
    readonly backupPath?: string
    readonly flyctlBackupPath?: string
  },
): ManageFlyShimsOutcome => ({
  action: "unchanged",
  path,
  flyctlPath,
  ...(extra?.backupPath === undefined ? {} : { backupPath: extra.backupPath }),
  ...(extra?.flyctlBackupPath === undefined ? {} : { flyctlBackupPath: extra.flyctlBackupPath }),
  lines: [],
  refused,
})

const scopeSecondRefusal = (refused: string, firstNote: string): string => {
  if (refused.endsWith(" Nothing written.")) return `${refused.slice(0, -"Nothing written.".length)}${firstNote}`
  if (refused.endsWith(" Nothing changed.")) return `${refused.slice(0, -"Nothing changed.".length)}${firstNote}`
  if (refused.endsWith(" Nothing removed.")) return `${refused.slice(0, -"Nothing removed.".length)}${firstNote}`
  return `${refused} ${firstNote}`
}

const describePreexistingRefusal = (
  state: Awaited<ReturnType<typeof inspectShimPath>>,
  command: "fly" | "flyctl",
  shimPath: string,
  shownPath: string,
  remove: boolean,
  dir: string | undefined,
): string | undefined => {
  if (remove) {
    switch (state._tag) {
      case "Refused":
        return `${shownPath} ${state.reason}; leaving it untouched. Nothing removed.`
      case "Unrelated":
        return `${shownPath} is not managed by scro; leaving it untouched. Nothing removed.`
      case "Modified":
        return `${shownPath} was modified after scro wrote it; preserving your changes. Remove it manually if you no longer want it. Nothing removed.`
      default:
        return undefined
    }
  }
  switch (state._tag) {
    case "Refused":
      return `${shownPath} ${state.reason}; leaving it untouched. Nothing written.`
    case "Unrelated":
      return `${shownPath} already exists and is not managed by scro; leaving it untouched. Remove or move it, or pass --dir to install in another directory earlier on PATH. Nothing written.`
    case "Modified":
      return `${shownPath} was modified after scro wrote it; preserving your changes. Remove or move it if you want scro setup fly to reinstall the managed shim. Nothing written.`
    case "CurrentNonExecutable":
      return `${shownPath} matches the managed ${command} shim but is not executable, so PATH will skip it. Run chmod 755 ${shellArg(shimPath)} to restore execute permission, or run ${removeCommandHint(dir)} and install it again. Nothing changed.`
    default:
      return undefined
  }
}

const aggregateInstallAction = (
  flyAction: ManageShimOutcome["action"],
  flyctlAction: ManageShimOutcome["action"],
): ManageShimOutcome["action"] => {
  if (flyAction === "wrote" || flyctlAction === "wrote") return "wrote"
  if (flyAction === "replaced" || flyctlAction === "replaced") return "replaced"
  return "unchanged"
}

/** Installs, declines, upgrades, or removes the managed `fly` and `flyctl` shims. */
export const setupFlyShim = (input: {
  readonly dir?: string | undefined
  readonly remove: boolean
  readonly choice: ShimChoice
  readonly hooks?: FlyShimHooks | undefined
  readonly previousShipped?: FlyPreviousShipped | undefined
}): Effect.Effect<ManageFlyShimsOutcome, never, AgentMachine | KeyInput> =>
  Effect.gen(function* () {
    const machine = yield* AgentMachine
    const keys = yield* KeyInput

    const dirError = yield* preflightShimDir(input.dir)
    if (dirError !== undefined) {
      const base = input.dir ?? "~/.local/bin"
      return refuseFly(`${base}/fly`, `${base}/flyctl`, dirError)
    }

    if (input.dir === undefined && (machine.home === "" || !isAbsolute(machine.home))) {
      return refuseFly(
        "~/.local/bin/fly",
        "~/.local/bin/flyctl",
        "HOME is not set to an absolute path. Set HOME or pass --dir <path>, then run scro setup fly again.",
      )
    }

    const dir = input.dir === undefined ? defaultShimDir(machine.home) : resolve(input.dir)
    const dirArg = input.dir === undefined ? undefined : dir
    const flyPath = join(dir, "fly")
    const flyctlPath = join(dir, "flyctl")
    const shownFlyPath = displayPath(flyPath, machine.home)
    const shownFlyctlPath = displayPath(flyctlPath, machine.home)
    const shownDir = displayPath(dir, machine.home)

    const dirInfo = yield* Effect.promise(() =>
      stat(dir).catch((error: unknown) => {
        const code = error instanceof Error && "code" in error ? error.code : undefined
        return code === "ENOENT" ? undefined : "could not be inspected"
      }),
    )
    if (typeof dirInfo === "string") {
      return refuseFly(shownFlyPath, shownFlyctlPath, `${shownDir}: ${dirInfo}. Nothing changed.`)
    }
    if (dirInfo !== undefined && !dirInfo.isDirectory()) {
      return refuseFly(shownFlyPath, shownFlyctlPath, `${shownDir} exists and is not a directory. Nothing changed.`)
    }

    const flyCfg: ShimConfig =
      input.previousShipped?.fly === undefined
        ? flyShimConfig
        : { ...flyShimConfig, previousShipped: input.previousShipped.fly }
    const flyctlCfg: ShimConfig =
      input.previousShipped?.flyctl === undefined
        ? flyctlShimConfig
        : { ...flyctlShimConfig, previousShipped: input.previousShipped.flyctl }

    if (input.remove) {
      const [flyState, flyctlState] = yield* Effect.promise(() =>
        Promise.all([inspectShimPath(flyPath, flyCfg), inspectShimPath(flyctlPath, flyctlCfg)]),
      )
      const flyProblem = describePreexistingRefusal(flyState, "fly", flyPath, shownFlyPath, true, dirArg)
      if (flyProblem !== undefined) return refuseFly(shownFlyPath, shownFlyctlPath, flyProblem)
      const flyctlProblem = describePreexistingRefusal(flyctlState, "flyctl", flyctlPath, shownFlyctlPath, true, dirArg)
      if (flyctlProblem !== undefined) return refuseFly(shownFlyPath, shownFlyctlPath, flyctlProblem)

      if (flyState._tag === "Absent" && flyctlState._tag === "Absent") {
        const flyAbsent: ManageShimOutcome = { action: "absent", path: shownFlyPath, lines: [] }
        const flyctlAbsent: ManageShimOutcome = { action: "absent", path: shownFlyctlPath, lines: [] }
        return {
          action: "absent",
          path: shownFlyPath,
          flyctlPath: shownFlyctlPath,
          shims: { fly: flyAbsent, flyctl: flyctlAbsent },
          lines: [`No managed fly or flyctl shims at ${shownFlyPath} or ${shownFlyctlPath}. Nothing changed.`],
        }
      }

      const flyOutcome = yield* manageShim(flyCfg, {
        dir: input.dir,
        remove: true,
        choice: "install",
        hooks: input.hooks?.fly,
      })
      if (flyOutcome.refused !== undefined) {
        return refuseFly(
          shownFlyPath,
          shownFlyctlPath,
          flyOutcome.refused,
          flyOutcome.backupPath === undefined ? undefined : { backupPath: flyOutcome.backupPath },
        )
      }

      const flyctlOutcome = yield* manageShim(flyctlCfg, {
        dir: input.dir,
        remove: true,
        choice: "install",
        hooks: input.hooks?.flyctl,
      })
      if (flyctlOutcome.refused !== undefined) {
        const firstNote =
          flyOutcome.action === "removed"
            ? `${shownFlyPath} was already removed above.`
            : `${shownFlyPath} was already absent.`
        return refuseFly(shownFlyPath, shownFlyctlPath, scopeSecondRefusal(flyctlOutcome.refused, firstNote), {
          ...(flyOutcome.backupPath === undefined ? {} : { backupPath: flyOutcome.backupPath }),
          ...(flyctlOutcome.backupPath === undefined ? {} : { flyctlBackupPath: flyctlOutcome.backupPath }),
        })
      }

      const action = flyOutcome.action === "removed" || flyctlOutcome.action === "removed" ? "removed" : "absent"
      const lines = [...flyOutcome.lines, ...flyctlOutcome.lines]
      return {
        action,
        path: shownFlyPath,
        flyctlPath: shownFlyctlPath,
        ...(flyOutcome.backupPath === undefined ? {} : { backupPath: flyOutcome.backupPath }),
        ...(flyctlOutcome.backupPath === undefined ? {} : { flyctlBackupPath: flyctlOutcome.backupPath }),
        shims: { fly: flyOutcome, flyctl: flyctlOutcome },
        lines,
      }
    }

    if (input.choice === "decline") {
      const scan = yield* scanFlyPath(dir, flyPath, flyctlPath, machine.env["PATH"] ?? "", machine.cwd, {
        includeDestinationDir: true,
      })
      const resolved = scan.resolvedFlyctl ?? scan.resolvedFly
      const lines: Array<string> = [
        `Skipped installing the managed fly and flyctl shims at ${shownFlyPath} and ${shownFlyctlPath}. Nothing written.`,
        flyOutsideScroNote,
      ]
      if (resolved !== undefined) {
        lines.push(`To run fly/flyctl through scro manually: ${formatFlyManualCommand(resolved)}`)
      } else {
        lines.push(flyMissingTargetNote)
        lines.push(`Once installed, run fly/flyctl through scro manually with: ${formatFlyManualCommand(undefined)}`)
      }
      const flyDeclined: ManageShimOutcome = { action: "declined", path: shownFlyPath, lines: [] }
      const flyctlDeclined: ManageShimOutcome = { action: "declined", path: shownFlyctlPath, lines: [] }
      return {
        action: "declined",
        path: shownFlyPath,
        flyctlPath: shownFlyctlPath,
        shims: { fly: flyDeclined, flyctl: flyctlDeclined },
        lines,
      }
    }

    const [flyState, flyctlState] = yield* Effect.promise(() =>
      Promise.all([inspectShimPath(flyPath, flyCfg), inspectShimPath(flyctlPath, flyctlCfg)]),
    )
    const flyProblem = describePreexistingRefusal(flyState, "fly", flyPath, shownFlyPath, false, dirArg)
    if (flyProblem !== undefined) return refuseFly(shownFlyPath, shownFlyctlPath, flyProblem)
    const flyctlProblem = describePreexistingRefusal(flyctlState, "flyctl", flyctlPath, shownFlyctlPath, false, dirArg)
    if (flyctlProblem !== undefined) return refuseFly(shownFlyPath, shownFlyctlPath, flyctlProblem)

    if (flyState._tag === "Current" && flyctlState._tag === "Current") {
      const scan = yield* scanFlyPath(dir, flyPath, flyctlPath, machine.env["PATH"] ?? "", machine.cwd)
      const flyUnchanged: ManageShimOutcome = {
        action: "unchanged",
        path: shownFlyPath,
        onPath: scan.onPath,
        ...(scan.flyShadowedBy === undefined ? {} : { shadowedBy: displayPath(scan.flyShadowedBy, machine.home) }),
        lines: [],
      }
      const flyctlUnchanged: ManageShimOutcome = {
        action: "unchanged",
        path: shownFlyctlPath,
        onPath: scan.onPath,
        ...(scan.flyctlShadowedBy === undefined ? {} : { shadowedBy: displayPath(scan.flyctlShadowedBy, machine.home) }),
        lines: [],
      }
      return {
        action: "unchanged",
        path: shownFlyPath,
        flyctlPath: shownFlyctlPath,
        onPath: scan.onPath,
        ...(scan.flyShadowedBy === undefined ? {} : { shadowedBy: displayPath(scan.flyShadowedBy, machine.home) }),
        ...(scan.flyctlShadowedBy === undefined ? {} : { flyctlShadowedBy: displayPath(scan.flyctlShadowedBy, machine.home) }),
        shims: { fly: flyUnchanged, flyctl: flyctlUnchanged },
        lines: [
          `Managed fly and flyctl shims at ${shownFlyPath} and ${shownFlyctlPath} are already up to date. Nothing changed.`,
          ...flyPathNotes(dir, shownDir, shownFlyPath, shownFlyctlPath, machine.home, scan),
        ],
      }
    }

    if (input.choice === "prompt") {
      if (!keys.isTTY) {
        return refuseFly(
          shownFlyPath,
          shownFlyctlPath,
          `Noninteractive setup requires an explicit shim choice. Pass --shim to install the managed fly and flyctl shims at ${shownFlyPath} and ${shownFlyctlPath}, or --no-shim to decline and show the manual command. Nothing written.`,
        )
      }
      const promptAction = flyState._tag === "ManagedOther" || flyctlState._tag === "ManagedOther" ? "Update" : "Install"
      const accepted = yield* keys
        .confirm(
          `${promptAction} the managed fly and flyctl shims at ${shownFlyPath} and ${shownFlyctlPath}? (${flyOutsideScroNote} Remove later with ${removeCommandHint(dirArg)}.)`,
        )
        .pipe(Effect.catch(() => Effect.succeed(false)))
      if (!accepted) {
        const scan = yield* scanFlyPath(dir, flyPath, flyctlPath, machine.env["PATH"] ?? "", machine.cwd, {
          includeDestinationDir: true,
        })
        const resolved = scan.resolvedFlyctl ?? scan.resolvedFly
        const lines: Array<string> = [
          `Skipped installing the managed fly and flyctl shims at ${shownFlyPath} and ${shownFlyctlPath}. Nothing written.`,
          flyOutsideScroNote,
        ]
        if (resolved !== undefined) {
          lines.push(`To run fly/flyctl through scro manually: ${formatFlyManualCommand(resolved)}`)
        } else {
          lines.push(flyMissingTargetNote)
          lines.push(`Once installed, run fly/flyctl through scro manually with: ${formatFlyManualCommand(undefined)}`)
        }
        const flyDeclined: ManageShimOutcome = { action: "declined", path: shownFlyPath, lines: [] }
        const flyctlDeclined: ManageShimOutcome = { action: "declined", path: shownFlyctlPath, lines: [] }
        return {
          action: "declined",
          path: shownFlyPath,
          flyctlPath: shownFlyctlPath,
          shims: { fly: flyDeclined, flyctl: flyctlDeclined },
          lines,
        }
      }
    }

    const flyOutcome = yield* manageShim(flyCfg, {
      dir: input.dir,
      remove: false,
      choice: "install",
      hooks: input.hooks?.fly,
    })
    if (flyOutcome.refused !== undefined) {
      return refuseFly(
        shownFlyPath,
        shownFlyctlPath,
        flyOutcome.refused,
        flyOutcome.backupPath === undefined ? undefined : { backupPath: flyOutcome.backupPath },
      )
    }

    const flyctlOutcome = yield* manageShim(flyctlCfg, {
      dir: input.dir,
      remove: false,
      choice: "install",
      hooks: input.hooks?.flyctl,
    })
    if (flyctlOutcome.refused !== undefined) {
      const firstNote =
        flyOutcome.action === "wrote"
          ? `No flyctl shim written (${shownFlyPath} was written above).`
          : flyOutcome.action === "replaced"
            ? `No flyctl shim written (${shownFlyPath} was updated above).`
            : `No flyctl shim written (${shownFlyPath} unchanged).`
      return refuseFly(shownFlyPath, shownFlyctlPath, scopeSecondRefusal(flyctlOutcome.refused, firstNote), {
        ...(flyOutcome.backupPath === undefined ? {} : { backupPath: flyOutcome.backupPath }),
        ...(flyctlOutcome.backupPath === undefined ? {} : { flyctlBackupPath: flyctlOutcome.backupPath }),
      })
    }

    const scan = yield* scanFlyPath(dir, flyPath, flyctlPath, machine.env["PATH"] ?? "", machine.cwd)
    const action = aggregateInstallAction(flyOutcome.action, flyctlOutcome.action)
    const headlines: Array<string> = []
    if (flyOutcome.lines[0] !== undefined) headlines.push(flyOutcome.lines[0])
    if (flyctlOutcome.lines[0] !== undefined) headlines.push(flyctlOutcome.lines[0])
    return {
      action,
      path: shownFlyPath,
      flyctlPath: shownFlyctlPath,
      onPath: scan.onPath,
      ...(scan.flyShadowedBy === undefined ? {} : { shadowedBy: displayPath(scan.flyShadowedBy, machine.home) }),
      ...(scan.flyctlShadowedBy === undefined ? {} : { flyctlShadowedBy: displayPath(scan.flyctlShadowedBy, machine.home) }),
      ...(flyOutcome.backupPath === undefined ? {} : { backupPath: flyOutcome.backupPath }),
      ...(flyctlOutcome.backupPath === undefined ? {} : { flyctlBackupPath: flyctlOutcome.backupPath }),
      shims: { fly: flyOutcome, flyctl: flyctlOutcome },
      lines: [
        ...headlines,
        `They run the real installed Fly.io CLI (flyctl / fly) through scro run. Remove them with ${removeCommandHint(dirArg)}.`,
        ...flyPathNotes(dir, shownDir, shownFlyPath, shownFlyctlPath, machine.home, scan),
      ],
    }
  })
