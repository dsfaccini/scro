/**
 * Linux `bwrap` (bubblewrap) mount-precedence argument builder for opt-in
 * local confinement.
 *
 * Mount order matters:
 * 1. Read-only root + private `/dev`, `/proc`, user/PID namespaces, tmpfs `/tmp`.
 * 2. When `realpath(home)` is under `/tmp/`, restore it read-only immediately
 *    after `--tmpfs /tmp`.
 * 3. Writable `--bind` for `checkoutRoot` (never `realHome` or `/`) and
 *    external linked-worktree `commonGitDir`.
 * 4. Protective `--ro-bind` overlays after all writable binds for
 *    `<gitHooksDir>` and high-value shell/git/ssh/systemd targets.
 * 5. Trailing `--tmpfs <realScroDir>` mask plus `--ro-bind` for public CA
 *    files (`ca.pem`, `ca-bundle.pem`, `certs/`) and scro's SSH configs.
 */
import { lstat, readlink, realpath } from "node:fs/promises"
import { basename, dirname, join } from "node:path"
import { writeAtomically } from "../intake/rewrite"
import { resolveGitLayout } from "./git-layout"

export interface BwrapArgsInput {
  readonly home: string
  readonly cwd: string
  readonly command: ReadonlyArray<string>
  /** Folders under the private `/tmp` that the command still sees, such as the one with its session's SSH agent. */
  readonly visibleDirs?: ReadonlyArray<string>
  readonly realpathFn?: (path: string) => Promise<string>
}

const isWithin = (child: string, parent: string): boolean =>
  parent === "/" ? child.startsWith("/") : child === parent || child.startsWith(`${parent}/`)

const canonicalExisting = async (path: string): Promise<string | undefined> => {
  const real = await realpath(path).catch(() => undefined)
  if (real === undefined) return undefined
  const st = await lstat(real).catch(() => undefined)
  return st === undefined ? undefined : real
}

const ensureEmptyReadOnlyFile = async (realScroDir: string): Promise<string> => {
  const dirInfo = await lstat(realScroDir).catch(() => undefined)
  if (dirInfo === undefined || dirInfo.isSymbolicLink() || !dirInfo.isDirectory()) {
    throw new Error(`scro: cannot prepare read-only placeholder inside ${realScroDir}`)
  }
  const emptyPath = join(realScroDir, ".empty")
  const existing = await lstat(emptyPath).catch(() => undefined)
  if (existing !== undefined) {
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new Error(`scro: refusing to reuse non-regular entry at ${emptyPath}`)
    }
    if (existing.size === 0 && (existing.mode & 0o777) === 0o444) {
      return emptyPath
    }
  }
  await writeAtomically(emptyPath, new Uint8Array(0), 0o444, "empty")
  return emptyPath
}

const resolveScroDir = async (
  home: string,
  realHome: string,
  realpathFn: (path: string) => Promise<string>,
): Promise<string> => {
  const candidate = join(home, ".config", "scro")
  const direct = await realpathFn(candidate).catch(() => undefined)
  if (direct !== undefined) return direct
  const configDir = join(realHome, ".config")
  const realConfig = (await realpathFn(configDir).catch(() => undefined)) ?? configDir
  return join(realConfig, "scro")
}

/**
 * Builds the `bwrap` argument list in exact mount-precedence order.
 * Refuses `realCwd === "/"` and any `realCwd` equal to or inside `~/.config/scro`.
 */
export const buildBwrapArgs = async (input: BwrapArgsInput): Promise<ReadonlyArray<string>> => {
  const realpathFn = input.realpathFn ?? realpath
  const realHome = await realpathFn(input.home).catch((error: unknown) => {
    throw new Error(`scro: cannot resolve HOME (${input.home}): ${error instanceof Error ? error.message : String(error)}`)
  })
  const realCwd = await realpathFn(input.cwd).catch((error: unknown) => {
    throw new Error(`scro: cannot resolve working directory (${input.cwd}): ${error instanceof Error ? error.message : String(error)}`)
  })
  const realScroDir = await resolveScroDir(input.home, realHome, realpathFn)

  if (realCwd === "/") {
    throw new Error("scro: refusing to start confined run with working directory '/'")
  }
  if (isWithin(realCwd, realScroDir)) {
    throw new Error("scro: refusing to start confined run inside ~/.config/scro")
  }

  const gitLayout = await resolveGitLayout(realCwd, realHome)
  const checkoutRoot = gitLayout.checkoutRoot

  const args: Array<string> = [
    "--ro-bind",
    "/",
    "/",
    "--dev",
    "/dev",
    "--unshare-user",
    "--unshare-pid",
    "--proc",
    "/proc",
    "--die-with-parent",
    "--tmpfs",
    "/tmp",
    "--dir",
    "/tmp/.cache",
  ]

  // Keep temp HOME visible read-only when HOME lives under /tmp/.
  if (realHome.startsWith("/tmp/")) {
    args.push("--ro-bind", realHome, realHome)
  }

  // Writable checkout root (never bind all of realHome or / writable).
  // Trailing --tmpfs <realScroDir> masks scro secrets even if checkoutRoot is an ancestor.
  const writableRoots: Array<string> = []
  if (checkoutRoot !== realHome && checkoutRoot !== "/") {
    args.push("--bind", checkoutRoot, checkoutRoot)
    writableRoots.push(checkoutRoot)
  }

  // External linked-worktree commonGitDir and gitDir.
  for (const extraGitDir of [gitLayout.commonGitDir, gitLayout.gitDir]) {
    if (
      extraGitDir !== undefined &&
      extraGitDir !== "/" &&
      extraGitDir !== realHome &&
      !writableRoots.some((root) => isWithin(extraGitDir, root)) &&
      !isWithin(realScroDir, extraGitDir)
    ) {
      args.push("--bind", extraGitDir, extraGitDir)
      writableRoots.push(extraGitDir)
    }
  }

  // Protective read-only overlays AFTER all writable binds.
  const roOverlays = new Set<string>()
  const absentConfigOverlays = new Set<string>()
  const absentHooksOverlays = new Set<string>()
  for (const cfgFile of gitLayout.configFiles) {
    const cfgReal = await canonicalExisting(cfgFile)
    if (cfgReal !== undefined) {
      if (cfgReal !== "/" && !isWithin(cfgReal, realScroDir)) {
        roOverlays.add(cfgReal)
      }
      continue
    }
    const parentReal = await canonicalExisting(dirname(cfgFile))
    if (
      parentReal !== undefined &&
      writableRoots.some((root) => isWithin(parentReal, root)) &&
      !isWithin(parentReal, realScroDir)
    ) {
      absentConfigOverlays.add(join(parentReal, basename(cfgFile)))
    }
  }
  for (const hooksCandidate of [gitLayout.defaultHooksDir, gitLayout.hooksDir]) {
    if (hooksCandidate === undefined) continue
    const hooksReal = await canonicalExisting(hooksCandidate)
    if (hooksReal !== undefined) {
      if (hooksReal !== "/" && !isWithin(realScroDir, hooksReal)) {
        roOverlays.add(hooksReal)
      }
      continue
    }
    const parentReal = await canonicalExisting(dirname(hooksCandidate))
    if (
      parentReal !== undefined &&
      writableRoots.some((root) => isWithin(parentReal, root)) &&
      !isWithin(realScroDir, join(parentReal, basename(hooksCandidate)))
    ) {
      absentHooksOverlays.add(join(parentReal, basename(hooksCandidate)))
    }
  }
  const protectedPaths = [
    ".zshrc",
    ".zshenv",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".gitconfig",
    ".ssh",
    join(".config", "systemd"),
  ]
  for (const rel of protectedPaths) {
    const target = await canonicalExisting(join(realHome, rel))
    if (target !== undefined && target !== "/" && !isWithin(target, realScroDir)) {
      roOverlays.add(target)
    }
  }
  for (const p of roOverlays) {
    args.push("--ro-bind", p, p)
  }
  if (absentConfigOverlays.size > 0) {
    // Bind a 0-byte regular mode-0444 file (not /dev/null, which git rejects inside --unshare-user).
    const emptyFile = await ensureEmptyReadOnlyFile(realScroDir)
    for (const p of absentConfigOverlays) {
      args.push("--ro-bind", emptyFile, p)
    }
  }
  for (const p of absentHooksOverlays) {
    args.push("--tmpfs", p, "--remount-ro", p)
  }

  // Trailing scro secret mask + read-only re-binds of public files.
  args.push("--tmpfs", realScroDir)
  for (const name of ["ca.pem", "ca-bundle.pem", "ssh_config", "ssh_lifeline_config"]) {
    const caPath = join(realScroDir, name)
    const caReal = await canonicalExisting(caPath)
    if (caReal !== undefined) {
      args.push("--ro-bind", caReal, caPath)
    }
  }
  const certsPath = join(realScroDir, "certs")
  const certsStat = await lstat(certsPath).catch(() => undefined)
  if (certsStat !== undefined) {
    if (certsStat.isSymbolicLink()) {
      const linkTarget = await readlink(certsPath).catch(() => undefined)
      const certsReal = await canonicalExisting(certsPath)
      if (linkTarget !== undefined && certsReal !== undefined) {
        const destTarget = isWithin(certsReal, realScroDir) ? certsReal : join(realScroDir, linkTarget)
        if (dirname(destTarget) === realScroDir || isWithin(destTarget, realScroDir)) {
          args.push("--ro-bind", certsReal, destTarget)
          args.push("--symlink", linkTarget, certsPath)
        } else {
          args.push("--ro-bind", certsReal, certsPath)
        }
      }
    } else if (certsStat.isDirectory()) {
      const certsReal = await canonicalExisting(certsPath)
      if (certsReal !== undefined) {
        args.push("--ro-bind", certsReal, certsPath)
      }
    }
  }

  for (const dir of input.visibleDirs ?? []) args.push("--ro-bind", dir, dir)

  args.push("--", ...input.command)
  return args
}
