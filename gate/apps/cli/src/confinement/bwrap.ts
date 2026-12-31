/**
 * Linux `bwrap` (bubblewrap) mount-precedence argument builder for opt-in
 * local confinement.
 *
 * Derives all workspace binds, protective read-only overlays, secret masks,
 * and public CA re-binds from the canonical `ConfinementPolicy` IR (`policy.ts`).
 *
 * Mount order matters:
 * 1. Read-only root + private `/dev`, `/proc`, user/PID namespaces, tmpfs `/tmp`.
 * 2. When `realpath(home)` is under `/tmp/`, restore it read-only immediately
 *    after `--tmpfs /tmp`.
 * 3. Writable `--bind` for `checkoutRoot` (never `realHome` or `/`) and
 *    external linked-worktree `commonGitDir`.
 * 4. Protective `--ro-bind` overlays after all writable binds for
 *    `.git/config*`, `<gitHooksDir>`, and high-value shell/git/ssh/systemd targets.
 * 5. Trailing `--tmpfs <realScroDir>` mask plus `--ro-bind` for public CA
 *    files (`ca.pem`, `ca-bundle.pem`, `certs/`).
 */
import { lstat, realpath } from "node:fs/promises"
import { dirname, join } from "node:path"
import { writeAtomically } from "../intake/rewrite"
import { buildConfinementPolicy, type ConfinementPolicy, isWithin } from "./policy"

export interface BwrapArgsInput {
  readonly home: string
  readonly cwd: string
  readonly command: ReadonlyArray<string>
  readonly realpathFn?: (path: string) => Promise<string>
  readonly policy?: ConfinementPolicy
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

/**
 * Builds the `bwrap` argument list in exact mount-precedence order.
 * Refuses `realCwd === "/"` and any `realCwd` equal to or inside `~/.config/scro`.
 */
export const buildBwrapArgs = async (input: BwrapArgsInput): Promise<ReadonlyArray<string>> => {
  const policy =
    input.policy ??
    (await buildConfinementPolicy({
      home: input.home,
      cwd: input.cwd,
      backend: "linux-bwrap",
      realpathFn: input.realpathFn ?? realpath,
      refuseUnsafeCwd: true,
    }))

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
  for (const rule of policy.filesystem) {
    if (rule.category === "home-ro") {
      args.push("--ro-bind", rule.path, rule.path)
    }
  }

  // Writable checkout root and external linked-worktree git dirs.
  for (const rule of policy.filesystem) {
    if (rule.category === "workspace") {
      args.push("--bind", rule.path, rule.path)
    }
  }

  // Protective read-only overlays AFTER all writable binds.
  const roOverlays = new Set<string>()
  const absentConfigOverlays = new Set<string>()
  const absentHooksOverlays = new Set<string>()
  for (const rule of policy.filesystem) {
    if (
      rule.category === "git-config" ||
      rule.category === "git-hooks" ||
      rule.category === "persistence-dotfile" ||
      rule.category === "persistence-dir"
    ) {
      if (rule.exists === true) {
        roOverlays.add(rule.path)
      } else if (rule.category === "git-config" && rule.parentInWorkspace === true) {
        absentConfigOverlays.add(rule.path)
      } else if (rule.category === "git-hooks" && rule.parentInWorkspace === true) {
        absentHooksOverlays.add(rule.path)
      }
    }
  }
  for (const p of roOverlays) {
    args.push("--ro-bind", p, p)
  }
  if (absentConfigOverlays.size > 0) {
    // Bind a 0-byte regular mode-0444 file (not /dev/null, which git rejects inside --unshare-user).
    const emptyFile = await ensureEmptyReadOnlyFile(policy.realScroDir)
    for (const p of absentConfigOverlays) {
      args.push("--ro-bind", emptyFile, p)
    }
  }
  for (const p of absentHooksOverlays) {
    args.push("--tmpfs", p, "--remount-ro", p)
  }

  // Trailing scro secret mask + read-only public CA re-binds.
  args.push("--tmpfs", policy.realScroDir)
  for (const rule of policy.filesystem) {
    if (rule.category !== "scro-ca" || rule.sourcePath === undefined) continue
    if (rule.sourcePath === join(policy.realScroDir, "certs")) continue
    args.push("--ro-bind", rule.path, rule.sourcePath)
  }

  if (policy.certsLink !== undefined) {
    const { entryPath, target, realPath } = policy.certsLink
    const destTarget = isWithin(realPath, policy.realScroDir) ? realPath : join(policy.realScroDir, target)
    if (dirname(destTarget) === policy.realScroDir || isWithin(destTarget, policy.realScroDir)) {
      args.push("--ro-bind", realPath, destTarget)
      args.push("--symlink", target, entryPath)
    } else {
      args.push("--ro-bind", realPath, entryPath)
    }
  } else if (policy.certsIsDir === true) {
    const certsRule = policy.filesystem.find(
      (r) => r.category === "scro-ca" && r.sourcePath === join(policy.realScroDir, "certs") && r.isDir === true,
    )
    if (certsRule !== undefined) {
      args.push("--ro-bind", certsRule.path, certsRule.sourcePath ?? join(policy.realScroDir, "certs"))
    }
  }

  args.push("--", ...input.command)
  return args
}
