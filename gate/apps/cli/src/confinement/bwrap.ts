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
 *    files (`ca.pem`, `ca-bundle.pem`, `certs/`) and scro's SSH configs.
 */
import { realpathSync } from "node:fs"
import { lstat, realpath } from "node:fs/promises"
import { dirname, isAbsolute, join } from "node:path"
import { writeAtomically } from "../intake/rewrite"
import {
  assertSafeWholeAgentRoBind,
  buildConfinementPolicy,
  type ConfinementPolicy,
  type ConfinementProfile,
  isWithin,
  SYSTEM_SSH_CONFIG_DIR,
  WHOLE_AGENT_BRIDGE_MOUNT_DIR,
} from "./policy"

export interface BwrapArgsInput {
  readonly home: string
  readonly cwd: string
  readonly command: ReadonlyArray<string>
  /** Folders under the private `/tmp` that the command still sees, such as the one with its session's SSH agent. */
  readonly visibleDirs?: ReadonlyArray<string>
  readonly realpathFn?: (path: string) => Promise<string>
  readonly policy?: ConfinementPolicy
  readonly profile?: ConfinementProfile
  readonly bridgeSocketDir?: string
  readonly sandboxHomeDir?: string
  readonly sandboxSkillDir?: string
  /** The file a whole-agent sandbox sees as `~/.ssh/config`, when its session has an SSH agent. */
  readonly sshConfigFile?: string
  readonly extraRoBinds?: ReadonlyArray<string>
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
 * Adds kernel VFS mount-point locks on `.git` (and linked worktree `gitDir` /
 * `commonGitDir`) immediately after writable workspace binds and before
 * protective `--ro-bind` overlays on `.git/config*` and `.git/hooks`, so
 * `mv .git .git.bak` and `rm -rf .git` fail with `EBUSY`/`EROFS`.
 */
const appendGitSelfBindArgs = async (
  args: Array<string>,
  policy: ConfinementPolicy,
  boundWritableDirs: ReadonlySet<string>,
  options: {
    readonly isWholeAgent: boolean
    readonly hasCustomRealpath: boolean
    readonly realpathFn: (path: string) => Promise<string>
  },
): Promise<void> => {
  const { checkoutRoot, gitDir, commonGitDir } = policy.gitLayout
  if (checkoutRoot === "/" || checkoutRoot === policy.realHome) return
  const dotGitPath = join(checkoutRoot, ".git")
  const dotGitStat = await lstat(dotGitPath).catch(() => undefined)
  if (dotGitStat === undefined) return

  const localBound = new Set<string>(boundWritableDirs)
  const isSafeBindDir = (dir: string): boolean => {
    if (dir === "/" || dir === policy.realHome) return false
    if (options.isWholeAgent && (isWithin(policy.realScroDir, dir) || isWithin(dir, policy.realScroDir))) {
      return false
    }
    return true
  }
  const resolveCanonical = async (target: string): Promise<string> =>
    options.hasCustomRealpath ? options.realpathFn(target) : realpathSync(target)
  const pushSelfBind = (dir: string) => {
    if (localBound.has(dir)) return
    if (!isSafeBindDir(dir)) {
      throw new Error(`scro: refusing to self-bind unsafe git directory (${dir})`)
    }
    args.push("--bind", dir, dir)
    localBound.add(dir)
  }

  if (dotGitStat.isSymbolicLink()) {
    throw new Error(`scro: refusing symlinked .git entry (${dotGitPath})`)
  }

  if (dotGitStat.isDirectory()) {
    const realGitDir = await resolveCanonical(dotGitPath)
    if (!isWithin(realGitDir, checkoutRoot)) {
      throw new Error(`scro: refusing .git resolving outside checkout root (${dotGitPath} -> ${realGitDir})`)
    }
    pushSelfBind(realGitDir)
    return
  }

  if (dotGitStat.isFile()) {
    // Lock the `.git` worktree pointer file read-only so mv/rm fail EBUSY and overwrites fail EROFS.
    args.push("--ro-bind", dotGitPath, dotGitPath)
    // Self-bind commonGitDir first, then every intermediate ancestor down to gitDir (parent-to-child)
    // before leaf ro overlays so renaming `<commonGitDir>/worktrees` or `gitDir` fails with EBUSY.
    const realCommon =
      commonGitDir === undefined ? undefined : await resolveCanonical(commonGitDir).catch(() => commonGitDir)
    const realGit =
      gitDir === undefined ? undefined : await resolveCanonical(gitDir).catch(() => gitDir)
    if (realCommon !== undefined) pushSelfBind(realCommon)
    if (realGit !== undefined && realGit !== realCommon) {
      if (realCommon !== undefined && isWithin(realGit, realCommon)) {
        const ancestors: Array<string> = []
        let cursor = dirname(realGit)
        while (cursor !== realCommon && isWithin(cursor, realCommon)) {
          ancestors.push(cursor)
          const parent = dirname(cursor)
          if (parent === cursor) break
          cursor = parent
        }
        for (let i = ancestors.length - 1; i >= 0; i--) {
          const ancestor = ancestors[i]
          if (ancestor !== undefined) pushSelfBind(ancestor)
        }
      }
      pushSelfBind(realGit)
    }
  }
}

/**
 * Builds the `bwrap` argument list in exact mount-precedence order.
 * Refuses `realCwd === "/"` and any `realCwd` equal to or inside `~/.config/scro`.
 */
export const buildBwrapArgs = async (input: BwrapArgsInput): Promise<ReadonlyArray<string>> => {
  const requestedProfile: ConfinementProfile = input.profile ?? input.policy?.profile ?? "command"
  const policy =
    input.policy ??
    (await buildConfinementPolicy({
      home: input.home,
      cwd: input.cwd,
      backend: "linux-bwrap",
      profile: requestedProfile,
      ...(input.extraRoBinds === undefined ? {} : { extraRoBinds: input.extraRoBinds }),
      realpathFn: input.realpathFn ?? realpath,
      refuseUnsafeCwd: true,
    }))

  if (requestedProfile === "whole-agent" || policy.profile === "whole-agent") {
    const bridgeSocketDir = input.bridgeSocketDir
    if (bridgeSocketDir === undefined || bridgeSocketDir === "") {
      throw new Error("scro: whole-agent bwrap profile requires bridgeSocketDir")
    }
    if (!isAbsolute(bridgeSocketDir) || bridgeSocketDir === "/" || bridgeSocketDir === policy.realHome) {
      throw new Error(`scro: refusing unsafe bridgeSocketDir (${bridgeSocketDir})`)
    }
    if (policy.realCwd === "/") {
      throw new Error("scro: refusing to start whole-agent confined run with working directory '/'")
    }
    if (policy.realCwd === policy.realHome) {
      throw new Error("scro: refusing to start whole-agent confined run with working directory equal to HOME")
    }
    if (isWithin(policy.realCwd, policy.realScroDir)) {
      throw new Error("scro: refusing to start whole-agent confined run inside ~/.config/scro")
    }
    if (isWithin(policy.realScroDir, policy.realCwd)) {
      throw new Error("scro: refusing to start whole-agent confined run with working directory containing ~/.config/scro")
    }
    if (policy.gitLayout.checkoutRoot === "/" || policy.gitLayout.checkoutRoot === policy.realHome) {
      throw new Error(
        `scro: refusing to bind unsafe checkout root (${policy.gitLayout.checkoutRoot}) writable in whole-agent confinement`,
      )
    }
    if (
      isWithin(policy.realScroDir, policy.gitLayout.checkoutRoot) ||
      isWithin(policy.gitLayout.checkoutRoot, policy.realScroDir)
    ) {
      throw new Error(
        `scro: refusing to bind checkout root overlapping ~/.config/scro (${policy.gitLayout.checkoutRoot}) writable in whole-agent confinement`,
      )
    }

    const args: Array<string> = [
      "--ro-bind",
      "/",
      "/",
      "--dev",
      "/dev",
      "--proc",
      "/proc",
      "--unshare-user",
      "--unshare-pid",
      "--unshare-net",
      "--unshare-ipc",
      "--unshare-uts",
      "--new-session",
      "--die-with-parent",
      "--tmpfs",
      "/tmp",
      "--tmpfs",
      "/dev/shm",
      "--tmpfs",
      "/run",
      "--dir",
      WHOLE_AGENT_BRIDGE_MOUNT_DIR,
      "--ro-bind",
      bridgeSocketDir,
      WHOLE_AGENT_BRIDGE_MOUNT_DIR,
    ]

    if (input.sandboxHomeDir !== undefined && input.sandboxHomeDir !== "") {
      if (
        !isAbsolute(input.sandboxHomeDir) ||
        input.sandboxHomeDir === "/" ||
        input.sandboxHomeDir === policy.realHome ||
        isWithin(input.sandboxHomeDir, policy.realScroDir)
      ) {
        throw new Error(`scro: refusing unsafe sandboxHomeDir (${input.sandboxHomeDir})`)
      }
      args.push("--bind", input.sandboxHomeDir, policy.realHome)
    } else {
      args.push("--tmpfs", policy.realHome)
    }

    if (input.sandboxSkillDir !== undefined && input.sandboxSkillDir !== "") {
      if (
        !isAbsolute(input.sandboxSkillDir) ||
        input.sandboxSkillDir === "/" ||
        input.sandboxSkillDir === policy.realHome ||
        isWithin(input.sandboxSkillDir, policy.realScroDir)
      ) {
        throw new Error(`scro: refusing unsafe sandboxSkillDir (${input.sandboxSkillDir})`)
      }
      for (const rel of [".agents/skills/scro", ".claude/skills/scro"]) {
        args.push("--ro-bind", join(input.sandboxSkillDir, rel), join(policy.realHome, rel))
      }
    }

    if (input.sshConfigFile !== undefined) {
      if (!isWithin(input.sshConfigFile, bridgeSocketDir) || input.sshConfigFile.split("/").includes("..")) {
        throw new Error(`scro: refusing SSH config outside the bridge socket directory (${input.sshConfigFile})`)
      }
      args.push("--ro-bind", input.sshConfigFile, join(policy.realHome, ".ssh", "config"))
      const snippets = await lstat(SYSTEM_SSH_CONFIG_DIR).catch(() => undefined)
      if (snippets?.isDirectory() === true) args.push("--tmpfs", SYSTEM_SSH_CONFIG_DIR, "--remount-ro", SYSTEM_SSH_CONFIG_DIR)
    }

    const seenExtraRo = new Set<string>()
    const realpathFn = input.realpathFn ?? realpath
    for (const roPath of input.extraRoBinds ?? []) {
      if (roPath === "") continue
      assertSafeWholeAgentRoBind(roPath, policy.realHome, policy.realScroDir)
      const resolvedRo = await realpathFn(roPath).catch(() => undefined)
      if (resolvedRo !== undefined) {
        assertSafeWholeAgentRoBind(resolvedRo, policy.realHome, policy.realScroDir)
      }
      const targetRo = resolvedRo ?? roPath
      if (!seenExtraRo.has(targetRo)) {
        seenExtraRo.add(targetRo)
        args.push("--ro-bind", targetRo, targetRo)
      }
    }

    // Writable checkout root and external linked-worktree git dirs (never /, realHome, or overlapping realScroDir).
    const boundWritableDirs = new Set<string>()
    for (const rule of policy.filesystem) {
      if (rule.category === "workspace") {
        if (
          rule.path === "/" ||
          rule.path === policy.realHome ||
          isWithin(policy.realScroDir, rule.path) ||
          isWithin(rule.path, policy.realScroDir)
        ) {
          throw new Error(`scro: refusing to bind unsafe workspace path (${rule.path}) writable`)
        }
        args.push("--bind", rule.path, rule.path)
        boundWritableDirs.add(rule.path)
      }
    }

    await appendGitSelfBindArgs(args, policy, boundWritableDirs, {
      isWholeAgent: true,
      hasCustomRealpath: input.realpathFn !== undefined,
      realpathFn,
    })

    // Trailing protective overlays on git config/hooks and existing workspace persistence entries.
    // Never re-bind host persistence dotfiles/dirs inside the isolated sandbox HOME, and never
    // materialize 0-byte placeholders for absent workspace persistence entries.
    const roOverlays = new Set<string>()
    const absentFileOverlays = new Set<string>()
    const absentDirOverlays = new Set<string>()
    for (const rule of policy.filesystem) {
      if (rule.category === "workspace-persistence") {
        if (rule.exists === true) {
          roOverlays.add(rule.path)
        }
        continue
      }
      if (rule.category === "git-config" || rule.category === "git-hooks") {
        if (rule.exists === true) {
          roOverlays.add(rule.path)
        } else if (rule.parentInWorkspace === true) {
          if (rule.isDir === true || rule.category === "git-hooks") {
            absentDirOverlays.add(rule.path)
          } else {
            absentFileOverlays.add(rule.path)
          }
        }
      }
    }
    for (const p of roOverlays) {
      const st = await lstat(p).catch(() => undefined)
      if (st === undefined || st.isSymbolicLink()) continue
      args.push("--ro-bind", p, p)
    }
    if (absentFileOverlays.size > 0) {
      const emptyFile = await ensureEmptyReadOnlyFile(policy.realScroDir)
      for (const p of absentFileOverlays) {
        args.push("--ro-bind", emptyFile, p)
      }
    }
    for (const p of absentDirOverlays) {
      args.push("--tmpfs", p, "--remount-ro", p)
    }

    // Always mask ~/.config/scro with a fresh tmpfs before re-binding public CA artifacts.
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

  const args: Array<string> = [
    "--ro-bind",
    "/",
    "/",
    "--dev",
    "/dev",
    "--unshare-user",
    "--unshare-pid",
    "--new-session",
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
  const boundWritableDirs = new Set<string>()
  for (const rule of policy.filesystem) {
    if (rule.category === "workspace") {
      args.push("--bind", rule.path, rule.path)
      boundWritableDirs.add(rule.path)
    }
  }

  await appendGitSelfBindArgs(args, policy, boundWritableDirs, {
    isWholeAgent: false,
    hasCustomRealpath: input.realpathFn !== undefined,
    realpathFn: input.realpathFn ?? realpath,
  })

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

  // Trailing scro secret mask + read-only re-binds of public files.
  args.push("--tmpfs", policy.realScroDir)
  for (const rule of policy.filesystem) {
    if ((rule.category !== "scro-ca" && rule.category !== "ssh-config") || rule.sourcePath === undefined) continue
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

  for (const dir of input.visibleDirs ?? []) args.push("--ro-bind", dir, dir)

  args.push("--", ...input.command)
  return args
}
