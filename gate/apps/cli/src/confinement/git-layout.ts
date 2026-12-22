/**
 * Git working-tree, linked-worktree `commonGitDir`, and `hooks` path resolution
 * shared by the Seatbelt and `bwrap` confinement backends.
 */
import { lstat, readFile, realpath } from "node:fs/promises"
import { dirname, isAbsolute, join, resolve } from "node:path"

export interface GitLayout {
  readonly checkoutRoot: string
  readonly gitDir?: string
  readonly commonGitDir?: string
  readonly defaultHooksDir?: string
  readonly hooksDir?: string
  readonly configFiles: ReadonlyArray<string>
}

const isWithin = (child: string, parent: string): boolean =>
  parent === "/" ? child.startsWith("/") : child === parent || child.startsWith(`${parent}/`)

const parseHooksPathFromConfig = (configText: string): string | undefined => {
  let inCore = false
  let lastHooksPath: string | undefined
  for (const rawLine of configText.split("\n")) {
    const line = rawLine.trim()
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue
    const sectionMatch = /^\[([^\]]+)\]$/.exec(line)
    if (sectionMatch !== null) {
      inCore = (sectionMatch[1] ?? "").trim().toLowerCase() === "core"
      continue
    }
    if (!inCore) continue
    const kv = /^hooksPath\s*=\s*(.*)$/i.exec(line)
    if (kv !== null) {
      const value = (kv[1] ?? "").trim().replace(/^["']|["']$/g, "")
      lastHooksPath = value === "" ? undefined : value
    }
  }
  return lastHooksPath
}

const safeRealpath = async (p: string): Promise<string | undefined> =>
  realpath(p).catch(() => undefined)

/**
 * Resolves the nearest git working-tree ancestor of `realCwd`, its `gitDir`,
 * `commonGitDir` (handling linked worktrees via `.git` file + `commondir`),
 * and `hooksDir` (honoring `[core] hooksPath` when configured).
 *
 * When `realCwd` is inside `realHome`, the ancestor search stops at `realHome`
 * so a repository above `$HOME` never widens the writable bind above `$HOME`.
 */
export const resolveGitLayout = async (realCwd: string, realHome: string): Promise<GitLayout> => {
  const stopAtHome = isWithin(realCwd, realHome)
  let cursor = realCwd
  while (true) {
    const dotGit = join(cursor, ".git")
    const st = await lstat(dotGit).catch(() => undefined)
    if (st !== undefined) {
      let gitDir: string | undefined
      if (st.isDirectory()) {
        gitDir = await safeRealpath(dotGit)
      } else if (st.isFile()) {
        const text = await readFile(dotGit, "utf8").catch(() => undefined)
        const match = text === undefined ? null : /^gitdir:\s*(.+)$/m.exec(text)
        const rawGitDir = match?.[1]?.trim()
        if (rawGitDir !== undefined && rawGitDir !== "") {
          const resolvedGitDir = isAbsolute(rawGitDir) ? rawGitDir : resolve(cursor, rawGitDir)
          gitDir = await safeRealpath(resolvedGitDir)
        }
      }
      if (gitDir !== undefined) {
        let commonGitDir = gitDir
        const commondirText = await readFile(join(gitDir, "commondir"), "utf8").catch(() => undefined)
        const relCommon = commondirText?.trim()
        if (relCommon !== undefined && relCommon !== "") {
          const candidate = isAbsolute(relCommon) ? relCommon : resolve(gitDir, relCommon)
          commonGitDir = (await safeRealpath(candidate)) ?? candidate
        }
        const defaultHooksDir = join(commonGitDir, "hooks")
        const configSet = new Set<string>([
          join(commonGitDir, "config"),
          join(commonGitDir, "config.worktree"),
          join(gitDir, "config"),
          join(gitDir, "config.worktree"),
        ])
        const configText = await readFile(join(commonGitDir, "config"), "utf8").catch(() => undefined)
        const configuredHooks = configText === undefined ? undefined : parseHooksPathFromConfig(configText)
        let hooksDir: string | undefined
        if (configuredHooks !== undefined) {
          const expanded = configuredHooks.startsWith("~/")
            ? join(realHome, configuredHooks.slice(2))
            : isAbsolute(configuredHooks)
              ? configuredHooks
              : resolve(cursor, configuredHooks)
          hooksDir = (await safeRealpath(expanded)) ?? expanded
        } else {
          hooksDir = (await safeRealpath(defaultHooksDir)) ?? defaultHooksDir
        }
        return {
          checkoutRoot: cursor,
          gitDir,
          commonGitDir,
          defaultHooksDir,
          hooksDir,
          configFiles: [...configSet],
        }
      }
    }
    if (stopAtHome && cursor === realHome) break
    const parent = dirname(cursor)
    if (parent === cursor) break
    if (parent === "/") break
    cursor = parent
  }
  return { checkoutRoot: realCwd, configFiles: [] }
}
