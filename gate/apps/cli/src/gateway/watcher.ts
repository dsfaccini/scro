/**
 * Opt-in `fs.watch` watcher for user-scope MCP configs started by
 * `scro gateway --watch-mcp` / `scro setup gateway --watch-mcp`.
 *
 * Debounces file notifications, skips already-adopted entries without
 * infinite watch loops, and never modifies git-tracked repository files.
 */
import { type FSWatcher, watch } from "node:fs"
import { basename, dirname } from "node:path"
import { adoptMcpConfigs, mcpConfigTargets } from "../mcp-adopt/adopt"

export interface McpConfigWatcherOptions {
  readonly home: string
  readonly codexHome?: string | undefined
  readonly xdgConfigHome?: string | undefined
  readonly agent?: string | undefined
  readonly debounceMillis?: number | undefined
  readonly onAdopted?: ((count: number) => void) | undefined
  readonly onError?: ((err: unknown) => void) | undefined
}

export interface RunningMcpConfigWatcher {
  readonly close: () => void
}

/** Starts watching user-scope MCP config directories for newly added servers. */
export const startMcpConfigWatcher = (options: McpConfigWatcherOptions): RunningMcpConfigWatcher => {
  const debounceMillis = options.debounceMillis ?? 250
  const userTargets = mcpConfigTargets(options.home, options.home, options.codexHome, options.xdgConfigHome).filter((t) => t.scope === "user")
  const watchedDirs = new Map<string, Set<string>>()
  for (const target of userTargets) {
    const dir = dirname(target.path)
    const names = watchedDirs.get(dir) ?? new Set<string>()
    names.add(basename(target.path))
    watchedDirs.set(dir, names)
  }

  let closed = false
  let running = false
  let rerun = false
  let timer: ReturnType<typeof setTimeout> | undefined
  const watchers: Array<FSWatcher> = []

  const runAdopt = async (): Promise<void> => {
    if (closed) return
    if (running) {
      rerun = true
      return
    }
    running = true
    try {
      const res = await adoptMcpConfigs({
        home: options.home,
        cwd: options.home,
        codexHome: options.codexHome,
        xdgConfigHome: options.xdgConfigHome,
        ...(options.agent === undefined ? {} : { agent: options.agent }),
        userScopeOnly: true,
      })
      const applied = res.changes.filter((c) => c.kind === "rewrite_remote" || c.kind === "wrap_stdio" || c.kind === "seal_secret").length
      if (applied > 0) options.onAdopted?.(applied)
    } catch (err) {
      options.onError?.(err)
    } finally {
      running = false
      if (rerun && !closed) {
        rerun = false
        schedule()
      }
    }
  }

  const schedule = (): void => {
    if (closed) return
    if (timer !== undefined) clearTimeout(timer)
    timer = setTimeout(() => {
      timer = undefined
      void runAdopt()
    }, debounceMillis)
    timer.unref()
  }

  for (const [dir, names] of watchedDirs) {
    try {
      const w = watch(dir, (_event, filename) => {
        if (filename === null || names.has(String(filename))) {
          schedule()
        }
      })
      w.on("error", () => undefined)
      watchers.push(w)
    } catch {
      // Directory does not exist yet; caller can run `scro mcp adopt` explicitly.
    }
  }

  return {
    close: () => {
      closed = true
      if (timer !== undefined) clearTimeout(timer)
      for (const w of watchers) w.close()
    },
  }
}
