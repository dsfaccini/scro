/**
 * Local macOS Vitest worker defaults. On developer Macs, a single
 * `@scro/web` forks worker consumes multiple gigabytes of memory, so parallel
 * workers quickly exhaust RAM and swap. Linux and CI remain unchanged.
 */
export const localMacVitestDefaults = (platform = process.platform, env = process.env) => {
  const ci = env["CI"]
  if (platform !== "darwin" || (ci !== undefined && ci !== "")) {
    return {}
  }
  const raw = env["VITEST_MAX_WORKERS"]?.trim()
  const maxWorkers = raw !== undefined && /^[1-9]\d*$/.test(raw) ? Number.parseInt(raw, 10) : 1
  return maxWorkers === 1 ? { maxWorkers: 1, fileParallelism: false } : { maxWorkers }
}
