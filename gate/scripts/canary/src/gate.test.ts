import { spawnSync } from "node:child_process"
import { join } from "node:path"
import { describe, expect, it } from "vitest"

const gateModule = join(import.meta.dirname, "gate.ts")

/** A node process that ignores SIGTERM, as the scro server did in the first real runs, with a child that does too. */
const stubborn = `
process.on("SIGTERM", () => {})
require("node:child_process").spawn(process.execPath, ["-e", "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)"], { stdio: "ignore" })
setInterval(() => {}, 1000)
`

const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

describe("the runner's children", () => {
  it("are stopped, and the runner exits, even when they ignore SIGTERM", () => {
    // The runner's ending in small: start an owned process, stop it, and return with nothing else to do.
    const runner = `
      import { startOwned } from ${JSON.stringify(gateModule)}
      const server = startOwned(process.execPath, ["-e", ${JSON.stringify(stubborn)}], { env: {}, stdio: "ignore", graceMs: 300 })
      await new Promise((resolve) => setTimeout(resolve, 500))
      console.log(server.pid)
      await server.stop()
    `
    const started = Date.now()
    const result = spawnSync("bun", ["-e", runner], { encoding: "utf8", timeout: 15_000, killSignal: "SIGKILL" })
    const pid = Number(result.stdout.trim())
    try {
      expect(result.signal, "the runner hung and was killed").toBeNull()
      expect(result.status, result.stderr).toBe(0)
      expect(Date.now() - started).toBeLessThan(10_000)
      expect(pid).toBeGreaterThan(0)
      expect(alive(pid)).toBe(false)
      // Nothing is left in the server's process group.
      expect(spawnSync("pgrep", ["-g", String(pid)]).status).toBe(1)
    } finally {
      if (pid > 0 && alive(pid)) process.kill(-pid, "SIGKILL")
    }
  })
})
