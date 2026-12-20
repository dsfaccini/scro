/**
 * scro for a canary run: the built web server on loopback over a fresh
 * database, as `deploy/run-local.sh` starts it, as the authorizer of a broker
 * someone else runs. The proxy process calls it at `http://127.0.0.1:{port}` with the
 * shared secret; scro reads GitHub through the proxy process's fetch listener.
 */
import { type ChildProcess, spawn, type StdioOptions } from "node:child_process"
import { closeSync, openSync } from "node:fs"
import { join } from "node:path"
import { repoRoot } from "../../../e2e/src/paths"
import { run, waitFor } from "../../../e2e/src/processes"

export interface ScroOptions {
  readonly workDir: string
  readonly port: number
  readonly seamSecret: string
  readonly brokerFetchUrl: string
  readonly credentialId: string
  /** The proxy process's vault origin, `SCRO_PROXY_VAULT_ORIGIN`. */
  readonly vaultOrigin: string
}

export interface GateServer {
  readonly origin: string
  readonly baseUrl: string
  stop(): Promise<void>
}

/** A child the runner owns, in a process group of its own, so stopping it stops whatever it started too. */
export interface OwnedProcess {
  readonly pid: number
  /** SIGTERM to the group, SIGKILL after `graceMs` if anything in it is still alive; resolves once the child exited. */
  stop(): Promise<void>
}

const signalGroup = (pid: number, signal: NodeJS.Signals) => {
  try {
    process.kill(-pid, signal)
  } catch {
    // The group is gone.
  }
}

/**
 * Starts `command` as an owned process. The runner stops it when it is done, and
 * kills it when the runner exits; a detached group does not get the terminal's
 * SIGINT, so the runner's own signal handler stops it (`main.ts`). A child that
 * ignores SIGTERM is killed after `graceMs`.
 */
export const startOwned = (
  command: string,
  args: ReadonlyArray<string>,
  options: { readonly cwd?: string; readonly env: Readonly<Record<string, string>>; readonly stdio: StdioOptions; readonly graceMs?: number },
): OwnedProcess => {
  const child: ChildProcess = spawn(command, args, { cwd: options.cwd, env: options.env, stdio: options.stdio, detached: true })
  const pid = child.pid
  if (pid === undefined) throw new Error(`${command} did not start`)
  const exited = new Promise<void>((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) resolve()
    else child.once("exit", () => resolve())
  })
  const killNow = () => signalGroup(pid, "SIGKILL")
  process.once("exit", killNow)
  let stopping: Promise<void> | undefined
  const stop = () => {
    stopping ??= (async () => {
      process.off("exit", killNow)
      signalGroup(pid, "SIGTERM")
      let timer: ReturnType<typeof setTimeout> | undefined
      const graceOver = new Promise<"grace over">((resolve) => {
        timer = setTimeout(() => resolve("grace over"), options.graceMs ?? 10_000)
      })
      await Promise.race([exited, graceOver])
      clearTimeout(timer)
      // Also what the child started, which may outlive it.
      killNow()
      await exited
    })()
    return stopping
  }
  return { pid, stop }
}

const webDir = join(repoRoot, "apps", "web")

export const startGate = async (options: ScroOptions): Promise<GateServer> => {
  const path = process.env["PATH"] ?? "/usr/bin:/bin"
  await run("bun", ["run", "--filter", "@scro/web", "build"], { env: { PATH: path, HOME: process.env["HOME"] ?? "" }, cwd: repoRoot, timeoutMs: 600_000 })
  const origin = `http://localhost:${options.port}`
  const database = join(options.workDir, "scro.db")
  const logPath = join(options.workDir, "gate.log")
  const log = openSync(logPath, "a")
  const server = startOwned("node", ["node_modules/srvx/bin/srvx.mjs", "--prod", "dist/server/server.js"], {
    cwd: webDir,
    env: {
      PATH: path,
      HOME: process.env["HOME"] ?? "",
      NODE_ENV: "production",
      HOST: "127.0.0.1",
      PORT: String(options.port),
      SCRO_GATE_ORIGIN: origin,
      SCRO_GATE_VAULT_URL: options.vaultOrigin,
      SCRO_GATE_DATABASE: database,
      SCRO_GATE_SEAM_SECRET: options.seamSecret,
      SCRO_GATE_PROXY_FETCH_URL: options.brokerFetchUrl,
      SCRO_GATE_PROXY_CREDENTIAL_ID: options.credentialId,
    },
    stdio: ["ignore", log, log],
  })
  closeSync(log)
  const stop = server.stop
  const baseUrl = `http://127.0.0.1:${options.port}`
  try {
    await waitFor("scro to answer", 30_000, async () => {
      const response = await fetch(`${baseUrl}/api/health`).catch(() => undefined)
      return response?.ok === true ? true : undefined
    })
    return { origin, baseUrl, stop }
  } catch (error) {
    await stop()
    throw new Error(`scro did not start; log in ${logPath}`, { cause: error })
  }
}
