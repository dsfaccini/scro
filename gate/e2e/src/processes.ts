import { spawn } from "node:child_process"
import { createServer } from "node:net"

export interface RunResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

export interface RunOptions {
  readonly env: Readonly<Record<string, string>>
  readonly cwd?: string
  readonly timeoutMs?: number
  /** Accept a non-zero exit instead of failing. */
  readonly allowFailure?: boolean
  /** Kills the command when it aborts; the run then fails. */
  readonly signal?: AbortSignal
  /** Written to stdin before closing it, when given. */
  readonly stdin?: string
}

/** Runs a command to completion and returns its output. Fails on a non-zero exit unless allowed. */
export const run = (command: string, args: ReadonlyArray<string>, options: RunOptions): Promise<RunResult> =>
  new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      env: options.env,
      cwd: options.cwd,
      stdio: [options.stdin === undefined ? "ignore" : "pipe", "pipe", "pipe"],
      timeout: options.timeoutMs ?? 120_000,
      killSignal: "SIGKILL",
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    })
    if (options.stdin !== undefined) {
      child.stdin?.end(options.stdin)
    }
    const out: Array<Buffer> = []
    const err: Array<Buffer> = []
    child.stdout?.on("data", (chunk: Buffer) => out.push(chunk))
    child.stderr?.on("data", (chunk: Buffer) => err.push(chunk))
    child.on("error", reject)
    child.on("close", (code, signal) => {
      const result = { code, stdout: Buffer.concat(out).toString(), stderr: Buffer.concat(err).toString() }
      if (code === 0 || options.allowFailure === true) resolve(result)
      else reject(new Error(`${command} ${args.join(" ")} exited with ${code ?? signal}\n${result.stdout}${result.stderr}`))
    })
  })

/** Polls `check` every 100 ms until it returns a value. */
export const waitFor = async <A>(what: string, timeoutMs: number, check: () => A | undefined | Promise<A | undefined>) => {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    const value = await check()
    if (value !== undefined) return value
    if (Date.now() > deadline) throw new Error(`timed out after ${timeoutMs} ms waiting for ${what}`)
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
}

/** A loopback port nothing listens on right now. */
export const freePort = (): Promise<number> =>
  new Promise((resolve, reject) => {
    const server = createServer()
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => {
      const address = server.address()
      const port = typeof address === "object" && address !== null ? address.port : 0
      server.close(() => (port > 0 ? resolve(port) : reject(new Error("no port"))))
    })
  })
