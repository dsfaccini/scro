/**
 * The log of `scro gateway` and `scro forwarder` under launchd, the file the
 * job's `StandardErrorPath` names: what a failed start writes to it, how setup
 * and `scro doctor` read it, and its size cap. Under systemd the journal
 * holds the same lines.
 */
import { fstatSync, ftruncateSync } from "node:fs"
import { open, stat } from "node:fs/promises"
import { Cause, Effect } from "effect"
import { socketActivatedEnv } from "./socket-activation"
import { escapeTerminal } from "./terminal"

/**
 * A service that fails writes one line that starts with this. A running
 * service writes only lines that start with `scro gateway:` or
 * `scro forwarder:`, so a log whose last line starts with it records that its
 * latest run failed.
 */
const failedStartPrefix = "scro: "

const failedStartHoldMillis = 60_000

/** The size past which a service empties its own log. */
export const serviceLogCapBytes = 4 * 1024 * 1024

const logCapCheckMillis = 60_000

/** The line a service writes when it empties its log. */
const emptiedLogLine = (service: "gateway" | "forwarder"): string => `scro ${service}: emptied this log at ${serviceLogCapBytes} bytes`

/** The one line a failed service writes: its error's message after `scro: `. */
export const failedStartLine = (error: unknown): string => {
  const message = escapeTerminal((error instanceof Error ? error.message : String(error)).replace(/\s*\n\s*/g, " "))
  return message.startsWith(failedStartPrefix) ? message : `${failedStartPrefix}${message}`
}

/** The last `maxBytes` of a log file, from its first whole line; `undefined` when the file cannot be read. */
export const readLogTail = async (path: string, maxBytes = 4096): Promise<string | undefined> => {
  const handle = await open(path, "r").catch(() => undefined)
  if (handle === undefined) return undefined
  try {
    const { size } = await handle.stat()
    const start = Math.max(0, size - maxBytes)
    const buffer = Buffer.alloc(size - start)
    await handle.read(buffer, 0, buffer.length, start)
    const text = buffer.toString("utf8")
    return start === 0 ? text : text.slice(text.indexOf("\n") + 1)
  } catch {
    return undefined
  } finally {
    await handle.close()
  }
}

/** The last line of a log's tail when it records that the service's latest run failed, else `undefined`. */
export const failedStartOf = (tail: string): string | undefined => {
  const last = tail.trimEnd().split("\n").at(-1)
  return last?.startsWith(failedStartPrefix) === true ? last : undefined
}

/**
 * The last line of a log's tail when it is the line of the service emptying its log, else `undefined`. Such a log
 * does not tell whether the service serves: its latest run has neither listened nor failed yet, since a run that
 * listens follows that line with `still listening` (`capLog`).
 */
export const emptiedLogOf = (tail: string): string | undefined => {
  const last = tail.trimEnd().split("\n").at(-1)
  return last === emptiedLogLine("gateway") || last === emptiedLogLine("forwarder") ? last : undefined
}

/** Whether a log's tail shows the service's latest run serving: it ends with neither a failed start nor the log's emptying. */
export const logShowsServing = (tail: string): boolean => failedStartOf(tail) === undefined && emptiedLogOf(tail) === undefined

/** A log's size in bytes; 0 when it cannot be read. */
export const logSize = async (path: string): Promise<number> => (await stat(path).catch(() => undefined))?.size ?? 0

/** The whole lines a log holds past `offset` bytes, or from its start when it is now shorter. */
const linesAfter = async (path: string, offset: number): Promise<ReadonlyArray<string>> => {
  const handle = await open(path, "r").catch(() => undefined)
  if (handle === undefined) return []
  try {
    const { size } = await handle.stat()
    const start = size < offset ? 0 : offset
    const buffer = Buffer.alloc(Math.min(size - start, 64 * 1024))
    await handle.read(buffer, 0, buffer.length, start)
    return buffer.toString("utf8").split("\n").slice(0, -1)
  } catch {
    return []
  } finally {
    await handle.close()
  }
}

/** How a start of a service under launchd ended, as its log tells; `failedStart` is the line of one that failed. */
export interface StartWait {
  readonly started: boolean
  readonly failedStart?: string
}

/**
 * Waits for the start of `scro <service>` that setup launched once the log
 * held `offset` bytes: its `listening` line, or the line of a start that
 * failed. Never asks the port: launchd answers there for a job that has not
 * taken its sockets, and after a refusal so does the process that held the
 * port.
 */
export const waitForStartLine = async (
  path: string,
  offset: number,
  service: "gateway" | "forwarder",
  timeoutMillis: number,
): Promise<StartWait> => {
  const deadline = Date.now() + timeoutMillis
  for (;;) {
    for (const line of await linesAfter(path, offset)) {
      if (line.startsWith(`scro ${service}: listening `)) return { started: true }
      if (line.startsWith(failedStartPrefix)) return { started: false, failedStart: line }
    }
    if (Date.now() >= deadline) return { started: false }
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
}

/** Whether this process's service listens (`logListening`). */
let listening = false

/** Writes the line that says the service listens, which `waitForStartLine` waits for. */
export const logListening = (line: string): Effect.Effect<void> =>
  Effect.sync(() => {
    listening = true
    console.error(line)
  })

/**
 * Empties the log once it passes `serviceLogCapBytes`, and says so in its first
 * line. When the service listens, a second line says it still does: never
 * its `listening` line again, which setup would take for the start of the run
 * it waits for. launchd opens `StandardErrorPath` for appending, so the next
 * line lands after them. Does nothing when fd 2 is not a regular file.
 */
const capLog = (service: "gateway" | "forwarder"): void => {
  try {
    const info = fstatSync(2)
    if (!info.isFile() || info.size <= serviceLogCapBytes) return
    ftruncateSync(2, 0)
    console.error(emptiedLogLine(service))
    if (listening) console.error(`scro ${service}: still listening`)
  } catch {
    // fd 2 cannot be truncated: leave it.
  }
}

export interface LaunchdJobOptions {
  readonly platform?: string
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly holdMillis?: number
  readonly capCheckMillis?: number
  readonly exit?: (code: number) => void
}

/**
 * Runs a service as the launchd job setup installed (macOS with
 * `SCRO_SOCKET_ACTIVATED=1`), and runs it as it is elsewhere. As a launchd job
 * it caps its log, at its start and each minute. When it fails, at its start
 * or later, it stops the minute's cap, caps the log once more, writes
 * `failedStartLine`, waits a minute, then exits 1: launchd starts the job
 * again a second after it exits, while a lasting cause, such as another
 * process on the port or an unreadable proxy CA, does not heal within a
 * second. So the failure stays the log's last line while the job waits.
 */
export const asLaunchdJob = <A, E, R>(
  service: "gateway" | "forwarder",
  self: Effect.Effect<A, E, R>,
  options: LaunchdJobOptions = {},
): Effect.Effect<A, E, R> =>
  Effect.suspend(() => {
    const env = options.env ?? process.env
    if ((options.platform ?? process.platform) !== "darwin" || env[socketActivatedEnv] !== "1") return self
    capLog(service)
    const capTimer = setInterval(() => capLog(service), options.capCheckMillis ?? logCapCheckMillis)
    capTimer.unref()
    return self.pipe(
      Effect.tapCause((cause) =>
        Cause.hasInterruptsOnly(cause)
          ? Effect.void
          : Effect.promise(async () => {
              clearInterval(capTimer)
              listening = false
              capLog(service)
              console.error(failedStartLine(Cause.squash(cause)))
              await new Promise((resolve) => setTimeout(resolve, options.holdMillis ?? failedStartHoldMillis))
              ;(options.exit ?? process.exit)(1)
            }),
      ),
      Effect.ensuring(Effect.sync(() => clearInterval(capTimer))),
    )
  })
