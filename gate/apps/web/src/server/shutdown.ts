import { Effect } from "effect"
import type { ServerPlugin } from "srvx"
import { ApprovalSignals } from "./approvals/signals"
import { runtime } from "./runtime"

/** How long a stop may take: srvx's 5 s graceful close, then the runtime's release. */
const stopDeadlineMillis = 8_000

/**
 * Stops the server on SIGTERM and SIGINT. srvx (`--prod`) stops accepting
 * connections and closes the open ones, forcibly after 5 s. Held calls answer
 * at once, deny while their approval is pending. Once the last connection
 * closed, disposing the runtime closes SQLite and stops the schedules, and
 * nothing is left to keep the process alive. A stop that has not exited
 * within `stopDeadlineMillis` exits with 1 and names what was still open.
 */
export const stopOnSignal: ServerPlugin = (server) => {
  let stopping = false
  const stop = (signal: NodeJS.Signals) => {
    if (stopping) return
    stopping = true
    console.log(`scro: ${signal}, stopping`)
    setTimeout(() => {
      console.error(`scro: not stopped after ${stopDeadlineMillis} ms; open: ${process.getActiveResourcesInfo().join(", ")}`)
      process.exit(1)
    }, stopDeadlineMillis).unref()
    // Listen before srvx's own handler, which runs next, closes the listener.
    const http = server.node?.server
    const closed = new Promise<void>((resolve) => {
      if (http === undefined || !http.listening) resolve()
      else http.once("close", () => resolve())
    })
    runtime
      .runPromise(Effect.gen(function* () {
        yield* (yield* ApprovalSignals).endHolds
      }))
      .then(() => closed)
      .then(() => runtime.dispose())
      .catch((error: unknown) => {
        console.error("scro: stopping failed", error)
        process.exit(1)
      })
  }
  process.on("SIGTERM", stop)
  process.on("SIGINT", stop)
}
