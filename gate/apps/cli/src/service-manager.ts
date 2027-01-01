/**
 * Steps of `scro setup gateway` and `scro setup forwarder` that ask launchd or
 * systemd for a change and check what it left, so setup never reports a step
 * that did not happen; and how a service tells systemd that it listens.
 */
import { spawn } from "node:child_process"
import { Effect } from "effect"
import type { CommandResult } from "./gateway/setup"
import { UsageError } from "./operations"

type Run = (argv: ReadonlyArray<string>) => Effect.Effect<CommandResult>

/** What a command printed, for a message that says it failed. */
export const outputOf = (res: CommandResult): string => res.stderr.trim() || res.stdout.trim() || "no output"

/** Runs a command and fails with its output unless it exits 0. */
export const runOrFail = (run: Run, argv: ReadonlyArray<string>): Effect.Effect<void, UsageError> =>
  Effect.flatMap(run(argv), (res) =>
    res.code === 0 ? Effect.void : Effect.fail(new UsageError({ message: `${argv.join(" ")} failed (${res.code}): ${outputOf(res)}` })),
  )

/** Longer than launchd waits before it kills a job that does not end (`ExitTimeOut`). */
const launchdUnloadMillis = 25_000

/**
 * Whether `launchctl print <target>` confirmed the job is absent from launchd.
 * Arbitrary nonzero exit codes (such as `127` command-spawn errors or
 * permission/indeterminate failures) must not be treated as proof of unload.
 */
export const isLaunchdServiceAbsent = (res: CommandResult): boolean => {
  if (res.code === 0 || res.code === 126 || res.code === 127) return false
  if (res.code === 113) return true
  const combined = `${res.stderr}\n${res.stdout}`
  return /could not find service/i.test(combined)
}

/**
 * Boots a job out of launchd and waits until launchd explicitly confirms it is
 * no longer loaded, so its process has ended. What launchd lists tells, not the
 * exit code of `bootout`, which also fails on a job that is not loaded.
 */
export const unloadLaunchdJob = (run: Run, target: string, timeoutMillis = launchdUnloadMillis): Effect.Effect<void, UsageError> =>
  Effect.gen(function* () {
    const bootout = yield* run(["launchctl", "bootout", target])
    const deadline = Date.now() + timeoutMillis
    for (;;) {
      const listed = yield* run(["launchctl", "print", target])
      if (isLaunchdServiceAbsent(listed)) return
      if (listed.code !== 0) {
        return yield* new UsageError({
          message: `launchctl print ${target} could not confirm service is unloaded (exit ${listed.code}): ${outputOf(listed)} (bootout exited ${bootout.code}: ${outputOf(bootout)})`,
        })
      }
      if (Date.now() >= deadline) break
      yield* Effect.promise(() => new Promise<void>((r) => setTimeout(r, 150)))
    }
    return yield* new UsageError({ message: `launchctl bootout ${target} did not unload the service (${bootout.code}): ${outputOf(bootout)}` })
  })

/**
 * Enables and starts a systemd unit, in two commands: `systemctl enable --now`
 * exits 0 even when the start fails.
 */
export const startSystemdUnit = (run: Run, systemctl: ReadonlyArray<string>, unit: string): Effect.Effect<void, UsageError> =>
  Effect.andThen(runOrFail(run, [...systemctl, "enable", unit]), runOrFail(run, [...systemctl, "start", unit]))

/**
 * Disables and stops systemd units, in two commands: `systemctl disable --now`
 * exits 0 even when the stop fails. Both also fail on a unit whose file is
 * gone, so after a failed stop the units' states tell.
 */
export const stopSystemdUnits = (
  run: Run,
  systemctl: ReadonlyArray<string>,
  units: ReadonlyArray<string>,
): Effect.Effect<void, UsageError> =>
  Effect.gen(function* () {
    yield* run([...systemctl, "disable", ...units])
    const argv = [...systemctl, "stop", ...units]
    const stopped = yield* run(argv)
    if (stopped.code === 0) return
    const states = (yield* run([...systemctl, "is-active", ...units])).stdout.trim().split("\n")
    if (states.length === units.length && states.every((s) => s === "inactive" || s === "failed" || s === "unknown")) return
    return yield* new UsageError({ message: `${argv.join(" ")} failed (${stopped.code}): ${outputOf(stopped)}` })
  })

/**
 * Tells systemd that a `Type=notify` service listens: `systemctl start` ends
 * only then, so setup learns of a start that fails. Does nothing for a
 * service systemd did not start.
 */
export const notifySystemd = (service: "gateway" | "forwarder"): Effect.Effect<void> =>
  Effect.callback<void>((resume) => {
    const socket = process.env["NOTIFY_SOCKET"]
    if (process.platform !== "linux" || socket === undefined || socket === "") return resume(Effect.void)
    const settle = (failure?: string) => {
      if (failure !== undefined) console.error(`scro ${service}: could not tell systemd that it listens: systemd-notify ${failure}`)
      resume(Effect.void)
    }
    const child = spawn("systemd-notify", ["--ready"], {
      stdio: "ignore",
      timeout: 15_000,
      env: { PATH: "/usr/sbin:/usr/bin:/sbin:/bin", NOTIFY_SOCKET: socket },
    })
    child.once("error", (error) => settle(`failed: ${error.message}`))
    child.once("close", (code) => settle(code === 0 ? undefined : `exited ${code ?? "on a signal"}`))
  })
