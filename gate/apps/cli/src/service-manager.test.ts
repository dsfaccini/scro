import { assert, describe, it } from "@effect/vitest"
import { Effect, Exit } from "effect"
import type { CommandResult } from "./gateway/setup"
import { startSystemdUnit, stopSystemdUnits, unloadLaunchdJob } from "./service-manager"

const result = (code: number, stdout = "", stderr = ""): CommandResult => ({ code, stdout, stderr })

describe("unloadLaunchdJob", () => {
  /** A launchd that still lists the job `listedTimes` times after a `bootout` that ends with `bootout`. */
  const launchd = (bootout: CommandResult, listedTimes: number) => {
    let left = listedTimes
    return (argv: ReadonlyArray<string>) =>
      Effect.sync(() => {
        if (argv[1] === "bootout") return bootout
        left -= 1
        return left >= 0 ? result(0, "state = running\n") : result(113, "", "Could not find service")
      })
  }

  it.effect("waits until launchd no longer lists the job, whatever bootout answered", () =>
    Effect.gen(function* () {
      yield* unloadLaunchdJob(launchd(result(36, "", "Boot-out failed: 36: Operation now in progress"), 2), "system/x")
      yield* unloadLaunchdJob(launchd(result(3, "", "Boot-out failed: 3: No such process"), 0), "system/x")
    }),
  )

  it.effect("fails with bootout's output when the job stays", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(unloadLaunchdJob(launchd(result(5, "", "Boot-out failed: 5: Input/output error\n"), Infinity), "system/x", 200))
      assert.strictEqual(error.message, "launchctl bootout system/x did not unload the service (5): Boot-out failed: 5: Input/output error")
    }),
  )

  it.effect("refuses indeterminate nonzero launchctl print exit codes (such as 127 or permission errors) as proof of unload", () =>
    Effect.gen(function* () {
      for (const badPrint of [
        result(127, "", "launchctl: command not found"),
        result(126, "", "launchctl: permission denied"),
        result(1, "", "Operation not permitted"),
        result(1, "", ""),
      ]) {
        const err = yield* Effect.flip(
          unloadLaunchdJob(
            (argv) => Effect.succeed(argv[1] === "bootout" ? result(127, "", "launchctl: command not found") : badPrint),
            "system/x",
            200,
          ),
        )
        assert.include(err.message, `could not confirm service is unloaded (exit ${badPrint.code})`)
      }

      // Explicit "Could not find service" diagnostic on nonzero non-spawn exit code confirms absence.
      yield* unloadLaunchdJob(
        (argv) =>
          Effect.succeed(
            argv[1] === "bootout"
              ? result(3, "", "Boot-out failed: 3: No such process")
              : result(3, "", 'Could not find service "x" in domain for system'),
          ),
        "system/x",
      )
    }),
  )
})

describe("startSystemdUnit", () => {
  it.effect("fails when the unit does not start, and asks for no --now, whose exit code hides that", () =>
    Effect.gen(function* () {
      const calls: Array<string> = []
      const error = yield* Effect.flip(
        startSystemdUnit(
          (argv) => {
            calls.push(argv.join(" "))
            return Effect.succeed(argv.includes("start") ? result(1, "", "Job for x.service failed.\n") : result(0))
          },
          ["systemctl", "--user"],
          "x.service",
        ),
      )
      assert.strictEqual(error.message, "systemctl --user start x.service failed (1): Job for x.service failed.")
      assert.deepStrictEqual(calls, ["systemctl --user enable x.service", "systemctl --user start x.service"])
    }),
  )
})

describe("stopSystemdUnits", () => {
  const stop = (stopped: CommandResult, isActive: CommandResult, disabled = result(0)) =>
    Effect.exit(
      stopSystemdUnits(
        (argv) => Effect.succeed(argv.includes("is-active") ? isActive : argv.includes("stop") ? stopped : disabled),
        ["systemctl", "--user"],
        ["x.socket", "x.service"],
      ),
    )
  const noUnitFile = result(5, "", "Failed to stop x.socket: Unit x.socket not loaded.")

  it.effect("passes when systemctl stops the units, and when it finds none to stop", () =>
    Effect.gen(function* () {
      assert.isTrue(Exit.isSuccess(yield* stop(result(0), result(4, "inactive\ninactive\n"), result(1, "", "Unit x.socket does not exist"))))
      assert.isTrue(Exit.isSuccess(yield* stop(noUnitFile, result(4, "inactive\ninactive\n"))))
    }),
  )

  it.effect("fails while a unit runs, or when systemd does not say", () =>
    Effect.gen(function* () {
      assert.isTrue(Exit.isFailure(yield* stop(noUnitFile, result(0, "inactive\nactive\n"))))
      assert.isTrue(Exit.isFailure(yield* stop(noUnitFile, result(3, "inactive\ndeactivating\n"))))
      assert.isTrue(Exit.isFailure(yield* stop(noUnitFile, result(1, "", "Failed to connect to user scope bus"))))
    }),
  )
})
