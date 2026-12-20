import { spawnSync } from "node:child_process"
import { appendFileSync, closeSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { afterAll, assert, describe, it } from "@effect/vitest"
import { Effect, Exit } from "effect"
import { UsageError } from "./operations"
import { asLaunchdJob, emptiedLogOf, failedStartLine, failedStartOf, logShowsServing, logSize, readLogTail, serviceLogCapBytes, waitForStartLine } from "./service-log"

const dir = mkdtempSync(join(tmpdir(), "scro-service-log-"))
afterAll(() => rmSync(dir, { recursive: true, force: true }))

const launchd = { platform: "darwin", env: { SCRO_SOCKET_ACTIVATED: "1" } }

/** Runs `effect` with console.error captured. */
const capturingErrors = <A, E>(effect: Effect.Effect<A, E>) =>
  Effect.gen(function* () {
    const lines: Array<string> = []
    const original = console.error
    console.error = (...args: ReadonlyArray<unknown>) => {
      lines.push(args.map(String).join(" "))
    }
    const exit = yield* Effect.exit(effect).pipe(Effect.ensuring(Effect.sync(() => (console.error = original))))
    return { exit, lines }
  })

describe("asLaunchdJob", () => {
  it.effect("as a launchd job, a failed start writes one scro: line, waits, then exits 1", () =>
    Effect.gen(function* () {
      const exits: Array<number> = []
      const started = Date.now()
      const { exit, lines } = yield* capturingErrors(
        asLaunchdJob("gateway", Effect.fail(new UsageError({ message: "could not read the proxy CA at ~/.config/scro/ca.pem" })), {
          ...launchd,
          holdMillis: 100,
          exit: (code) => exits.push(code),
        }),
      )
      assert.isTrue(Exit.isFailure(exit))
      assert.deepStrictEqual(lines, ["scro: could not read the proxy CA at ~/.config/scro/ca.pem"])
      assert.deepStrictEqual(exits, [1])
      assert.isAtLeast(Date.now() - started, 90)
    }),
  )

  it.effect("elsewhere a failed start passes on, unprinted", () =>
    Effect.gen(function* () {
      for (const options of [{ platform: "darwin", env: {} }, { platform: "linux", env: { SCRO_SOCKET_ACTIVATED: "1" } }]) {
        const exits: Array<number> = []
        const { exit, lines } = yield* capturingErrors(
          asLaunchdJob("forwarder", Effect.fail(new UsageError({ message: "no token forwarder configuration" })), {
            ...options,
            holdMillis: 0,
            exit: (code) => exits.push(code),
          }),
        )
        assert.isTrue(Exit.isFailure(exit))
        assert.deepStrictEqual([lines, exits], [[], []])
      }
    }),
  )

  it("empties a log past its cap, at the job's start", () => {
    const log = join(dir, "capped.log")
    writeFileSync(log, `${"x".repeat(1023)}\n`.repeat(serviceLogCapBytes / 1024 + 1))
    const fd = openSync(log, "a")
    const module = fileURLToPath(new URL("service-log.ts", import.meta.url))
    const script = `import { Effect } from "effect"; import { asLaunchdJob } from ${JSON.stringify(module)}
await Effect.runPromise(asLaunchdJob("forwarder", Effect.sync(() => console.error("scro forwarder: listening")), { platform: "darwin", env: { SCRO_SOCKET_ACTIVATED: "1" } }))`
    const run = spawnSync("bun", ["-e", script], { cwd: fileURLToPath(new URL("..", import.meta.url)), stdio: ["ignore", "ignore", fd] })
    closeSync(fd)
    assert.strictEqual(run.status, 0)
    assert.strictEqual(
      readFileSync(log, "utf8"),
      `scro forwarder: emptied this log at ${serviceLogCapBytes} bytes\nscro forwarder: listening\n`,
    )
  })

  it("says that a service still listens after the minute's cap empties its log", () => {
    const log = join(dir, "serving.log")
    writeFileSync(log, `${"x".repeat(serviceLogCapBytes - 11)}\n`)
    const fd = openSync(log, "a")
    const module = fileURLToPath(new URL("service-log.ts", import.meta.url))
    const script = `import { Effect } from "effect"; import { asLaunchdJob, logListening } from ${JSON.stringify(module)}
await Effect.runPromise(asLaunchdJob("gateway", Effect.andThen(logListening("scro gateway: listening on localhost:1 for agent x"), Effect.sleep("500 millis")), { platform: "darwin", env: { SCRO_SOCKET_ACTIVATED: "1" }, capCheckMillis: 50 }))`
    const run = spawnSync("bun", ["-e", script], { cwd: fileURLToPath(new URL("..", import.meta.url)), stdio: ["ignore", "ignore", fd] })
    closeSync(fd)
    assert.strictEqual(run.status, 0)
    const text = readFileSync(log, "utf8")
    assert.strictEqual(text, `scro gateway: emptied this log at ${serviceLogCapBytes} bytes\nscro gateway: still listening\n`)
    assert.isTrue(logShowsServing(text))
  })

  it("keeps a failure the log's last line while the job waits, from a log just under its cap", () => {
    const module = fileURLToPath(new URL("service-log.ts", import.meta.url))
    const failing = (before: string) => `import { Effect } from "effect"; import { asLaunchdJob } from ${JSON.stringify(module)}
await Effect.runPromise(asLaunchdJob("gateway", Effect.suspend(() => { ${before}; return Effect.fail(new Error("refused to start: x")) }), { platform: "darwin", env: { SCRO_SOCKET_ACTIVATED: "1" }, holdMillis: 400, capCheckMillis: 50 }))`
    const run = (log: string, script: string) => {
      const fd = openSync(log, "a")
      const result = spawnSync("bun", ["-e", script], { cwd: fileURLToPath(new URL("..", import.meta.url)), stdio: ["ignore", "ignore", fd] })
      closeSync(fd)
      return result.status
    }
    const underCap = (log: string) => writeFileSync(log, `${"x".repeat(serviceLogCapBytes - 11)}\n`)

    // The failure's line takes the log past its cap; the minute's cap, here every 50 ms, does not empty it while the job waits.
    const crossing = join(dir, "crossing.log")
    underCap(crossing)
    assert.strictEqual(run(crossing, failing("")), 1)
    const crossed = readFileSync(crossing, "utf8")
    assert.isAbove(Buffer.byteLength(crossed), serviceLogCapBytes)
    assert.isTrue(crossed.endsWith("\nscro: refused to start: x\n"))

    // A log the job took past its cap is emptied before the failure's line, which stays last.
    const passed = join(dir, "passed.log")
    underCap(passed)
    assert.strictEqual(run(passed, failing('console.error("scro gateway: a line past the cap")')), 1)
    assert.strictEqual(readFileSync(passed, "utf8"), `scro gateway: emptied this log at ${serviceLogCapBytes} bytes\nscro: refused to start: x\n`)
  })
})

describe("the log's tail", () => {
  it("reads the last bytes from their first whole line, and finds a failed start only on the last line", async () => {
    const log = join(dir, "tail.log")
    writeFileSync(log, `${"scro forwarder: agent=a target=b:443 status=200\n".repeat(200)}scro: refused to start: the service manager handed over 0.0.0.0:0\n`)
    const tail = (await readLogTail(log, 256)) ?? ""
    assert.isAtMost(Buffer.byteLength(tail), 256)
    assert.isTrue(tail.startsWith("scro forwarder: agent=a"))
    assert.strictEqual(failedStartOf(tail), "scro: refused to start: the service manager handed over 0.0.0.0:0")
    assert.isUndefined(failedStartOf(`${tail}scro forwarder: listening on localhost:1\n`))
    assert.isUndefined(await readLogTail(join(dir, "missing.log")))
  })

  it("shows a service serving only when its last line is neither a failure nor the log's emptying", () => {
    const emptied = `scro gateway: emptied this log at ${serviceLogCapBytes} bytes`
    assert.strictEqual(emptiedLogOf(`${emptied}\n`), emptied)
    assert.isFalse(logShowsServing(`${emptied}\n`))
    assert.isFalse(logShowsServing("scro gateway: listening on localhost:1\nscro: refused to start: x\n"))
    assert.isTrue(logShowsServing(`${emptied}\nscro gateway: listening on localhost:1\n`))
    assert.isTrue(logShowsServing(""))
  })

  it("writes a failure as one line after scro:, once", () => {
    assert.strictEqual(failedStartLine(new Error("scro: refused to start: x")), "scro: refused to start: x")
    assert.strictEqual(failedStartLine(new Error("bad\n  CA")), "scro: bad CA")
  })
})

describe("waitForStartLine", () => {
  it.effect("reads only the lines after the offset, and from the start of a log the service emptied", () =>
    Effect.promise(async () => {
      const path = join(dir, "start.log")
      writeFileSync(path, "scro forwarder: listening on localhost:1\nscro: refused to start: old\n")
      const offset = await logSize(path)
      assert.deepStrictEqual(await waitForStartLine(path, offset, "forwarder", 150), { started: false })
      appendFileSync(path, "scro forwarder: agent=a target=t status=200 in=1 out=1\nscro forwarder: listening on localhost:1\n")
      assert.deepStrictEqual(await waitForStartLine(path, offset, "forwarder", 150), { started: true })
      writeFileSync(path, "scro: could not read the proxy CA at /x\n")
      assert.deepStrictEqual(await waitForStartLine(path, offset, "forwarder", 150), {
        started: false,
        failedStart: "scro: could not read the proxy CA at /x",
      })
      // A run that setup is about to stop may empty its log after the offset was read: that is no start of the next run.
      writeFileSync(path, `scro forwarder: emptied this log at ${serviceLogCapBytes} bytes\nscro forwarder: still listening\n`)
      assert.deepStrictEqual(await waitForStartLine(path, serviceLogCapBytes, "forwarder", 150), { started: false })
      writeFileSync(path, "scro forwarder: listening on localhost:1")
      assert.deepStrictEqual(await waitForStartLine(path, 0, "forwarder", 150), { started: false })
      setTimeout(() => appendFileSync(path, "\n"), 50)
      assert.deepStrictEqual(await waitForStartLine(path, 0, "forwarder", 2_000), { started: true })
      assert.strictEqual(await logSize(join(dir, "missing.log")), 0)
    }),
  )
})
