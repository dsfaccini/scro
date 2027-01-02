import { chmod, lstat, mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Cause, Deferred, Effect, Exit, Fiber } from "effect"
import { afterEach, describe, expect, it } from "vitest"
import type { ForwarderEndpoint, MintedSession } from "../forwarder/session-client"
import {
  acquireForwarderLease,
  acquireHostUdsBridge,
  acquireSandboxSkillDir,
  acquireSandboxTempDir,
  acquireSessionSsh,
  type SandboxTempDirs,
} from "../run"
import { type HostUdsToTcpBridge, startHostUdsToTcpBridge } from "./linux-bridge"

const tempDirs: Array<string> = []

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()
    if (dir !== undefined) await rm(dir, { recursive: true, force: true })
  }
})

const testEndpoint: ForwarderEndpoint = {
  host: "127.0.0.1",
  port: 49_050,
  agentId: "box1",
  secret: "scrofw_root",
  isSession: false,
}

describe("the SSH agent of a whole-agent session", () => {
  const proxyUrl = "http://box1:scrofw_s_ssh@localhost:49101"
  const setUpHome = async () => {
    const home = await mkdtemp(join("/tmp", "scro-life-ssh-"))
    tempDirs.push(home)
    await mkdir(join(home, ".config", "scro"), { recursive: true })
    return home
  }

  it("serves from the sandbox's folder, and leaves no socket there once interrupted", async () => {
    const home = await setUpHome()
    await writeFile(join(home, ".config", "scro", "ssh_config"), "")
    const folder = join(home, "sandbox")
    await mkdir(folder, { mode: 0o700 })
    await Effect.runPromise(
      Effect.gen(function* () {
        const started = yield* Deferred.make<void>()
        const fiber = yield* Effect.scoped(
          Effect.gen(function* () {
            expect((yield* acquireSessionSsh(home, proxyUrl, folder))?.directory).toBe(folder)
            expect((yield* Effect.promise(() => lstat(join(folder, "agent.sock")))).isSocket()).toBe(true)
            yield* Deferred.succeed(started, undefined)
            yield* Effect.never
          }),
        ).pipe(Effect.forkChild)
        yield* Deferred.await(started)
        yield* Fiber.interrupt(fiber)
      }),
    )
    expect(await readdir(folder)).toEqual([])
  })

  it("starts none without scro setup ssh, and says when it cannot start one", async () => {
    const home = await setUpHome()
    expect(await Effect.runPromise(Effect.scoped(acquireSessionSsh(home, proxyUrl)))).toBeUndefined()
    await writeFile(join(home, ".config", "scro", "ssh_config"), "")
    const failed = await Effect.runPromise(Effect.flip(Effect.scoped(acquireSessionSsh(home, proxyUrl, join(home, ".config", "scro", "ssh_config")))))
    expect(failed.message).toContain("could not start the session's SSH agent")
  })
})

describe("whole-agent Effect.acquireRelease interruption safety", () => {
  it("revokes the forwarder lease when interrupted mid-mint", async () => {
    const revokedSecrets: Array<string> = []
    let postAcquireReached = false
    const minted: MintedSession = {
      secret: "scrofw_s_interrupt_test",
      proxy_url: "http://box1:scrofw_s_interrupt_test@localhost:49101",
      session: {
        agent_id: "box1",
        group_id: "grp-1",
        instance_suffix: "s1",
        expires_at: Math.floor(Date.now() / 1000) + 60,
        created_at: Math.floor(Date.now() / 1000),
      },
    }

    const exit = await Effect.runPromise(
      Effect.gen(function* () {
        const started = yield* Deferred.make<void>()
        const allowFinish = yield* Deferred.make<void>()
        const fiber = yield* Effect.scoped(
          Effect.gen(function* () {
            yield* acquireForwarderLease(
              testEndpoint,
              { mode: "init", lease: true },
              {
                mint: async () => {
                  await Effect.runPromise(Deferred.succeed(started, undefined))
                  await Effect.runPromise(Deferred.await(allowFinish))
                  return minted
                },
                end: async (ep) => {
                  revokedSecrets.push(ep.secret)
                  return 1
                },
              },
            )
            postAcquireReached = true
            yield* Effect.never
          }),
        ).pipe(Effect.forkChild)

        yield* Deferred.await(started)
        const interruptFiber = yield* Fiber.interrupt(fiber).pipe(Effect.forkChild)
        yield* Effect.yieldNow
        yield* Deferred.succeed(allowFinish, undefined)
        yield* Fiber.join(interruptFiber)
        return yield* Fiber.await(fiber)
      }),
    )

    expect(Exit.isFailure(exit) && Cause.hasInterruptsOnly(exit.cause)).toBe(true)
    expect(postAcquireReached).toBe(false)
    expect(revokedSecrets).toEqual(["scrofw_s_interrupt_test"])
  })

  it("removes sandboxTempDir when interrupted mid-creation", async () => {
    const rawDir = await mkdtemp(join(tmpdir(), "scro-life-tmp-"))
    await chmod(rawDir, 0o700)
    tempDirs.push(rawDir)
    let removedDir: string | undefined
    let postAcquireReached = false

    const exit = await Effect.runPromise(
      Effect.gen(function* () {
        const started = yield* Deferred.make<void>()
        const allowFinish = yield* Deferred.make<void>()
        const fiber = yield* Effect.scoped(
          Effect.gen(function* () {
            yield* acquireSandboxTempDir({
              create: async (): Promise<SandboxTempDirs> => {
                await Effect.runPromise(Deferred.succeed(started, undefined))
                await Effect.runPromise(Deferred.await(allowFinish))
                return {
                  sandboxTempDir: rawDir,
                  sandboxHome: join(rawDir, "home"),
                  sandboxTmpDir: join(rawDir, "tmp"),
                  xcrunCachePath: join(rawDir, "tmp", "xcrun-cache"),
                }
              },
              remove: async (dir) => {
                removedDir = dir
                await rm(dir, { recursive: true, force: true })
              },
            })
            postAcquireReached = true
            yield* Effect.never
          }),
        ).pipe(Effect.forkChild)

        yield* Deferred.await(started)
        const interruptFiber = yield* Fiber.interrupt(fiber).pipe(Effect.forkChild)
        yield* Effect.yieldNow
        yield* Deferred.succeed(allowFinish, undefined)
        yield* Fiber.join(interruptFiber)
        return yield* Fiber.await(fiber)
      }),
    )

    expect(Exit.isFailure(exit) && Cause.hasInterruptsOnly(exit.cause)).toBe(true)
    expect(postAcquireReached).toBe(false)
    expect(removedDir).toBe(rawDir)
    await expect(lstat(rawDir)).rejects.toThrow()
  })

  it("removes sandboxSkillDir when interrupted mid-creation", async () => {
    const rawDir = await mkdtemp(join(tmpdir(), "scro-life-skill-"))
    await chmod(rawDir, 0o700)
    tempDirs.push(rawDir)
    let removedDir: string | undefined
    let postAcquireReached = false

    const exit = await Effect.runPromise(
      Effect.gen(function* () {
        const started = yield* Deferred.make<void>()
        const allowFinish = yield* Deferred.make<void>()
        const fiber = yield* Effect.scoped(
          Effect.gen(function* () {
            yield* acquireSandboxSkillDir({
              create: async () => {
                await Effect.runPromise(Deferred.succeed(started, undefined))
                await Effect.runPromise(Deferred.await(allowFinish))
                return rawDir
              },
              remove: async (dir) => {
                removedDir = dir
                await rm(dir, { recursive: true, force: true })
              },
            })
            postAcquireReached = true
            yield* Effect.never
          }),
        ).pipe(Effect.forkChild)

        yield* Deferred.await(started)
        const interruptFiber = yield* Fiber.interrupt(fiber).pipe(Effect.forkChild)
        yield* Effect.yieldNow
        yield* Deferred.succeed(allowFinish, undefined)
        yield* Fiber.join(interruptFiber)
        return yield* Fiber.await(fiber)
      }),
    )

    expect(Exit.isFailure(exit) && Cause.hasInterruptsOnly(exit.cause)).toBe(true)
    expect(postAcquireReached).toBe(false)
    expect(removedDir).toBe(rawDir)
    await expect(lstat(rawDir)).rejects.toThrow()
  })

  it("closes the host UDS bridge and deletes its socket dir when interrupted mid-start", async () => {
    let socketDir = ""
    let socketPath = ""
    let postAcquireReached = false

    const exit = await Effect.runPromise(
      Effect.gen(function* () {
        const started = yield* Deferred.make<void>()
        const allowFinish = yield* Deferred.make<void>()
        const fiber = yield* Effect.scoped(
          Effect.gen(function* () {
            yield* acquireHostUdsBridge("127.0.0.1", 49_050, {
              start: async (host, port): Promise<HostUdsToTcpBridge> => {
                const bridge = await startHostUdsToTcpBridge(host, port)
                socketDir = bridge.socketDir
                socketPath = bridge.socketPath
                await Effect.runPromise(Deferred.succeed(started, undefined))
                await Effect.runPromise(Deferred.await(allowFinish))
                return bridge
              },
            })
            postAcquireReached = true
            yield* Effect.never
          }),
        ).pipe(Effect.forkChild)

        yield* Deferred.await(started)
        const info = yield* Effect.promise(() => lstat(socketPath))
        expect(info.isSocket()).toBe(true)
        const interruptFiber = yield* Fiber.interrupt(fiber).pipe(Effect.forkChild)
        yield* Effect.yieldNow
        yield* Deferred.succeed(allowFinish, undefined)
        yield* Fiber.join(interruptFiber)
        return yield* Fiber.await(fiber)
      }),
    )

    expect(Exit.isFailure(exit) && Cause.hasInterruptsOnly(exit.cause)).toBe(true)
    expect(postAcquireReached).toBe(false)
    expect(socketPath).not.toBe("")
    await expect(lstat(socketPath)).rejects.toThrow()
    await expect(lstat(socketDir)).rejects.toThrow()
  })
})
