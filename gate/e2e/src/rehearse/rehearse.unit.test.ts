/**
 * Fast unit tests for the autonomous rehearsal runtime (runs under `bun run check`).
 * Verifies Tier 1 preflight sentinel rejection, env allowlist, host credential
 * isolation, Tier 2 `--reuse-build` rejection, secret redaction, seeded RNG,
 * and CLI flag parsing without starting browsers or Go builds.
 */
import { EventEmitter } from "node:events"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { localMacVitestDefaults } from "../../../vitest.workers.mjs"
import {
  createPostActionCredentialWaiter,
  navigateAndWaitForResponse,
  type RehearsalPageLike,
  type RehearsalRequestLike,
  type RehearsalResponseLike,
} from "./browser"
import { parseCliArgs } from "./cli"
import { approvalIdIn } from "./helpers"
import { buildCleanChildEnv, detectIsolationTier, runPreflight, verifyPreflightSentinel } from "./preflight"
import { SecretRedactor } from "./redact"
import { parseRemoteSmokeArgs } from "./remote-github-smoke"
import { SeededRng } from "./types"

describe("approvalIdIn", () => {
  it("reads the whole approval id, one that ends in - included", () => {
    expect(approvalIdIn("(approval apr_AAAAAAAAAAAAAAA-); run scro approval wait apr_AAAAAAAAAAAAAAA-, then")).toBe("apr_AAAAAAAAAAAAAAA-")
    expect(approvalIdIn("(approval apr_AAAAAAAAAAAAAAAA)")).toBe("apr_AAAAAAAAAAAAAAAA")
    expect(approvalIdIn("no approval")).toBeUndefined()
  })
})

describe("rehearse preflight and isolation", () => {
  it("passes the built-in sentinel self-test (rejects sentinel env and credential file)", () => {
    const result = verifyPreflightSentinel()
    expect(result.ok, result.detail).toBe(true)
  })

  it("rejects disallowed credential and proxy env variables in buildCleanChildEnv", () => {
    expect(() => buildCleanChildEnv({ PATH: "/usr/bin:/bin", GH_TOKEN: "ghp_secret123456" })).toThrow(/disallowed/)
    expect(() => buildCleanChildEnv({ PATH: "/usr/bin:/bin", HTTPS_PROXY: "http://127.0.0.1:8080" })).toThrow(/disallowed/)
    expect(() => buildCleanChildEnv({ PATH: "/usr/bin:/bin", FLY_API_TOKEN: "fm2_secret" })).toThrow(/disallowed/)
    expect(() => buildCleanChildEnv({ PATH: "/usr/bin:/bin", CLOUDFLARE_API_TOKEN: "cf_secret" })).toThrow(/disallowed/)
  })

  it("rejects host HOME, pre-existing credential dirs, and --reuse-build in Tier 2", () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-rehearse-unit-"))
    try {
      const home = join(dir, "child-home")
      mkdirSync(join(home, ".wrangler"), { recursive: true, mode: 0o700 })
      writeFileSync(join(home, ".wrangler", "config.toml"), "token = 'x'\n", { mode: 0o600 })

      const badCreds = runPreflight({
        tier: "local-rehearsal",
        workspaceDir: dir,
        childHome: home,
        childEnv: { PATH: "/usr/bin:/bin", HOME: home },
        reuseBuild: false,
      })
      expect(badCreds.passed).toBe(false)
      expect(badCreds.checks.find((c) => c.name === "child-home-no-host-credentials")?.ok).toBe(false)

      const cleanHome = join(dir, "clean-home")
      mkdirSync(cleanHome, { mode: 0o700 })
      const badHostHome = runPreflight({
        tier: "local-rehearsal",
        workspaceDir: dir,
        childHome: "/tmp/outside-workspace",
        childEnv: { PATH: "/usr/bin:/bin", HOME: "/tmp/outside-workspace" },
        reuseBuild: false,
      })
      expect(badHostHome.passed).toBe(false)
      expect(badHostHome.checks.find((c) => c.name === "child-home-isolated")?.ok).toBe(false)

      const badTier2Reuse = runPreflight({
        tier: "offline-qualification",
        workspaceDir: dir,
        childHome: cleanHome,
        childEnv: { PATH: "/usr/bin:/bin", HOME: cleanHome },
        reuseBuild: true,
      })
      expect(badTier2Reuse.passed).toBe(false)
      expect(badTier2Reuse.checks.find((c) => c.name === "tier-build-reuse-policy")?.ok).toBe(false)

      const clean = runPreflight({
        tier: "local-rehearsal",
        workspaceDir: dir,
        childHome: cleanHome,
        childEnv: { PATH: "/usr/bin:/bin", HOME: cleanHome },
        reuseBuild: true,
      })
      expect(clean.passed).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("defaults to local-rehearsal tier and recognizes offline-qualification", () => {
    expect(detectIsolationTier({})).toBe("local-rehearsal")
    expect(detectIsolationTier({ SCRO_REHEARSE_TIER: "offline-qualification" })).toBe("offline-qualification")
  })
})

describe("rehearse secret redaction, seeded RNG, and CLI parsing", () => {
  it("scrubs registered secrets and credential patterns", () => {
    const redactor = new SecretRedactor()
    const fakeToken = "tok_super_secret_1234567890"
    redactor.add(fakeToken)
    const raw = [
      `Authorization: Bearer ${fakeToken}`,
      `Cookie: scro_sess=abcdef123456`,
      `proxy=https://agent:scro_abcdef1234567890@127.0.0.1:8080`,
      `{"setup_code":"ABCDEFGHIJKLMNOPQRSTUVWXYZ"}`,
    ].join("\n")
    const scrubbed = redactor.scrub(raw)
    expect(scrubbed).not.toContain(fakeToken)
    expect(scrubbed).not.toContain("scro_sess=abcdef123456")
    expect(scrubbed).not.toContain("scro_abcdef1234567890")
    expect(scrubbed).not.toContain("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    expect(redactor.containsRawSecret(scrubbed)).toBe(false)
  })

  it("produces deterministic outputs for the same seed", () => {
    const a = new SeededRng(17)
    const b = new SeededRng(17)
    expect(a.hex(12)).toBe(b.hex(12))
    expect(a.slug(8)).toBe(b.slug(8))
  })

  it("parses supported CLI flags and rejects unknown flags or live mode", () => {
    expect(parseCliArgs(["--list"])).toEqual({
      list: true,
      scenario: undefined,
      seed: 17,
      reuseBuild: false,
      keep: false,
      realTime: false,
    })
    expect(parseCliArgs(["fly-first-sign", "--seed", "42", "--reuse-build", "--keep", "--real-time"])).toEqual({
      list: false,
      scenario: "fly-first-sign",
      seed: 42,
      reuseBuild: true,
      keep: true,
      realTime: true,
    })
    expect(() => parseCliArgs(["fly-first-sign", "--live"])).toThrow(/unknown flag/)
    expect(() => parseCliArgs(["fly-first-sign", "--seed", "abc"])).toThrow(/--seed/)
  })

  it("parses remote-github-smoke flags and enforces https:// origins", () => {
    const parsed = parseRemoteSmokeArgs([
      "--gate-origin",
      "https://gate.example.test/",
      "--vault-origin",
      "https://vault.example.test",
      "--scratch-repo",
      "example-org/scratch",
      "--run-id",
      "abc123",
      "--proxy-port",
      "8080",
      "--client-container",
      "smoke-client-1",
    ])
    expect(parsed.gateOrigin).toBe("https://gate.example.test")
    expect(parsed.vaultOrigin).toBe("https://vault.example.test")
    expect(parsed.proxyHost).toBe("vault.example.test")
    expect(parsed.proxyPort).toBe(8080)
    expect(parsed.agentId).toBe("rc-smoke-abc123")
    expect(parsed.clientContainer).toBe("smoke-client-1")
    expect(parsed.forceQuic).toBe(true)

    expect(() =>
      parseRemoteSmokeArgs([
        "--gate-origin",
        "http://gate.example.test",
        "--vault-origin",
        "https://vault.example.test",
        "--scratch-repo",
        "example-org/scratch",
      ]),
    ).toThrow(/https:\/\//)
    expect(() =>
      parseRemoteSmokeArgs([
        "--gate-origin",
        "https://gate.example.test",
        "--vault-origin",
        "https://vault.example.test",
        "--scratch-repo",
        "not-a-repo",
      ]),
    ).toThrow(/owner\/repo/)
  })
})

class FakePage implements RehearsalPageLike {
  private readonly emitter = new EventEmitter()
  private readonly frame = {}
  gotoImpl: () => Promise<void> = async () => undefined

  on(event: "request", listener: (req: RehearsalRequestLike) => void): void
  on(event: "response", listener: (res: RehearsalResponseLike) => void): void
  on(event: "framenavigated", listener: (frame: unknown) => void): void
  on(
    event: "request" | "response" | "framenavigated",
    listener:
      | ((req: RehearsalRequestLike) => void)
      | ((res: RehearsalResponseLike) => void)
      | ((frame: unknown) => void),
  ): void {
    this.emitter.on(event, listener)
  }

  off(event: "request", listener: (req: RehearsalRequestLike) => void): void
  off(event: "response", listener: (res: RehearsalResponseLike) => void): void
  off(event: "framenavigated", listener: (frame: unknown) => void): void
  off(
    event: "request" | "response" | "framenavigated",
    listener:
      | ((req: RehearsalRequestLike) => void)
      | ((res: RehearsalResponseLike) => void)
      | ((frame: unknown) => void),
  ): void {
    this.emitter.off(event, listener)
  }

  listenerCount(event: string): number {
    return this.emitter.listenerCount(event)
  }

  mainFrame(): unknown {
    return this.frame
  }

  async goto(_url: string): Promise<void> {
    await this.gotoImpl()
  }

  emitRequest(method: string, url: string): RehearsalRequestLike {
    const req: RehearsalRequestLike = { method: () => method, url: () => url }
    this.emitter.emit("request", req)
    return req
  }

  emitResponse(req: RehearsalRequestLike, status: number, body: string): RehearsalResponseLike {
    const res: RehearsalResponseLike = {
      url: () => req.url(),
      request: () => req,
      status: () => status,
      ok: () => status >= 200 && status < 300,
      text: async () => body,
    }
    this.emitter.emit("response", res)
    return res
  }

  emitFrameNavigated(frame: unknown = this.frame): void {
    this.emitter.emit("framenavigated", frame)
  }
}

describe("rehearse remote-https response waiters", () => {
  const vaultOrigin = "https://vault.example.test"
  const gateOrigin = "https://gate.example.test"

  it("ignores stale pre-store and in-flight /v1/credentials responses and resolves with the post-store list", async () => {
    const page = new FakePage()
    const waiter = createPostActionCredentialWaiter({
      page,
      vaultOrigin,
      credentialId: "github-new",
      timeoutMs: 250,
    })
    try {
      // Pre-store response finishes before POST /v1/actions.
      const preReq = page.emitRequest("GET", `${vaultOrigin}/v1/credentials`)
      page.emitResponse(preReq, 200, JSON.stringify({ credentials: [] }))

      // Another pre-store GET started before POST /v1/actions stays in flight.
      const inFlightPreReq = page.emitRequest("GET", `${vaultOrigin}/v1/credentials`)

      // POST /v1/actions succeeds.
      const actionReq = page.emitRequest("POST", `${vaultOrigin}/v1/actions`)
      page.emitResponse(actionReq, 200, JSON.stringify({ ok: true }))

      // Stale in-flight pre-store response returns [] after POST /v1/actions.
      page.emitResponse(inFlightPreReq, 200, JSON.stringify({ credentials: [] }))

      // Overlapping post-action refresh returns [] before the stored list arrives.
      const overlapPostReq = page.emitRequest("GET", `${vaultOrigin}/v1/credentials`)
      page.emitResponse(overlapPostReq, 200, JSON.stringify({ credentials: [] }))

      const waitPromise = waiter.wait()

      // Final post-store refresh returns the stored credential.
      const postReq = page.emitRequest("GET", `${vaultOrigin}/v1/credentials`)
      page.emitResponse(
        postReq,
        200,
        JSON.stringify({
          credentials: [{ id: "github-new", gate: "github", placeholder: "scro-github-new" }],
        }),
      )

      const list = await waitPromise
      expect(list?.credentials).toEqual([{ id: "github-new", gate: "github", placeholder: "scro-github-new" }])
      expect(page.listenerCount("request")).toBe(0)
      expect(page.listenerCount("response")).toBe(0)
    } finally {
      waiter.dispose()
    }
  })

  it("returns a post-store list missing the id on timeout, and undefined when only stale responses arrived", async () => {
    const missingPage = new FakePage()
    const missingWaiter = createPostActionCredentialWaiter({
      page: missingPage,
      vaultOrigin,
      credentialId: "github-missing",
      timeoutMs: 30,
    })
    try {
      const actionReq = missingPage.emitRequest("POST", `${vaultOrigin}/v1/actions`)
      missingPage.emitResponse(actionReq, 200, "{}")
      const postReq = missingPage.emitRequest("GET", `${vaultOrigin}/v1/credentials`)
      missingPage.emitResponse(postReq, 200, JSON.stringify({ credentials: [] }))
      const result = await missingWaiter.wait()
      expect(result).toEqual({ credentials: [] })
    } finally {
      missingWaiter.dispose()
    }

    const staleOnlyPage = new FakePage()
    const staleOnlyWaiter = createPostActionCredentialWaiter({
      page: staleOnlyPage,
      vaultOrigin,
      credentialId: "github-new",
      timeoutMs: 30,
    })
    try {
      const preReq = staleOnlyPage.emitRequest("GET", `${vaultOrigin}/v1/credentials`)
      staleOnlyPage.emitResponse(preReq, 200, JSON.stringify({ credentials: [] }))
      const actionReq = staleOnlyPage.emitRequest("POST", `${vaultOrigin}/v1/actions`)
      staleOnlyPage.emitResponse(actionReq, 200, "{}")
      const result = await staleOnlyWaiter.wait()
      expect(result).toBeUndefined()
    } finally {
      staleOnlyWaiter.dispose()
    }
  })

  it("waits for a post-navigation /api/waiting response in navigateAndWaitForResponse", async () => {
    const page = new FakePage()
    const staleReq = page.emitRequest("GET", `${gateOrigin}/api/waiting`)
    page.gotoImpl = async () => {
      // Stale response from the previous page arrives before navigation commits.
      page.emitResponse(staleReq, 200, JSON.stringify({ items: [] }))
      page.emitFrameNavigated()
      const freshReq = page.emitRequest("GET", `${gateOrigin}/api/waiting`)
      page.emitResponse(freshReq, 200, JSON.stringify({ items: [{ kind: "approval", approval: { id: "apr_123" } }] }))
    }

    const res = await navigateAndWaitForResponse({
      page,
      url: `${gateOrigin}/approvals`,
      origin: gateOrigin,
      pathname: "/api/waiting",
      method: "GET",
      timeoutMs: 250,
    })
    expect(res).toBeDefined()
    expect(await res?.text()).toContain("apr_123")
    expect(page.listenerCount("framenavigated")).toBe(0)
    expect(page.listenerCount("request")).toBe(0)
    expect(page.listenerCount("response")).toBe(0)
  })
})

describe("localMacVitestDefaults", () => {
  it("defaults to single worker without file parallelism on local macOS", () => {
    expect(localMacVitestDefaults("darwin", {})).toEqual({ maxWorkers: 1, fileParallelism: false })
    expect(localMacVitestDefaults("darwin", { CI: "" })).toEqual({ maxWorkers: 1, fileParallelism: false })
    expect(localMacVitestDefaults("darwin", { VITEST_MAX_WORKERS: "1" })).toEqual({
      maxWorkers: 1,
      fileParallelism: false,
    })
    expect(localMacVitestDefaults("darwin", { VITEST_MAX_WORKERS: "3" })).toEqual({ maxWorkers: 3 })
    expect(localMacVitestDefaults("darwin", { VITEST_MAX_WORKERS: "0" })).toEqual({
      maxWorkers: 1,
      fileParallelism: false,
    })
    expect(localMacVitestDefaults("darwin", { VITEST_MAX_WORKERS: "-2" })).toEqual({
      maxWorkers: 1,
      fileParallelism: false,
    })
    expect(localMacVitestDefaults("darwin", { VITEST_MAX_WORKERS: "abc" })).toEqual({
      maxWorkers: 1,
      fileParallelism: false,
    })
  })

  it("leaves Linux and CI unchanged", () => {
    expect(localMacVitestDefaults("linux", {})).toEqual({})
    expect(localMacVitestDefaults("linux", { VITEST_MAX_WORKERS: "2" })).toEqual({})
    expect(localMacVitestDefaults("darwin", { CI: "true" })).toEqual({})
    expect(localMacVitestDefaults("darwin", { CI: "1", VITEST_MAX_WORKERS: "2" })).toEqual({})
  })
})
