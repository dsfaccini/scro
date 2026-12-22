/**
 * Fast unit tests for the autonomous rehearsal runtime (runs under `bun run check`).
 * Verifies Tier 1 preflight sentinel rejection, env allowlist, host credential
 * isolation, Tier 2 `--reuse-build` rejection, secret redaction, seeded RNG,
 * and CLI flag parsing without starting browsers or Go builds.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { parseCliArgs } from "./cli"
import { buildCleanChildEnv, detectIsolationTier, runPreflight, verifyPreflightSentinel } from "./preflight"
import { SecretRedactor } from "./redact"
import { parseRemoteSmokeArgs } from "./remote-github-smoke"
import { SeededRng } from "./types"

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
