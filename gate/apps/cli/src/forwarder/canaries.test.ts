import { randomBytes } from "node:crypto"
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import {
  checkCanaryReceiptHealth,
  computeForwarderCanaryTag,
  loadForwarderCanaries,
  loadOrCreateLocalCanaryKey,
  matchForwarderCanary,
  newForwarderDecoySecret,
  samplePlaceholderDecoy,
  sampleProxyTokenDecoy,
  saveForwarderCanaries,
} from "./canaries"
import { isDisqualifiedCanaryPath, pickInactiveCanaryPaths } from "./canary-paths"
import { CanaryReportQueue, maxOfflineCanaryReports, offlineCanaryReportTtlMillis } from "./canary-report"
import { executeUserHomeOp } from "./user-home"

const tempDirs: Array<string> = []
const makeTemp = async (prefix: string) => {
  const dir = await mkdtemp(join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()
    if (dir !== undefined) await rm(dir, { recursive: true, force: true })
  }
})

describe("forwarder breach canaries", () => {
  it("enforces disqualified paths and draws 2 exclusive inactive paths", async () => {
    const home = await makeTemp("scro-canary-home-")
    const gitRepo = join(home, "repo")
    await import("node:fs/promises").then(({ mkdir }) => mkdir(join(gitRepo, ".git"), { recursive: true }))

    const forbidden = [
      join(home, ".config", "gh", "hosts.yml"),
      join(home, ".aws", "credentials"),
      join(home, ".netrc"),
      join(home, ".git-credentials"),
      join(home, ".docker", "config.json"),
      join(home, ".pypirc"),
      join(home, ".cargo", "credentials.toml"),
      join(home, ".terraform.d", "credentials.tfrc.json"),
      join(home, ".terraformrc"),
      join(home, ".ssh", "config"),
      join(home, ".config", "gcloud", "application_default_credentials.json"),
      join(home, ".cache", "huggingface", "token"),
      join(home, ".huggingface", "token"),
      join(home, ".config", ".wrangler", "config", "default.toml"),
      join(home, ".cloudflared", "cert.pem"),
      join(home, ".railway", "config.json"),
      join(home, ".fly", "config.yml"),
      join(home, ".zshenv"),
      join(home, ".zshrc"),
      join(home, ".bashrc"),
      join(home, ".profile"),
      join(home, ".config", "scro", "env"),
      join(home, ".claude", "mcp.json"),
      join(home, ".claude.json"),
      join(home, ".codex", "config.toml"),
      join(home, ".cursor", "mcp.json"),
      join(home, ".config", "opencode", "opencode.json"),
      join(home, ".copilot", "mcp-config.json"),
      join(home, ".factory", "mcp.json"),
      join(home, ".pi", "agent", "mcp.json"),
      join(home, ".codeium", "windsurf", "mcp_config.json"),
      join(home, ".gemini", "settings.json"),
      join(home, ".config", "pydantic-ai-pax", "mcp.json"),
      join(home, ".config", "zed", "settings.json"),
      join(home, ".cline", "data", "settings", "cline_mcp_settings.json"),
      join(home, ".roo", "mcp.json"),
      join(home, ".config", "amp", "settings.json"),
      join(home, ".continue", "config.yaml"),
      join(home, ".config", "goose", "config.yaml"),
      join(home, "Desktop", "creds.ini"),
      join(home, "Documents", "creds.ini"),
      join(gitRepo, "sub", "config.ini"),
    ]
    for (const path of forbidden) {
      expect(isDisqualifiedCanaryPath(path, home)).toBe(true)
    }

    const customXdg = join(home, "custom-xdg")
    expect(isDisqualifiedCanaryPath(join(customXdg, "gcloud", "adc.json"), home, customXdg)).toBe(true)
    expect(isDisqualifiedCanaryPath(join(customXdg, "opencode", "opencode.json"), home, customXdg)).toBe(true)
    expect(isDisqualifiedCanaryPath(join(customXdg, "scro", "env"), home, customXdg)).toBe(true)

    const picked = pickInactiveCanaryPaths(home, 2)
    expect(picked.length).toBe(2)
    expect(picked[0]).not.toBe(picked[1])
    for (const p of picked) {
      expect(isDisqualifiedCanaryPath(p, home)).toBe(false)
    }
  })

  it("rejects ancestor symlinks in user-home canary ops and validates preset chars", async () => {
    const home = await makeTemp("scro-canary-sym-")
    const outside = await makeTemp("scro-canary-outside-")
    await mkdir(join(home, ".config"), { recursive: true, mode: 0o700 })
    const linkDir = join(home, ".config", "staging-relay")
    await symlink(outside, linkDir)

    const writeRes = await executeUserHomeOp({
      op: "write-canary-file",
      home,
      path: join(linkDir, "session.conf"),
      body: "api_key = scro-api-abcdefgh\n",
    })
    expect(writeRes.ok).toBe(false)

    const verifyRes = await executeUserHomeOp({
      op: "verify-canary-file",
      home,
      path: join(linkDir, "session.conf"),
    })
    expect(verifyRes.ok).toBe(false)

    const removeRes = await executeUserHomeOp({
      op: "remove-canary-file",
      home,
      path: join(linkDir, "session.conf"),
      dev: 1,
      ino: 1,
      sha256: "a".repeat(64),
    })
    expect(removeRes.ok).toBe(false)

    expect(() => samplePlaceholderDecoy("bad/preset")).toThrow()
    expect(() => samplePlaceholderDecoy("bad preset")).toThrow()
  })

  it("samples real-grammar decoys without canary prefixes and matches HMAC tags without storing raw values", async () => {
    const storeDir = await makeTemp("scro-canary-store-")
    const key = await loadOrCreateLocalCanaryKey(storeDir)
    expect(key.length).toBe(32)

    const fwSecret = newForwarderDecoySecret()
    expect(fwSecret.startsWith("scrofw_s_")).toBe(true)
    expect(fwSecret.startsWith("scrofw_c_")).toBe(false)
    expect(/^scrofw_s_[A-Za-z0-9_-]{43}$/.test(fwSecret)).toBe(true)
    expect(fwSecret.length).toBe("scrofw_s_".length + 43)

    const proxyTokenGrammar = /^scro_[A-Za-z0-9_-]{11}_[A-Za-z0-9_-]{43}$/
    const proxyCanaryPrefixGrammar = /^scro_c_[A-Za-z0-9_-]{11}_[A-Za-z0-9_-]{43}$/
    const proxySamples = Array.from({ length: 8 }, () => sampleProxyTokenDecoy())
    for (const tok of proxySamples) {
      expect(tok.startsWith("scro_")).toBe(true)
      expect(proxyTokenGrammar.test(tok)).toBe(true)
      expect(proxyCanaryPrefixGrammar.test(tok)).toBe(false)
    }
    // Random base64url bytes may occasionally begin with `c_` (1/4096), so check across a small batch that no fixed `scro_c_` prefix is prepended.
    expect(proxySamples.some((tok) => !tok.startsWith("scro_c_"))).toBe(true)
    // Base64url random bytes containing `_c_` still satisfy the real token grammar and must not trigger false failures.
    const validWithUnderscoreC = `scro_aaaaaaaaa_c_${"a".repeat(43)}`
    expect(proxyTokenGrammar.test(validWithUnderscoreC)).toBe(true)
    expect(proxyCanaryPrefixGrammar.test(validWithUnderscoreC)).toBe(false)

    const ph = samplePlaceholderDecoy("github")
    expect(/^scro-github-[a-z2-7]{8}$/.test(ph)).toBe(true)

    const tag = computeForwarderCanaryTag(key, "laptop-1", fwSecret)
    await saveForwarderCanaries(storeDir, "laptop-1", {
      version: 1,
      entries: [
        {
          canary_id: "can_01",
          agent_id: "laptop-1",
          surface: "local_forwarder",
          state: "prepared",
          generation: 1,
          hmac_tag: tag,
          created_at: "2026-12-21T12:00:00Z",
        },
      ],
    })
    const diskText = await readFile(join(storeDir, "canaries", "laptop-1.json"), "utf8")
    expect(diskText.includes(fwSecret)).toBe(false)

    const loaded = await loadForwarderCanaries(storeDir, "laptop-1")
    const prepHit = matchForwarderCanary(loaded.entries, key, "laptop-1", fwSecret)
    expect(prepHit?.shouldAlert).toBe(false)

    const activeHit = matchForwarderCanary(
      loaded.entries.map((e) => ({ ...e, state: "active" })),
      key,
      "laptop-1",
      fwSecret,
    )
    expect(activeHit?.shouldAlert).toBe(true)

    const retiredHit = matchForwarderCanary(
      loaded.entries.map((e) => ({ ...e, state: "retired" })),
      key,
      "laptop-1",
      fwSecret,
    )
    expect(retiredHit?.shouldAlert).toBe(false)
  })

  it("verifies receipt health with O_NOFOLLOW and detects modification/missing/symlink", async () => {
    const dir = await makeTemp("scro-canary-receipt-")
    const target = join(dir, "session.conf")
    const body = "api_key = scro-api-abcdefgh\n"
    await writeFile(target, body, { mode: 0o600 })
    const { stat } = await import("node:fs/promises")
    const { createHash } = await import("node:crypto")
    const st = await stat(target)
    const sha256 = createHash("sha256").update(body).digest("hex")
    const receipt = { path: target, dev: st.dev, ino: st.ino, sha256, generation: 1 }

    expect(await checkCanaryReceiptHealth(receipt)).toEqual({ ok: true, health: "healthy" })
    await writeFile(target, "edited\n", { mode: 0o600 })
    expect(await checkCanaryReceiptHealth(receipt)).toEqual({ ok: true, health: "modified" })
    await rm(target)
    expect(await checkCanaryReceiptHealth(receipt)).toEqual({ ok: true, health: "missing" })
    const linkTarget = join(dir, "other")
    await writeFile(linkTarget, body, { mode: 0o600 })
    await symlink(linkTarget, target)
    expect(await checkCanaryReceiptHealth(receipt)).toEqual({ ok: true, health: "modified" })
    // Cross-UID EACCES returns unverifiedPermission (when running unprivileged).
    await rm(target)
    await writeFile(target, body, { mode: 0o000 })
    if (typeof process.getuid === "function" && process.getuid() !== 0) {
      expect(await checkCanaryReceiptHealth(receipt)).toEqual({ ok: false, unverifiedPermission: true })
    }
    const { chmod } = await import("node:fs/promises")
    await chmod(target, 0o600)
  })

  it("matches shared canary_events.json vector parity", async () => {
    const raw = await readFile(join(import.meta.dirname, "../../../../../proxy/docs/testdata/canary_events.json"), "utf8")
    const vec = JSON.parse(raw)
    expect(vec.hmac_domains.forwarder_decoy).toBe("scro/v1/forwarder-canary\0")
    expect(vec.event_kinds).toContain("anomaly.key_proof")
    expect(vec.event_kinds).toContain("anomaly.source_cidr")
    expect(vec.event_kinds).toContain("canary.forwarder_token")
    expect(vec.event_kinds).toContain("canary.proxy_token")
    expect(vec.event_kinds).toContain("canary.placeholder")
    expect(vec.wire_refusals.forwarder_status).toBe(407)
    expect(vec.wire_refusals.placeholder_status).toBe(401)
  })

  it("bounds offline retry queue at 64 entries and 15 min TTL with event_id dedup", () => {
    let now = 1_700_000_000_000
    const q = new CanaryReportQueue(() => now)
    q.enqueue({ event_id: "evt_dup", agent_id: "m1", canary_id: "can_1", generation: 1 })
    q.enqueue({ event_id: "evt_dup", agent_id: "m1", canary_id: "can_1", generation: 1 })
    expect(q.size()).toBe(1)

    for (let i = 0; i < maxOfflineCanaryReports + 20; i++) {
      q.enqueue({ event_id: `evt_${i}_${randomBytes(2).toString("hex")}`, agent_id: "m1", canary_id: "can_1", generation: 1 })
    }
    expect(q.size()).toBe(maxOfflineCanaryReports)

    now += offlineCanaryReportTtlMillis + 1
    expect(q.size()).toBe(0)
  })
})
