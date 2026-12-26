import { execFile } from "node:child_process"
import { chmod, lstat, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { Effect, Layer } from "effect"

const execFileAsync = promisify(execFile)
import { afterEach, describe, expect, it } from "vitest"
import { runDoctor } from "../doctor"
import { executeUserHomeOp } from "../forwarder/user-home"
import { parseLeasePoolRange, readForwarderConfig, validateLeasePoolBounds } from "../forwarder/store"
import { AgentMachine } from "../intake/source"
import { type GroupDatabase } from "../keys/setup-trust"
import { confinementConfigPath, readConfinementConfig, writeConfinementConfig } from "./config"

const tempHomes: Array<string> = []

const makeTempHome = async (): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), "scro-conf-cfg-"))
  tempHomes.push(dir)
  return dir
}

afterEach(async () => {
  while (tempHomes.length > 0) {
    const dir = tempHomes.pop()
    if (dir !== undefined) await rm(dir, { recursive: true, force: true })
  }
})

describe("confinement config store", () => {
  it("defaults to none when missing and persists atomically at mode 0600", async () => {
    const home = await makeTempHome()
    const missing = await readConfinementConfig(home)
    expect(missing.mode).toBe("none")
    expect(missing.source).toBe("default")

    const saved = await writeConfinementConfig(home, "sandbox", {
      now: () => new Date("2026-12-21T00:00:00.000Z"),
    })
    expect(saved).toEqual({
      version: 1,
      mode: "sandbox",
      updated_at: "2026-12-21T00:00:00.000Z",
    })

    const cfgPath = confinementConfigPath(home)
    const st = await lstat(cfgPath)
    expect(st.isFile()).toBe(true)
    expect(st.mode & 0o777).toBe(0o600)

    const loaded = await readConfinementConfig(home)
    expect(loaded.mode).toBe("sandbox")
    expect(loaded.source).toBe("file")
    expect(loaded.updatedAt).toBe("2026-12-21T00:00:00.000Z")
  })

  it("fails closed on symlink, group-writable mode, wrong owner, invalid JSON, and unknown schema fields", async () => {
    const home = await makeTempHome()
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    const cfgPath = confinementConfigPath(home)

    // Invalid JSON
    await writeFile(cfgPath, "{not-json", { mode: 0o600 })
    await expect(readConfinementConfig(home)).rejects.toThrow(/scro forwarder confinement set none/)

    // Wrong version
    await writeFile(cfgPath, JSON.stringify({ version: 2, mode: "sandbox", updated_at: "2026-12-21T00:00:00Z" }), { mode: 0o600 })
    await expect(readConfinementConfig(home)).rejects.toThrow(/scro forwarder confinement set none/)

    // Unexpected field
    await writeFile(
      cfgPath,
      JSON.stringify({ version: 1, mode: "none", updated_at: "2026-12-21T00:00:00Z", extra: true }),
      { mode: 0o600 },
    )
    await expect(readConfinementConfig(home)).rejects.toThrow(/unexpected field/)

    // Group-writable
    await writeFile(cfgPath, JSON.stringify({ version: 1, mode: "sandbox", updated_at: "2026-12-21T00:00:00Z" }), { mode: 0o600 })
    await chmod(cfgPath, 0o660)
    await expect(readConfinementConfig(home)).rejects.toThrow(/writable by group or others/)

    // Wrong UID
    await chmod(cfgPath, 0o600)
    await expect(readConfinementConfig(home, (process.geteuid?.() ?? 1000) + 1)).rejects.toThrow(/owned by uid/)

    // Symlink at confinement.json
    await rm(cfgPath)
    const outside = join(home, "outside.json")
    await writeFile(outside, JSON.stringify({ version: 1, mode: "none", updated_at: "2026-12-21T00:00:00Z" }), { mode: 0o600 })
    await symlink(outside, cfgPath)
    await expect(readConfinementConfig(home)).rejects.toThrow(/symlink/)
    await expect(writeConfinementConfig(home, "none")).rejects.toThrow(/symlink/)

    // Parent ~/.config permissions: UPG 0775 allowed, shared-group 0775 and world-writable 0777 refused
    await rm(cfgPath)
    await writeFile(cfgPath, JSON.stringify({ version: 1, mode: "sandbox", updated_at: "2026-12-21T00:00:00Z" }), { mode: 0o600 })
    const configDir = join(home, ".config")
    const configStat = await lstat(configDir)
    const upgDb: GroupDatabase = {
      listUsers: async () => [
        { name: "root", uid: 0, gid: 0 },
        { name: "alice", uid: configStat.uid, gid: configStat.gid },
      ],
      listGroups: async () => [{ name: "alice", gid: configStat.gid, members: [] }],
    }
    const sharedDb: GroupDatabase = {
      listUsers: async () => [
        { name: "root", uid: 0, gid: 0 },
        { name: "alice", uid: configStat.uid, gid: configStat.gid },
        { name: "bob", uid: configStat.uid + 1, gid: configStat.gid + 1 },
      ],
      listGroups: async () => [{ name: "alice", gid: configStat.gid, members: ["bob"] }],
    }
    await chmod(configDir, 0o775)
    expect((await readConfinementConfig(home, configStat.uid, { groupDatabase: upgDb })).mode).toBe("sandbox")
    await expect(
      readConfinementConfig(home, configStat.uid, {
        groupDatabase: upgDb,
        checkNoLinuxAcl: async () => false,
      }),
    ).rejects.toThrow(/writable by group or others/)
    await expect(readConfinementConfig(home, configStat.uid, { groupDatabase: sharedDb })).rejects.toThrow(
      /writable by group or others/,
    )
    await chmod(configDir, 0o777)
    await expect(readConfinementConfig(home, configStat.uid, { groupDatabase: upgDb })).rejects.toThrow(
      /writable by group or others/,
    )
  })

  it("supports dropped-privilege user-home write-confinement and optional write-setup-home confinement without touching keys", async () => {
    const home = await makeTempHome()
    const res = await executeUserHomeOp({ op: "write-confinement", home, mode: "sandbox" })
    expect(res.ok).toBe(true)
    expect((await readConfinementConfig(home)).mode).toBe("sandbox")

    const certDir = await makeTempHome()
    await execFileAsync("openssl", [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-keyout",
      join(certDir, "key.pem"),
      "-out",
      join(certDir, "cert.pem"),
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=127.0.0.1",
    ])
    const caPem = await readFile(join(certDir, "cert.pem"), "utf8")
    const envPath = join(home, ".config", "scro", "env")
    const setupRes = await executeUserHomeOp({
      op: "write-setup-home",
      home,
      agent: "box1",
      caPem,
      envPath,
      envBody: "export HTTPS_PROXY=http://box1:scrofw_abc@localhost:49000\n",
      expectedEnvDigest: null,
      confinement: "none",
    })
    expect(setupRes.ok).toBe(true)
    const loaded = await readConfinementConfig(home)
    expect(loaded.mode).toBe("none")
    const envText = await readFile(envPath, "utf8")
    expect(envText).toContain("scrofw_abc")
  })

  it("validates --lease-pool START-END ranges and rejects partial/out-of-bounds _config.json pools", async () => {
    expect(parseLeasePoolRange("49100-49199")).toEqual({ ok: true, start: 49_100, end: 49_199 })
    expect(parseLeasePoolRange("80-90").ok).toBe(false)
    expect(parseLeasePoolRange("50000-49999").ok).toBe(false)
    expect(parseLeasePoolRange("40000-40256").ok).toBe(false)
    expect(parseLeasePoolRange("bad").ok).toBe(false)
    expect(validateLeasePoolBounds(49_100, undefined).ok).toBe(false)
    expect(validateLeasePoolBounds(undefined, 49_199).ok).toBe(false)
    expect(validateLeasePoolBounds(undefined, undefined)).toEqual({ ok: true })

    const storeDir = await makeTempHome()
    await writeFile(join(storeDir, "_config.json"), JSON.stringify({ port: 49_000, lease_pool_start: 49_100 }))
    expect(await Effect.runPromise(readForwarderConfig(storeDir))).toBeUndefined()
    await writeFile(join(storeDir, "_config.json"), JSON.stringify({ port: 49_000, lease_pool_start: 49_100, lease_pool_end: 49_400 }))
    expect(await Effect.runPromise(readForwarderConfig(storeDir))).toBeUndefined()
    await writeFile(join(storeDir, "_config.json"), JSON.stringify({ port: 49_000, lease_pool_start: 49_100, lease_pool_end: 49_120 }))
    expect(await Effect.runPromise(readForwarderConfig(storeDir))).toEqual({
      port: 49_000,
      lease_pool_start: 49_100,
      lease_pool_end: 49_120,
    })
  })

  it("emits passive exit-0 doctor notes for sandbox mode on bearer env file or missing CA without network calls", async () => {
    const home = await makeTempHome()
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeConfinementConfig(home, "sandbox")
    await writeFile(
      join(scroDir, "env"),
      "export HTTPS_PROXY=https://box1:scro_tok1234567890_secretsecretsecret@proxy.example.invalid:8080\n",
      { mode: 0o600 },
    )

    const layer = Layer.succeed(AgentMachine, { home, cwd: home, etc: "/etc", env: { HOME: home, PATH: "/usr/bin:/bin" } })
    const findings = await Effect.runPromise(runDoctor.pipe(Effect.provide(layer)))
    const confNotes = findings.filter((f) => f.source === "~/.config/scro/confinement.json")
    expect(confNotes.length).toBe(1)
    expect(confNotes[0]?.note).toBe(true)
    expect(confNotes[0]?.what).toContain("ca.pem is missing or empty")
    expect(confNotes[0]?.what).toContain("bearer tokens are not supported")
    expect(confNotes[0]?.fix).toContain("scro forwarder confinement check")
    expect(confNotes[0]?.fix).toContain("scro forwarder confinement set none")
  })

  it("emits exit-0 doctor note (never bypass finding) when confinement.json is malformed", async () => {
    const home = await makeTempHome()
    const scroDir = join(home, ".config", "scro")
    await mkdir(scroDir, { recursive: true, mode: 0o700 })
    await writeFile(confinementConfigPath(home), "{corrupt", { mode: 0o600 })

    const layer = Layer.succeed(AgentMachine, { home, cwd: home, etc: "/etc", env: { HOME: home, PATH: "/usr/bin:/bin" } })
    const findings = await Effect.runPromise(runDoctor.pipe(Effect.provide(layer)))
    const confNotes = findings.filter((f) => f.source === "~/.config/scro/confinement.json")
    expect(confNotes.length).toBe(1)
    expect(confNotes[0]?.note).toBe(true)
    expect(confNotes[0]?.fix).toContain("scro forwarder confinement set none")
  })
})
