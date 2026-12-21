import { randomBytes } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { expect, it, onTestFinished } from "vitest"
import { computeAdmissionAck } from "../../apps/web/src/server/health"
import { runLocal, toolEnv } from "./build"
import { run } from "./processes"
import { waitForStagedWitnessReady } from "./stack"

function scratch() {
  const dir = mkdtempSync(join(tmpdir(), "r21-seam-"))
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

it("authenticates omitted staged witnesses before polling again", async () => {
  const fencePath = join(scratch(), "fence.json")
  const key = randomBytes(32)
  const vaultId = "a".repeat(64)
  const witness = "b".repeat(64)
  const bootId = randomBytes(16).toString("base64url")
  writeFileSync(fencePath, JSON.stringify({
    vault_id: vaultId, enforcement_mode: "staged", enforcement_generation: "0", witness_hash: witness,
  }))
  let hits = 0
  function probe(tamper: boolean): (url: string, init?: RequestInit) => Promise<Response> {
    return async (_url, init) => {
      const nonce = new Headers(init?.headers).get("X-Scro-Admission-Nonce")
      if (nonce === null) throw new Error("missing staged health nonce")
      const hash = ++hits === 1 ? undefined : witness
      const ack = computeAdmissionAck(key, "gate", bootId, nonce, "0", "staged", hash ?? (tamper ? witness : ""))
      return Response.json({
        r21_device_auth_v1: true, boot_id: bootId, vault_id: vaultId, enforcement_generation: "0", mode: "staged",
        fence_witness_hash: hash,
      }, { headers: { "X-Scro-Admission-Ack": ack } })
    }
  }
  await expect(waitForStagedWitnessReady("http://127.0.0.1", fencePath, vaultId, key, probe(false))).resolves.toBeUndefined()
  expect(hits).toBe(2)
  hits = 0
  await expect(waitForStagedWitnessReady("http://127.0.0.1", fencePath, vaultId, key, probe(true))).rejects.toThrow("invalid admission ACK")
  expect(hits).toBe(1)
})

it("rejects partial and wrong-side admission settings before changing process state", async () => {
  const dir = scratch()
  const runLocalWith = (args: string[], env: Record<string, string>) =>
    run("bash", [runLocal, ...args], { env: { ...toolEnv(), ...env }, allowFailure: true, timeoutMs: 5000 })
  const proxyOnly = { SCRO_PROXY_FENCE_PATH: "/test/fence", SCRO_PROXY_ADMISSION_KEY_FILE: "/test/proxy.key" }
  for (const env of [proxyOnly, { SCRO_PROXY_FENCE_PATH: proxyOnly.SCRO_PROXY_FENCE_PATH }]) {
    const result = await runLocalWith(["start", join(dir, "invalid")], env)
    expect(result.code).toBe(1)
    expect(result.stderr).toContain("set all three")
  }
  const settingsPath = join(dir, "settings.sh")
  const legacy = "proxy_fence_path=''\nproxy_admission_key_file=''\ngate_admission_key_file=''\n"
  const staged = "proxy_fence_path=/test/fence\nproxy_admission_key_file=/test/proxy.key\ngate_admission_key_file=/test/gate.key\n"
  for (const name of ["gate", "proxy"]) writeFileSync(join(dir, `${name}.pid`), "2147483647\n")
  for (const { service, env, settings, message } of [
    { service: "proxy", env: { ...proxyOnly, SCRO_RUN_LOCAL_ALLOW_STAGED_BOOTSTRAP: "1" }, settings: legacy, message: "set all three" },
    { service: "proxy", env: { SCRO_PROXY_ADMISSION_KEY_FILE: "" }, settings: staged, message: "set all three" },
    { service: "gate", env: { SCRO_GATE_ADMISSION_KEY_FILE: "" }, settings: staged, message: "set all three" },
    { service: "gate", env: { SCRO_PROXY_ADMISSION_KEY_FILE: "/test/other.key" }, settings: staged, message: "other process" },
    { service: "proxy", env: { SCRO_GATE_ADMISSION_KEY_FILE: "/test/other.key" }, settings: staged, message: "other process" },
  ]) {
    writeFileSync(settingsPath, settings)
    const result = await runLocalWith(["restart", dir, service], env)
    expect(result.code).toBe(1)
    expect(result.stderr).toContain(message)
    expect(readFileSync(settingsPath, "utf8")).toBe(settings)
    for (const name of ["gate", "proxy"]) expect(readFileSync(join(dir, `${name}.pid`), "utf8")).toBe("2147483647\n")
  }
})
