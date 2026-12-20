import { spawn, spawnSync } from "node:child_process"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:http"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { describe, expect, it } from "vitest"

const proxyDir = process.env.SCRO_PROXY_DIR ?? resolve(import.meta.dirname, "../../../proxy")

const computeAdmissionAck = (
  admissionKey: Uint8Array,
  role: "proxy" | "gate",
  bootId: string,
  nonce: string,
  gen: string,
  mode: string,
  witness: string,
): string =>
  createHmac("sha256", admissionKey)
    .update(`scro/v1/admission-ack\0${role}\0${bootId}\0${nonce}\0${gen}\0${mode}\0${witness}`)
    .digest("base64url")

const sha256Hex = (s: string): string => createHash("sha256").update(s).digest("hex")

const freePort = async (): Promise<number> => {
  const srv = createServer()
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r))
  const addr = srv.address()
  await new Promise<void>((r) => srv.close(() => r()))
  if (addr === null || typeof addr === "string") throw new Error("no tcp port")
  return addr.port
}

const waitReady = async (url: string, deadlineMs = 5000): Promise<void> => {
  const end = Date.now() + deadlineMs
  while (Date.now() < end) {
    try {
      await fetch(url)
      return
    } catch {
      await new Promise((r) => setTimeout(r, 50))
    }
  }
  throw new Error(`timed out waiting for ${url}`)
}

describe("R21 old-image pre-traffic rollback harness (scro-ingress-fence)", () => {
  it("fences pre-R21 Gate and Proxy images across restored volumes and live upstream swaps with zero blind cache", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-r21-rollback-"))
    const binPath = join(dir, "scro-ingress-fence")
    const goCheck = spawnSync("go", ["build", "-o", binPath, "./cmd/scro-ingress-fence"], {
      cwd: proxyDir,
      encoding: "utf8",
    })
    if (goCheck.status !== 0) {
      rmSync(dir, { recursive: true, force: true })
      throw new Error(`failed to build scro-ingress-fence: ${goCheck.stderr}`)
    }

    const admissionKey = randomBytes(32)
    const admissionKeyFile = join(dir, "admission.key")
    writeFileSync(admissionKeyFile, admissionKey, { mode: 0o600 })
    chmodSync(admissionKeyFile, 0o600)

    const vaultId = sha256Hex("rollback-test-vault")
    const witness = sha256Hex("rollback-test-witness")
    const fencePath = join(dir, "fence.json")
    const writeFence = (mode: string, gen: string): void => {
      writeFileSync(
        fencePath,
        JSON.stringify({
          v: 1,
          vault_id: vaultId,
          enforcement_mode: mode,
          enforcement_generation: gen,
          fence_seq: "5",
          journal_epoch: "1",
          witness_hash: witness,
        }),
        { mode: 0o600 },
      )
    }
    writeFence("enforced", "1")

    const proxyState = { r21: true, mode: "enforced", gen: "1", bootId: randomBytes(16).toString("base64url"), hits: 0 }
    const gateState = { r21: true, mode: "enforced", gen: "1", bootId: randomBytes(16).toString("base64url"), hits: 0 }

    const proxySrv = createServer((req, res) => {
      if (req.url === "/v1/health") {
        res.setHeader("content-type", "application/json")
        if (!proxyState.r21) {
          // Simulated pre-R21 Proxy image with restored v4 state.json (no r21_device_auth_v1, no Admission-Ack)
          res.writeHead(200)
          res.end(JSON.stringify({ ok: true }))
          return
        }
        const nonce = typeof req.headers["x-scro-admission-nonce"] === "string" ? req.headers["x-scro-admission-nonce"] : ""
        if (nonce !== "") {
          res.setHeader(
            "x-scro-admission-ack",
            computeAdmissionAck(admissionKey, "proxy", proxyState.bootId, nonce, proxyState.gen, proxyState.mode, witness),
          )
        }
        res.writeHead(200)
        res.end(
          JSON.stringify({
            ok: true,
            r21_device_auth_v1: true,
            boot_id: proxyState.bootId,
            vault_id: vaultId,
            mode: proxyState.mode,
            enforcement_generation: proxyState.gen,
            fence_witness_hash: witness,
          }),
        )
        return
      }
      proxyState.hits++
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ ok: true, origin: "vault" }))
    })

    const gateSrv = createServer((req, res) => {
      if (req.url === "/api/health") {
        res.setHeader("content-type", "application/json")
        if (!gateState.r21) {
          // Simulated pre-R21 Gate image with restored pre-0042 SQLite DB (no r21_device_auth_v1, no Admission-Ack)
          res.writeHead(200)
          res.end(JSON.stringify({ ok: true, version: "0.0.0-legacy" }))
          return
        }
        const nonce = typeof req.headers["x-scro-admission-nonce"] === "string" ? req.headers["x-scro-admission-nonce"] : ""
        if (nonce !== "") {
          res.setHeader(
            "x-scro-admission-ack",
            computeAdmissionAck(admissionKey, "gate", gateState.bootId, nonce, gateState.gen, gateState.mode, ""),
          )
        }
        res.writeHead(200)
        res.end(
          JSON.stringify({
            ok: true,
            r21_device_auth_v1: true,
            boot_id: gateState.bootId,
            vault_id: vaultId,
            mode: gateState.mode,
            enforcement_generation: gateState.gen,
          }),
        )
        return
      }
      gateState.hits++
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ ok: true, origin: "gate" }))
    })

    await new Promise<void>((r) => proxySrv.listen(0, "127.0.0.1", r))
    await new Promise<void>((r) => gateSrv.listen(0, "127.0.0.1", r))
    const pAddr = proxySrv.address()
    const gAddr = gateSrv.address()
    if (pAddr === null || typeof pAddr === "string" || gAddr === null || typeof gAddr === "string") {
      throw new Error("expected tcp addresses")
    }

    const vaultFencePort = await freePort()
    const gateFencePort = await freePort()
    const proc = spawn(
      binPath,
      [
        `--vault-listen=127.0.0.1:${vaultFencePort}`,
        `--gate-listen=127.0.0.1:${gateFencePort}`,
        `--vault-upstream=http://127.0.0.1:${pAddr.port}`,
        `--gate-upstream=http://127.0.0.1:${gAddr.port}`,
        `--fence=${fencePath}`,
        `--admission-key-file=${admissionKeyFile}`,
      ],
      { stdio: "pipe" },
    )

    try {
      await waitReady(`http://127.0.0.1:${vaultFencePort}/v1/health`)
      await waitReady(`http://127.0.0.1:${gateFencePort}/api/health`)

      // 1. Healthy enforced: both origins admit traffic
      expect((await fetch(`http://127.0.0.1:${vaultFencePort}/v1/credentials`)).status).toBe(200)
      expect((await fetch(`http://127.0.0.1:${gateFencePort}/api/waiting`)).status).toBe(200)

      // 2. Old Gate image (restored <=0041 DB + unchanged Fence): direct Gate 503 IMMEDIATELY, relay 503, Vault owner defense OPEN!
      gateState.r21 = false
      gateState.hits = 0
      const oldGateResp = await fetch(`http://127.0.0.1:${gateFencePort}/api/waiting`)
      expect(oldGateResp.status).toBe(503)
      expect(gateState.hits).toBe(0)

      const relayResp = await fetch(`http://127.0.0.1:${vaultFencePort}/v1/relay/approval.finish`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      })
      expect(relayResp.status).toBe(503)

      const ownerDefense = await fetch(`http://127.0.0.1:${vaultFencePort}/v1/actions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action: { kind: "vault.lock" } }),
      })
      expect(ownerDefense.status).toBe(200)

      // 3. Old Proxy image (restored v4 state.json + unchanged Fence): BOTH direct origins 503 with ZERO forwarded requests!
      gateState.r21 = true
      gateState.hits = 0
      proxyState.r21 = false
      proxyState.hits = 0
      expect((await fetch(`http://127.0.0.1:${vaultFencePort}/v1/credentials`)).status).toBe(503)
      expect((await fetch(`http://127.0.0.1:${gateFencePort}/api/waiting`)).status).toBe(503)
      expect(proxyState.hits).toBe(0)
      expect(gateState.hits).toBe(0)

      // 4. Fenced mode: Gate 503, Vault static shell + device.review.read admitted, signed-in /review BLOCKED 503!
      proxyState.r21 = true
      proxyState.mode = "fenced"
      expect((await fetch(`http://127.0.0.1:${gateFencePort}/api/waiting`)).status).toBe(503)
      expect((await fetch(`http://127.0.0.1:${vaultFencePort}/assets/app.js`)).status).toBe(200)
      expect(
        (
          await fetch(`http://127.0.0.1:${vaultFencePort}/v1/actions`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ action: { kind: "device.review.read" } }),
          })
        ).status,
      ).toBe(200)
      expect(
        (
          await fetch(`http://127.0.0.1:${vaultFencePort}/v1/devices/attempts/BBBBBBBBBBBBBBBBBBBBBA/review`, {
            method: "POST",
          })
        ).status,
      ).toBe(503)
    } finally {
      proc.kill("SIGTERM")
      await new Promise<void>((r) => proxySrv.close(() => r()))
      await new Promise<void>((r) => gateSrv.close(() => r()))
      rmSync(dir, { recursive: true, force: true })
    }
  }, 30_000)
})
