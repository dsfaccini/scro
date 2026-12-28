import { spawn } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { Schema } from "effect"
import { afterEach, assert, beforeEach, describe, it, vi } from "vitest"
import { readBundle, readRuntimeData } from "./schema"
import { createSyntheticAuthority } from "./test-fixtures"
import { verifyAttestationWithBindings } from "./verify"

const pinName = "SCRO_ATTEST_MANIFEST_KEY_SHA256"
const proxyDir = fileURLToPath(new URL("../../../../../proxy", import.meta.url))
const authority = createSyntheticAuthority()

const CombinedReq = Schema.Struct({ runtime_data: Schema.NonEmptyString })
const MaaReq = Schema.Struct({ maa_endpoint: Schema.NonEmptyString, runtime_data: Schema.NonEmptyString })
const decodeCombinedReq = Schema.decodeUnknownSync(Schema.fromJsonString(CombinedReq))
const decodeMaaReq = Schema.decodeUnknownSync(Schema.fromJsonString(MaaReq))

const bindings = {
  nonce: "go-cli-azure-interop-1",
  proxyCaSha256: "11".repeat(32),
  settingsSha256: "22".repeat(32),
  vaultTlsSpkiSha256: "33".repeat(32),
  uiTlsSpkiSha256: "44".repeat(32),
}

async function startMockSKRSidecar(format: "thim-json" | "pem") {
  const fixture = authority.buildAzureSidecarFixture({ endorsementsFormat: format })
  let lastReport: Buffer | undefined
  const seenMaaEndpoints: Array<string> = []
  const seenRuntimeData: Array<string> = []

  const server = createServer((req, res) => {
    const chunks: Array<Buffer> = []
    req.on("data", (chunk: Buffer) => chunks.push(chunk))
    req.on("end", () => {
      const bodyText = Buffer.concat(chunks).toString("utf8")
      if (req.method === "POST" && req.url === "/attest/combined") {
        const body = decodeCombinedReq(bodyText)
        seenRuntimeData.push(body.runtime_data)
        const combined = fixture.combinedResponse(body.runtime_data)
        lastReport = combined.reportBytes
        res.writeHead(200, { "content-type": "application/json" })
        res.end(
          JSON.stringify({
            evidence: combined.evidence,
            endorsements: combined.endorsements,
            endorsed_tcb: combined.endorsed_tcb,
            uvm_endorsements: combined.uvm_endorsements,
          }),
        )
        return
      }
      if (req.method === "POST" && req.url === "/attest/maa") {
        const body = decodeMaaReq(bodyText)
        seenMaaEndpoints.push(body.maa_endpoint)
        seenRuntimeData.push(body.runtime_data)
        if (lastReport === undefined) {
          res.writeHead(500)
          res.end()
          return
        }
        res.writeHead(200, { "content-type": "application/json" })
        res.end(JSON.stringify(fixture.maaResponse(lastReport)))
        return
      }
      res.writeHead(404)
      res.end()
    })
  })

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()))
  const addr = server.address()
  const port = typeof addr === "object" && addr !== null ? addr.port : 0
  return {
    endpoint: `http://127.0.0.1:${port}`,
    ccePolicyBase64: fixture.ccePolicyBase64,
    seenMaaEndpoints,
    seenRuntimeData,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  }
}

describe("Go -> CLI Azure SKR attestation interop", () => {
  beforeEach(() => {
    vi.stubEnv(pinName, authority.manifestKeySha256)
  })

  afterEach(() => {
    vi.unstubAllEnvs()
  })

  it.each(["thim-json", "pem"] as const)(
    "validates a Go-emitted Azure bundle (%s endorsements) against schema.ts and CLI verifier",
    async (format) => {
      const sidecar = await startMockSKRSidecar(format)
      const dir = mkdtempSync(join(tmpdir(), "scro-azure-interop-"))
      try {
        const cfgPath = join(dir, "cfg.json")
        const outPath = join(dir, "bundle.json")
        const maaEndpoint = "synthetic.attest.azure.net"
        writeFileSync(
          cfgPath,
          JSON.stringify({
            endpoint: sidecar.endpoint,
            maaEndpoint,
            ccePolicyBase64: sidecar.ccePolicyBase64,
            nonce: bindings.nonce,
            proxyCaSha256: bindings.proxyCaSha256,
            settingsSha256: bindings.settingsSha256,
            vaultTlsSpki: bindings.vaultTlsSpkiSha256,
            uiTlsSpki: bindings.uiTlsSpkiSha256,
            outPath,
          }),
        )

        const run = await new Promise<{ status: number | null; stdout: string; stderr: string; error?: Error }>((resolve) => {
          const child = spawn("go", ["test", "-count=1", "-run", "^TestAzureSKRInteropEmit$", "./internal/attestation"], {
            cwd: proxyDir,
            env: { ...process.env, SCRO_AZURE_SKR_INTEROP_CFG: cfgPath },
            stdio: ["ignore", "pipe", "pipe"],
          })
          const outChunks: Array<Buffer> = []
          const errChunks: Array<Buffer> = []
          child.stdout.on("data", (chunk: Buffer) => outChunks.push(chunk))
          child.stderr.on("data", (chunk: Buffer) => errChunks.push(chunk))
          const timer = setTimeout(() => child.kill("SIGKILL"), 60_000)
          child.on("error", (error) => {
            clearTimeout(timer)
            resolve({
              status: null,
              stdout: Buffer.concat(outChunks).toString("utf8"),
              stderr: Buffer.concat(errChunks).toString("utf8"),
              error,
            })
          })
          child.on("close", (status) => {
            clearTimeout(timer)
            resolve({
              status,
              stdout: Buffer.concat(outChunks).toString("utf8"),
              stderr: Buffer.concat(errChunks).toString("utf8"),
            })
          })
        })
        if (run.error !== undefined || run.status !== 0) {
          assert.fail(`Go Azure SKR interop helper failed: ${run.error?.message ?? ""}\n${run.stdout}\n${run.stderr}`)
        }

        const bundleJson = readFileSync(outPath, "utf8")
        const bundle = readBundle(bundleJson)
        assert.strictEqual(bundle.provider, "azure")
        if (bundle.provider !== "azure") return
        assert.strictEqual(bundle.version, 1)
        assert.strictEqual(bundle.nonce, bindings.nonce)
        assert.strictEqual(bundle.ccePolicy, sidecar.ccePolicyBase64)
        assert.deepStrictEqual(sidecar.seenMaaEndpoints, [maaEndpoint])
        assert.deepStrictEqual(sidecar.seenRuntimeData, [bundle.runtimeData, bundle.runtimeData])

        const runtime = readRuntimeData(Buffer.from(bundle.runtimeData, "base64").toString("utf8"))
        assert.deepStrictEqual(runtime, {
          nonce: bindings.nonce,
          proxy_ca_sha256: bindings.proxyCaSha256,
          settings_sha256: bindings.settingsSha256,
          vault_tls_spki_sha256: bindings.vaultTlsSpkiSha256,
          ui_tls_spki_sha256: bindings.uiTlsSpkiSha256,
        })

        const fullExpected = {
          challenge: bindings.nonce,
          proxyCaSha256: bindings.proxyCaSha256,
          settingsSha256: bindings.settingsSha256,
          vaultTlsSpkiSha256: bindings.vaultTlsSpkiSha256,
          uiTlsSpkiSha256: bindings.uiTlsSpkiSha256,
          observedVaultTlsSpkiSha256: bindings.vaultTlsSpkiSha256,
          live: true,
        }
        const verified = verifyAttestationWithBindings(bundleJson, authority.manifestJson, fullExpected)
        assert.strictEqual(verified.result.status, "pass", verified.result.message)
        assert.strictEqual(verified.result.tier, "Endorsed")
        assert.deepStrictEqual(verified.result.warnings, [])
        assert.strictEqual(verified.proxyCaSha256, bindings.proxyCaSha256)

        // Mismatched expected bindings fail closed against the Go-emitted Azure bundle.
        for (const [override, pattern] of [
          [{ challenge: "wrong-nonce" }, /expected challenge/i],
          [{ proxyCaSha256: "ff".repeat(32) }, /proxy_ca_sha256/i],
          [{ settingsSha256: "ff".repeat(32) }, /settings_sha256/i],
          [{ vaultTlsSpkiSha256: "ff".repeat(32) }, /vault_tls_spki_sha256/i],
          [{ uiTlsSpkiSha256: "ff".repeat(32) }, /ui_tls_spki_sha256/i],
        ] as const) {
          const failed = verifyAttestationWithBindings(bundleJson, authority.manifestJson, {
            ...fullExpected,
            ...override,
          })
          assert.strictEqual(failed.result.status, "fail", `expected fail for ${JSON.stringify(override)}`)
          assert.match(failed.result.message, pattern)
        }
      } finally {
        rmSync(dir, { recursive: true, force: true })
        await sidecar.close()
      }
    },
    60_000,
  )
})
