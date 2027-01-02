import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { scroVersion } from "../lib/version"
import { setConfiguredAdmissionKeyFile } from "./config"
import {
  computeAdmissionAck,
  type DurableHealthRead,
  gateBootId,
  getGateHealthRevision,
  health,
  registerDurableHealthReader,
  resetGateHealthStateForTest,
  setGateHealthState,
} from "./health"
import { sha256Hex } from "./proxy-devices"

describe("health", () => {
  it("answers ok with the gate version, R21 discovery fields, and no-cache headers", async () => {
    resetGateHealthStateForTest()
    const response = health()
    assert.strictEqual(response.status, 200)
    assert.strictEqual(response.headers.get("cache-control"), "no-store")
    assert.strictEqual(response.headers.get("pragma"), "no-cache")
    assert.deepStrictEqual(await response.json(), {
      ok: true,
      version: scroVersion,
      r21_device_auth_v1: true,
      choice_cap_v1: true,
      capabilities: ["choice_cap_v1", "teardown_v1", "grant_durations_v1", "grant_group_v1"],
      boot_id: gateBootId,
      vault_id: null,
      mode: "uninitialized",
      enforcement_generation: "0",
    })
  })

  it("enforces fail-closed monotonic transitions and strict 0600 Gate-only admission key custody", () => {
    resetGateHealthStateForTest()
    const vaultId = sha256Hex("health-monotonic-vault")
    const dir = mkdtempSync(join(tmpdir(), "scro-health-test-"))
    const prevGate = process.env.SCRO_GATE_ADMISSION_KEY_FILE
    const prevProxy = process.env.SCRO_PROXY_ADMISSION_KEY_FILE
    try {
      // Inconsistent tuples MUST be rejected
      assert.throws(() => setGateHealthState({ vaultId: null, mode: "enforced", enforcementGeneration: "1" }))
      assert.throws(() => setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "0" }))
      assert.throws(() => setGateHealthState({ vaultId, mode: "staged", enforcementGeneration: "1" }))
      assert.throws(() => setGateHealthState({ vaultId, mode: "uninitialized", enforcementGeneration: "0" }))

      // Valid monotonic progression: uninitialized -> enforced gen 1 -> enforced gen 2
      setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "1" })
      setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "2" })

      // Downgrades and generation regressions MUST be refused — including via uninitialized or null-identity fenced detour!
      assert.throws(() => setGateHealthState({ vaultId, mode: "staged", enforcementGeneration: "0" }))
      assert.throws(() => setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "1" }))
      assert.throws(() => setGateHealthState({ vaultId: null, mode: "uninitialized", enforcementGeneration: "0" }))
      assert.throws(() => setGateHealthState({ vaultId: null, mode: "fenced", enforcementGeneration: "0" }))

      // Valid transition into fenced preserves vault_id and high-water mark and is STICKY:
      // same-generation `fenced -> enforced`, `fenced -> reset_pending`, and staged downgrades MUST fail closed!
      const preFenceRev = getGateHealthRevision()
      setGateHealthState({ vaultId, mode: "fenced", enforcementGeneration: "2" })
      assert.throws(() => setGateHealthState({ vaultId: null, mode: "uninitialized", enforcementGeneration: "0" }))
      assert.throws(() => setGateHealthState({ vaultId, mode: "staged", enforcementGeneration: "0" }))
      assert.throws(() => setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "1" }))
      assert.throws(() => setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "2" }))
      assert.throws(() => setGateHealthState({ vaultId, mode: "reset_pending", enforcementGeneration: "2" }))
      assert.throws(() =>
        setGateHealthState({ vaultId, mode: "fenced", enforcementGeneration: "2" }, { expectedRevision: preFenceRev }),
      )

      // Unverified vault_id replacement MUST be refused; verified replacement works while still remembering V1's watermark!
      const vaultId2 = sha256Hex("health-monotonic-vault-2")
      assert.throws(() => setGateHealthState({ vaultId: vaultId2, mode: "staged", enforcementGeneration: "0" }))
      assert.throws(() => setGateHealthState({ vaultId: vaultId2, mode: "enforced", enforcementGeneration: "1" }))
      setGateHealthState({ vaultId: vaultId2, mode: "enforced", enforcementGeneration: "1" }, { verifiedIdentityTransition: true })
      assert.throws(() => setGateHealthState({ vaultId, mode: "staged", enforcementGeneration: "0" }, { verifiedIdentityTransition: true }))
      assert.throws(() => setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "1" }, { verifiedIdentityTransition: true }))
      assert.throws(() => setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "2" }, { verifiedIdentityTransition: true }))
      // Advance V2 to generation 2 via verified transition and register matching durable reader for admission ack checks below
      setGateHealthState({ vaultId: vaultId2, mode: "enforced", enforcementGeneration: "2" })
      const unregisterV2 = registerDurableHealthReader(() => ({
        kind: "ok",
        snapshot: { vaultId: vaultId2, mode: "enforced", enforcementGeneration: "2" },
      }))

      // Proxy env var fallback MUST be ignored
      const keyBytes = Buffer.alloc(32, 0x33)
      const keyFile = join(dir, "admission.key")
      writeFileSync(keyFile, keyBytes, { mode: 0o600 })
      chmodSync(keyFile, 0o600)
      delete process.env.SCRO_GATE_ADMISSION_KEY_FILE
      process.env.SCRO_PROXY_ADMISSION_KEY_FILE = keyFile
      const validNonce = "YWRtLW5vbmNlLTAwMDAwMQ"
      const proxyOnlyResp = health({
        request: new Request("https://gate.example.com/api/health", { headers: { "x-scro-admission-nonce": validNonce } }),
      })
      assert.strictEqual(proxyOnlyResp.headers.get("x-scro-admission-ack"), null)

      // Dedicated SCRO_GATE_ADMISSION_KEY_FILE signs canonical B16 nonce
      process.env.SCRO_GATE_ADMISSION_KEY_FILE = keyFile
      const okResp = health({
        request: new Request("https://gate.example.com/api/health", { headers: { "x-scro-admission-nonce": validNonce } }),
      })
      assert.strictEqual(
        okResp.headers.get("x-scro-admission-ack"),
        computeAdmissionAck(new Uint8Array(keyBytes), "gate", gateBootId, validNonce, "2", "enforced", ""),
      )

      // Non-canonical B16 nonce (trailing non-zero bits or padding) MUST NOT produce an ack
      const nonCanonicalResp = health({
        request: new Request("https://gate.example.com/api/health", {
          headers: { "x-scro-admission-nonce": "YWRtLW5vbmNlLTAwMDAwMR" },
        }),
      })
      assert.strictEqual(nonCanonicalResp.headers.get("x-scro-admission-ack"), null)

      // Widening permissions off 0600 (both 0640 group-read and 0644 world-read) AFTER an earlier valid load MUST immediately refuse signing (no stale cache!)
      chmodSync(keyFile, 0o640)
      const groupResp = health({
        request: new Request("https://gate.example.com/api/health", { headers: { "x-scro-admission-nonce": validNonce } }),
      })
      assert.strictEqual(groupResp.headers.get("x-scro-admission-ack"), null)
      chmodSync(keyFile, 0o644)
      const looseResp = health({
        request: new Request("https://gate.example.com/api/health", { headers: { "x-scro-admission-nonce": validNonce } }),
      })
      assert.strictEqual(looseResp.headers.get("x-scro-admission-ack"), null)
      unregisterV2()
    } finally {
      if (prevGate === undefined) delete process.env.SCRO_GATE_ADMISSION_KEY_FILE
      else process.env.SCRO_GATE_ADMISSION_KEY_FILE = prevGate
      if (prevProxy === undefined) delete process.env.SCRO_PROXY_ADMISSION_KEY_FILE
      else process.env.SCRO_PROXY_ADMISSION_KEY_FILE = prevProxy
      resetGateHealthStateForTest()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("fails closed when durable health is missing, invalid, throwing, Vault-mismatched, or generation-regressed", async () => {
    resetGateHealthStateForTest()
    const vaultId = sha256Hex("durable-health-vault-1")
    const otherVaultId = sha256Hex("durable-health-vault-2")
    const dir = mkdtempSync(join(tmpdir(), "scro-health-durable-"))
    const prevGate = process.env.SCRO_GATE_ADMISSION_KEY_FILE
    try {
      const keyBytes = Buffer.alloc(32, 0x44)
      const keyFile = join(dir, "admission.key")
      writeFileSync(keyFile, keyBytes, { mode: 0o600 })
      chmodSync(keyFile, 0o600)
      process.env.SCRO_GATE_ADMISSION_KEY_FILE = keyFile
      const validNonce = "YWRtLW5vbmNlLTAwMDAwMQ"

      // Establish cached enforced generation 2 WITHOUT registering any durable reader yet.
      setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "2" })

      const checkHealth = () => {
        const res = health({
          request: new Request("https://gate.example.com/api/health", {
            headers: { "x-scro-admission-nonce": validNonce },
          }),
        })
        return { res, ack: res.headers.get("x-scro-admission-ack") }
      }

      const enforcedAck = computeAdmissionAck(new Uint8Array(keyBytes), "gate", gateBootId, validNonce, "2", "enforced", "")
      const fencedAck = computeAdmissionAck(new Uint8Array(keyBytes), "gate", gateBootId, validNonce, "2", "fenced", "")

      // 0. No durable reader registered: MUST fail closed (`fenced`), NEVER signing `enforced` from cache!
      const noReader = checkHealth()
      assert.strictEqual(noReader.ack, fencedAck)
      assert.notStrictEqual(noReader.ack, enforcedAck)

      let durableResult: DurableHealthRead | "throw" = {
        kind: "ok",
        snapshot: { vaultId, mode: "enforced", enforcementGeneration: "2" },
      }
      const unregister = registerDurableHealthReader(() => {
        if (durableResult === "throw") throw new Error("sqlite handle unreadable")
        return durableResult
      })

      // 1. Exact matching durable enforced tuple signs `enforced`.
      const ok = checkHealth()
      assert.strictEqual(ok.ack, enforcedAck)

      // 2. Missing durable row fails closed (`fenced`), NEVER signing `enforced` from cache.
      durableResult = { kind: "missing" }
      const missing = checkHealth()
      assert.strictEqual(missing.ack, fencedAck)
      assert.notStrictEqual(missing.ack, enforcedAck)

      // 3. Invalid durable read (e.g. failed DB handle open) fails closed (`fenced`).
      durableResult = { kind: "invalid", reason: "durable_db_open_failed" }
      const invalid = checkHealth()
      assert.strictEqual(invalid.ack, fencedAck)

      // 4. Throwing durable reader fails closed (`fenced`).
      durableResult = "throw"
      const thrown = checkHealth()
      assert.strictEqual(thrown.ack, fencedAck)

      // 5. Vault identity mismatch (different vault OR null) fails closed (`fenced`).
      durableResult = { kind: "ok", snapshot: { vaultId: otherVaultId, mode: "enforced", enforcementGeneration: "2" } }
      const wrongVault = checkHealth()
      assert.strictEqual(wrongVault.ack, fencedAck)

      durableResult = { kind: "ok", snapshot: { vaultId: null, mode: "uninitialized", enforcementGeneration: "0" } }
      const nullVault = checkHealth()
      assert.strictEqual(nullVault.ack, fencedAck)

      // 6. Generation regression (durable says enforced gen 1 while watermark is gen 2) fails closed (`fenced`),
      //    NEVER masking via Math.max back into `enforced` gen 2!
      durableResult = { kind: "ok", snapshot: { vaultId, mode: "enforced", enforcementGeneration: "1" } }
      const regressed = checkHealth()
      assert.strictEqual(regressed.ack, fencedAck)
      assert.notStrictEqual(regressed.ack, enforcedAck)

      // 7. Exact valid durable tuple recovers cleanly when transient read issue clears.
      durableResult = { kind: "ok", snapshot: { vaultId, mode: "enforced", enforcementGeneration: "2" } }
      const recovered = checkHealth()
      assert.strictEqual(recovered.ack, enforcedAck)

      // 8. After unregistering the durable reader, health MUST fail closed (`fenced`), NEVER falling back to cached `enforced`!
      unregister()
      const afterUnregister = checkHealth()
      assert.strictEqual(afterUnregister.ack, fencedAck)
      assert.notStrictEqual(afterUnregister.ack, enforcedAck)
    } finally {
      if (prevGate === undefined) delete process.env.SCRO_GATE_ADMISSION_KEY_FILE
      else process.env.SCRO_GATE_ADMISSION_KEY_FILE = prevGate
      resetGateHealthStateForTest()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("emits first-setup fence_witness_hash in (1, W) and immediately clears stale cached witness on (0, NULL) graduation", async () => {
    const dir = mkdtempSync(join(tmpdir(), "scro-health-genesis-"))
    const prevGate = process.env.SCRO_GATE_ADMISSION_KEY_FILE
    try {
      resetGateHealthStateForTest()
      const keyFile = join(dir, "gate-admission.key")
      const keyBytes = Buffer.alloc(32, 0x5c)
      writeFileSync(keyFile, keyBytes, { mode: 0o600 })
      chmodSync(keyFile, 0o600)
      process.env.SCRO_GATE_ADMISSION_KEY_FILE = keyFile
      const validNonce = "YWRtLW5vbmNlLTAwMDAwMg"
      const vaultId = sha256Hex("vault-genesis-health")
      const w1 = "a".repeat(64)
      const w2 = "b".repeat(64)

      let durableSnap: DurableHealthRead = {
        kind: "ok",
        snapshot: { vaultId, mode: "enforced", enforcementGeneration: "1", fenceWitnessHash: w1 },
      }
      const unregister = registerDurableHealthReader(() => durableSnap)
      try {
        // 1. (1, W1) advertises W1 and signs W1 in X-Scro-Admission-Ack.
        const r1 = health({
          request: new Request("https://gate.example.com/api/health", {
            headers: { "x-scro-admission-nonce": validNonce },
          }),
        })
        const decodeHealthBody = Schema.decodeUnknownSync(
          Schema.Struct({
            mode: Schema.String,
            fence_witness_hash: Schema.optionalKey(Schema.String),
          }),
        )
        const b1 = decodeHealthBody(JSON.parse(await r1.text()))
        assert.strictEqual(b1.mode, "enforced")
        assert.strictEqual(b1.fence_witness_hash, w1)
        assert.strictEqual(
          r1.headers.get("x-scro-admission-ack"),
          computeAdmissionAck(new Uint8Array(keyBytes), "gate", gateBootId, validNonce, "1", "enforced", w1),
        )

        // 2. Benign witness refresh W1 -> W2 updates advertised witness immediately.
        durableSnap = {
          kind: "ok",
          snapshot: { vaultId, mode: "enforced", enforcementGeneration: "1", fenceWitnessHash: w2 },
        }
        const r2 = health({
          request: new Request("https://gate.example.com/api/health", {
            headers: { "x-scro-admission-nonce": validNonce },
          }),
        })
        const b2 = decodeHealthBody(JSON.parse(await r2.text()))
        assert.strictEqual(b2.fence_witness_hash, w2)
        assert.strictEqual(
          r2.headers.get("x-scro-admission-ack"),
          computeAdmissionAck(new Uint8Array(keyBytes), "gate", gateBootId, validNonce, "1", "enforced", w2),
        )

        // 3. Graduation (1, W2) -> (0, NULL): durable snapshot omits fenceWitnessHash ->
        //    /api/health MUST omit fence_witness_hash (never leaking stale cached cur.fenceWitnessHash!).
        durableSnap = {
          kind: "ok",
          snapshot: { vaultId, mode: "enforced", enforcementGeneration: "1" },
        }
        const r3 = health({
          request: new Request("https://gate.example.com/api/health", {
            headers: { "x-scro-admission-nonce": validNonce },
          }),
        })
        const b3 = decodeHealthBody(JSON.parse(await r3.text()))
        assert.strictEqual(b3.mode, "enforced")
        assert.strictEqual(b3.fence_witness_hash, undefined)
        assert.strictEqual(
          r3.headers.get("x-scro-admission-ack"),
          computeAdmissionAck(new Uint8Array(keyBytes), "gate", gateBootId, validNonce, "1", "enforced", ""),
        )
      } finally {
        unregister()
      }
    } finally {
      if (prevGate === undefined) delete process.env.SCRO_GATE_ADMISSION_KEY_FILE
      else process.env.SCRO_GATE_ADMISSION_KEY_FILE = prevGate
      resetGateHealthStateForTest()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("honors explicit WebConfig admission key override including null disable", () => {
    resetGateHealthStateForTest()
    const vaultId = sha256Hex("webconfig-admission-vault")
    const dir = mkdtempSync(join(tmpdir(), "scro-health-webconfig-"))
    const prevGate = process.env.SCRO_GATE_ADMISSION_KEY_FILE
    try {
      const keyBytes = Buffer.alloc(32, 0x55)
      const keyFile = join(dir, "admission.key")
      writeFileSync(keyFile, keyBytes, { mode: 0o600 })
      chmodSync(keyFile, 0o600)
      setGateHealthState({ vaultId, mode: "enforced", enforcementGeneration: "1" })
      const unregister = registerDurableHealthReader(() => ({
        kind: "ok",
        snapshot: { vaultId, mode: "enforced", enforcementGeneration: "1" },
      }))
      try {
        const nonce = "YWRtLW5vbmNlLTAwMDAwMQ"
        // Explicit null from WebConfig disables signing even if process.env holds a key file.
        process.env.SCRO_GATE_ADMISSION_KEY_FILE = keyFile
        setConfiguredAdmissionKeyFile(null)
        const disabled = health({
          request: new Request("https://gate.example.com/api/health", {
            headers: { "x-scro-admission-nonce": nonce },
          }),
        })
        assert.strictEqual(disabled.headers.get("x-scro-admission-ack"), null)

        // Explicit path from WebConfig overrides process.env.
        delete process.env.SCRO_GATE_ADMISSION_KEY_FILE
        setConfiguredAdmissionKeyFile(keyFile)
        const enabled = health({
          request: new Request("https://gate.example.com/api/health", {
            headers: { "x-scro-admission-nonce": nonce },
          }),
        })
        assert.strictEqual(
          enabled.headers.get("x-scro-admission-ack"),
          computeAdmissionAck(new Uint8Array(keyBytes), "gate", gateBootId, nonce, "1", "enforced", ""),
        )
      } finally {
        unregister()
      }
    } finally {
      if (prevGate === undefined) delete process.env.SCRO_GATE_ADMISSION_KEY_FILE
      else process.env.SCRO_GATE_ADMISSION_KEY_FILE = prevGate
      resetGateHealthStateForTest()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
