import { createHash, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from "node:crypto"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { Socket } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createServer as createTlsServer, type TLSSocket } from "node:tls"
import { assert, describe, it } from "@effect/vitest"
import { openMachineOffer, normalizeVaultOrigin, waitForMachineOffer } from "./enroll"
import {
  createMachineKey,
  KEY_PROOF_EXPORTER_LABEL,
  KEY_PROOF_EXPORTER_LEN,
  keyProofCredScope,
  keyProofMessage,
  loadMachineSigner,
  machineOfferCode,
  machineOfferPossessMessage,
  sanitizeDisplayHint,
  writeMachineKeyFile,
} from "./keys"
import { startForwarderServer } from "./server"
import {
  endForwarderSession,
  isForwarderSessionUrl,
  listForwarderSessions,
  mintForwarderSession,
  parseCredentialRestriction,
  parseForwarderProxyUrl,
} from "./session-client"
import { parseProcNetTcpUid, sessionKeyProofClaims, SessionRegistry } from "./sessions"
import { parseEnrollProxyHostPort, renderForwarderSystemdUnit } from "./setup"
import { hashForwarderSecret, newForwarderSecret } from "./store"
import { runWithEnvFile, SelfCommand, withEnvFileLoaded } from "../run"
import { AgentMachine } from "../intake/source"
import {
  TPM_ALG_ECC,
  TPM_ALG_ECDSA,
  TPM_ALG_NULL,
  TPM_ALG_SHA256,
  TPM_CC_CREATE,
  TPM_CC_CREATE_PRIMARY,
  TPM_CC_FLUSH_CONTEXT,
  TPM_CC_LOAD,
  TPM_CC_SIGN,
  TPM_ECC_NIST_P256,
  TPM_ST_NO_SESSIONS,
  TPM_ST_SESSIONS,
  tpm2CreateSigningKey,
  tpm2Sign,
  type TpmTransport,
} from "./tpm2"
import { Effect } from "effect"

const u16 = (n: number) => {
  const b = Buffer.alloc(2)
  b.writeUInt16BE(n, 0)
  return b
}
const u32 = (n: number) => {
  const b = Buffer.alloc(4)
  b.writeUInt32BE(n >>> 0, 0)
  return b
}
const tpm2b = (payload: Buffer) => Buffer.concat([u16(payload.length), payload])

/**
 * In-memory mock TPM 2.0 resource manager (`/dev/tpmrm0`) implementing
 * CreatePrimary, Create, Load, Sign, FlushContext with real P-256 keys AND
 * kernel `tpm_space` semantics: closing a session flushes all live transient
 * handles (`0x80000000+`), so multi-command sequences fail with
 * `TPM_RC_REFERENCE_H0` (0x910) unless executed inside one `runSession`.
 */
const makeMockTpm2 = (): { readonly transport: TpmTransport; readonly flushed: Array<number>; readonly sessionCount: () => number } => {
  const primaries = new Set<number>()
  const keys = new Map<number, ReturnType<typeof generateKeyPairSync>["privateKey"]>()
  const blobs = new Map<string, ReturnType<typeof generateKeyPairSync>["privateKey"]>()
  const flushed: Array<number> = []
  let nextHandle = 0x80000001
  let sessionsOpened = 0

  const resp = (tag: number, rc: number, body: Buffer) => Buffer.concat([u16(tag), u32(10 + body.length), u32(rc), body])

  const flushAllTransient = () => {
    primaries.clear()
    keys.clear()
  }

  const handleCommand = async (cmdBytes: Uint8Array): Promise<Uint8Array> => {
    const cmd = Buffer.from(cmdBytes)
    const cc = cmd.readUInt32BE(6)
    if (cc === TPM_CC_CREATE_PRIMARY) {
      const handle = nextHandle++
      primaries.add(handle)
      return resp(TPM_ST_SESSIONS, 0, Buffer.concat([u32(handle), u32(0)]))
    }
    if (cc === TPM_CC_CREATE) {
      const parentHandle = cmd.readUInt32BE(10)
      if (!primaries.has(parentHandle)) return resp(TPM_ST_SESSIONS, 0x00000910, Buffer.alloc(0))
      const pair = generateKeyPairSync("ec", { namedCurve: "P-256" })
      const spki = pair.publicKey.export({ type: "spki", format: "der" })
      const spkiBuf = Buffer.isBuffer(spki) ? spki : Buffer.from(spki)
      const x = spkiBuf.subarray(spkiBuf.length - 64, spkiBuf.length - 32)
      const y = spkiBuf.subarray(spkiBuf.length - 32)
      const privBlob = Buffer.from(`wrapped-${nextHandle++}`, "utf8")
      blobs.set(privBlob.toString("hex"), pair.privateKey)
      const tpmtPublic = Buffer.concat([
        u16(TPM_ALG_ECC),
        u16(TPM_ALG_SHA256),
        u32(0x00040072),
        u16(0),
        u16(TPM_ALG_NULL),
        u16(TPM_ALG_ECDSA),
        u16(TPM_ALG_SHA256),
        u16(TPM_ECC_NIST_P256),
        u16(TPM_ALG_NULL),
        tpm2b(x),
        tpm2b(y),
      ])
      const params = Buffer.concat([tpm2b(privBlob), tpm2b(tpmtPublic)])
      return resp(TPM_ST_SESSIONS, 0, Buffer.concat([u32(params.length), params]))
    }
    if (cc === TPM_CC_LOAD) {
      const parentHandle = cmd.readUInt32BE(10)
      if (!primaries.has(parentHandle)) return resp(TPM_ST_SESSIONS, 0x00000910, Buffer.alloc(0))
      const authSize = cmd.readUInt32BE(14)
      const privOff = 18 + authSize
      const privLen = cmd.readUInt16BE(privOff)
      const privBlob = cmd.subarray(privOff + 2, privOff + 2 + privLen)
      const privKey = blobs.get(privBlob.toString("hex"))
      if (privKey === undefined) return resp(TPM_ST_SESSIONS, 0x000001df, Buffer.alloc(0))
      const handle = nextHandle++
      keys.set(handle, privKey)
      return resp(TPM_ST_SESSIONS, 0, Buffer.concat([u32(handle), u32(0)]))
    }
    if (cc === TPM_CC_SIGN) {
      const handle = cmd.readUInt32BE(10)
      const authSize = cmd.readUInt32BE(14)
      const digestOff = 18 + authSize
      const digestLen = cmd.readUInt16BE(digestOff)
      const digest = cmd.subarray(digestOff + 2, digestOff + 2 + digestLen)
      const privKey = keys.get(handle)
      if (privKey === undefined) return resp(TPM_ST_SESSIONS, 0x0000018b, Buffer.alloc(0))
      const sig = cryptoSign("sha256", digest, { key: privKey, dsaEncoding: "ieee-p1363" })
      const r = sig.subarray(0, 32)
      const s = sig.subarray(32, 64)
      const sigParam = Buffer.concat([u16(TPM_ALG_ECDSA), u16(TPM_ALG_SHA256), tpm2b(r), tpm2b(s)])
      return resp(TPM_ST_SESSIONS, 0, Buffer.concat([u32(sigParam.length), sigParam]))
    }
    if (cc === TPM_CC_FLUSH_CONTEXT) {
      const handle = cmd.readUInt32BE(10)
      flushed.push(handle)
      primaries.delete(handle)
      keys.delete(handle)
      return resp(TPM_ST_NO_SESSIONS, 0, Buffer.alloc(0))
    }
    return resp(TPM_ST_NO_SESSIONS, 0x00000143, Buffer.alloc(0))
  }

  const transport: TpmTransport = {
    transceive: async (cmdBytes) => {
      // Standalone call without runSession opens and closes its own tpm_space immediately.
      sessionsOpened++
      try {
        return await handleCommand(cmdBytes)
      } finally {
        flushAllTransient()
      }
    },
    runSession: async (fn) => {
      sessionsOpened++
      try {
        return await fn({ transceive: handleCommand })
      } finally {
        flushAllTransient()
      }
    },
  }
  return { transport, flushed, sessionCount: () => sessionsOpened }
}

/** Generates a self-signed TLS 1.3 cert for `127.0.0.1` via openssl for the local upstream stub test. */
const generateLoopbackTlsCert = async (dir: string): Promise<{ readonly keyPem: string; readonly certPem: string }> => {
  const { execFileSync } = await import("node:child_process")
  const keyPath = join(dir, "srv.key")
  const certPath = join(dir, "srv.crt")
  execFileSync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:P-256",
    "-nodes",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    "1",
    "-subj",
    "/CN=127.0.0.1",
    "-addext",
    "subjectAltName=IP:127.0.0.1",
  ], { stdio: "pipe" })
  const { readFile } = await import("node:fs/promises")
  return {
    keyPem: await readFile(keyPath, "utf8"),
    certPem: await readFile(certPath, "utf8"),
  }
}

describe("hardware key custody, TPM 2.0 protocol, forwarder sessions, and 1-tap enrollment", () => {
  it("TPM 2.0 pure-TS client uses one resource-manager session per operation and flushes handles", async () => {
    const mock = makeMockTpm2()
    const key = await tpm2CreateSigningKey(mock.transport)
    assert.strictEqual(key.publicKeySpki.length, 91)
    assert.strictEqual(mock.sessionCount(), 1)
    const pub = createPublicKey({ key: key.publicKeySpki, format: "der", type: "spki" })
    const msg = Buffer.from("scro-tpm2-test-message")
    const sig = await tpm2Sign(key.privateBytes, key.publicBytes, msg, mock.transport)
    assert.strictEqual(sig.length, 64)
    assert.strictEqual(mock.sessionCount(), 2)
    // Verify the mock's signature over SHA-256(msg) matches the extracted SPKI public key.
    const digest = createHash("sha256").update(msg).digest()
    assert.isTrue(cryptoVerify("sha256", digest, { key: pub, dsaEncoding: "ieee-p1363" }, sig))
    // Primary + child handles were flushed cleanly.
    assert.isAtLeast(mock.flushed.length, 3)

    // Without runSession, closing the fd after CreatePrimary flushes the SRK handle (TPM_RC_REFERENCE_H0).
    let noSessionErr = ""
    try {
      await tpm2CreateSigningKey({ transceive: mock.transport.transceive })
    } catch (e) {
      noSessionErr = e instanceof Error ? e.message : String(e)
    }
    assert.include(noSessionErr, "0x00000910")
  })

  it("sanitizeDisplayHint matches Go store.SanitizeDisplayHint on spaces, NBSP, zero-width, and 80-rune truncation", () => {
    assert.strictEqual(sanitizeDisplayHint("  hello   \u00a0\t  world \n "), "hello world")
    assert.strictEqual(sanitizeDisplayHint("zero\u200bwidth\ufeff\x00\x1btest"), "zerowidthtest")
    assert.strictEqual(sanitizeDisplayHint("\u2028line\u2029sep"), "linesep")
    // 80 Unicode code points (multi-byte emoji counts as 1 code point, not 2 UTF-16 code units).
    const eightyEmojis = "🚀".repeat(85)
    assert.strictEqual([...sanitizeDisplayHint(eightyEmojis)].length, 80)
    // Trailing space at the 80th rune is trimmed.
    const withTrailingSpace = `${"a".repeat(79)}   b`
    assert.strictEqual(sanitizeDisplayHint(withTrailingSpace), "a".repeat(79))
  })

  it("machine key loading fails closed when enrolled key file is missing or public key mismatches", async () => {
    const dir = await mkdtemp(join(tmpdir(), "scro-key-test-"))
    try {
      const created = await createMachineKey({ forceSoftware: true })
      assert.strictEqual(created.signer.keyTier, "forwarder")
      assert.strictEqual(created.signer.publicKeySpki.length, 91)

      await Effect.runPromise(writeMachineKeyFile(dir, "laptop", created.file))
      const loaded = await loadMachineSigner(join(dir, "laptop.key"), {
        keyTier: "forwarder",
        publicKeyB64Url: created.signer.publicKeyB64Url,
      })
      assert.strictEqual(loaded.publicKeyB64Url, created.signer.publicKeyB64Url)

      // Missing key file fails closed.
      let missingErr = ""
      try {
        await loadMachineSigner(join(dir, "missing.key"), {
          keyTier: "forwarder",
          publicKeyB64Url: created.signer.publicKeyB64Url,
        })
      } catch (e) {
        missingErr = e instanceof Error ? e.message : String(e)
      }
      assert.include(missingErr, "unavailable")

      // Public key mismatch fails closed.
      const other = await createMachineKey({ forceSoftware: true })
      let mismatchErr = ""
      try {
        await loadMachineSigner(join(dir, "laptop.key"), {
          keyTier: "forwarder",
          publicKeyB64Url: other.signer.publicKeyB64Url,
        })
      } catch (e) {
        mismatchErr = e instanceof Error ? e.message : String(e)
      }
      assert.include(mismatchErr, "does not match")
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it("distinguishes unrestricted vs empty credential set and rejects --only ''", () => {
    assert.strictEqual(keyProofCredScope(undefined), "*")
    assert.strictEqual(keyProofCredScope([]), "set:")
    assert.strictEqual(keyProofCredScope(["b", "a", "a"]), "set:a,b")

    assert.deepStrictEqual(parseCredentialRestriction(undefined, false), { ok: true })
    assert.deepStrictEqual(parseCredentialRestriction(undefined, true), { ok: true, allowedCredentialIds: [] })
    assert.deepStrictEqual(parseCredentialRestriction("gh-main, aws-dev", false), {
      ok: true,
      allowedCredentialIds: ["aws-dev", "gh-main"],
    })
    assert.isFalse(parseCredentialRestriction("", false).ok)
    assert.isFalse(parseCredentialRestriction("a,,b", false).ok)
    assert.isFalse(parseCredentialRestriction("gh-main", true).ok)
  })

  it("enforces monotonic session attenuation and parses Linux /proc/net/tcp* UIDs", () => {
    let nowMs = 1_700_000_000_000
    const reg = new SessionRegistry(() => nowMs)
    const rootInit = reg.mint("laptop", "gen1", undefined, {
      mode: "init",
      allowed_credential_ids: ["gh-main", "aws-dev"],
      ttl_seconds: 600,
      label: "orch",
    })
    assert.isTrue(rootInit.ok)
    if (!rootInit.ok) return
    const parent = reg.lookup("laptop", rootInit.secret, "gen1")
    assert.isDefined(parent)

    // Fork narrows to ["gh-main"] and shorter TTL -> succeeds in same group.
    const childOk = reg.mint("laptop", "gen1", parent, {
      mode: "fork",
      allowed_credential_ids: ["gh-main"],
      ttl_seconds: 300,
      label: "worker-1",
    })
    assert.isTrue(childOk.ok)
    if (childOk.ok) {
      assert.strictEqual(childOk.session.group_id, rootInit.session.group_id)
      assert.isDefined(childOk.session.member_id)
    }

    // Attempt to widen credentials -> 403.
    const widenCreds = reg.mint("laptop", "gen1", parent, {
      mode: "fork",
      allowed_credential_ids: ["gh-main", "prod-db"],
    })
    assert.isFalse(widenCreds.ok)
    if (!widenCreds.ok) assert.strictEqual(widenCreds.status, 403)

    // Attempt to extend TTL past parent -> 403.
    const widenTtl = reg.mint("laptop", "gen1", parent, {
      mode: "fork",
      ttl_seconds: 900,
    })
    assert.isFalse(widenTtl.ok)
    if (!widenTtl.ok) assert.strictEqual(widenTtl.status, 403)

    // Fork from a member keeps the same member_id (cannot escape a member block by minting a sibling m_new).
    if (childOk.ok) {
      const memberParent = reg.lookup("laptop", childOk.secret, "gen1")
      assert.isDefined(memberParent)
      const nestedFork = reg.mint("laptop", "gen1", memberParent, { mode: "fork", ttl_seconds: 120 })
      assert.isTrue(nestedFork.ok)
      if (nestedFork.ok) {
        assert.strictEqual(nestedFork.session.group_id, childOk.session.group_id)
        assert.strictEqual(nestedFork.session.member_id, childOk.session.member_id)
        assert.strictEqual(nestedFork.session.instance_suffix, childOk.session.instance_suffix)
      }
    }

    // Spawn starts a brand-new group, inherits parent credential restrictions, and carries ancestor_suffixes for block checks.
    const spawned = reg.mint("laptop", "gen1", parent, { mode: "spawn" })
    assert.isTrue(spawned.ok)
    if (spawned.ok) {
      assert.notStrictEqual(spawned.session.group_id, rootInit.session.group_id)
      assert.deepStrictEqual(spawned.session.allowed_credential_ids, ["aws-dev", "gh-main"])
      assert.deepStrictEqual(spawned.session.ancestor_suffixes, [rootInit.session.instance_suffix])
      const spawnedSess = reg.lookup("laptop", spawned.secret, "gen1")
      assert.isDefined(spawnedSess)
      if (spawnedSess !== undefined) {
        assert.deepStrictEqual(sessionKeyProofClaims(spawnedSess).ancestor_suffixes, [rootInit.session.instance_suffix])
      }
      // Nesting past depth 4 is refused with 403.
      let cur: ReturnType<SessionRegistry["lookup"]> = spawnedSess
      for (let d = 2; d <= 4; d++) {
        const next = reg.mint("laptop", "gen1", cur, { mode: "spawn" })
        assert.isTrue(next.ok)
        if (next.ok) cur = reg.lookup("laptop", next.secret, "gen1")
      }
      const tooDeep = reg.mint("laptop", "gen1", cur, { mode: "spawn" })
      assert.isFalse(tooDeep.ok)
      if (!tooDeep.ok) assert.strictEqual(tooDeep.status, 403)
    }

    // Token generation change clears all stale sessions.
    reg.sweep(new Map([["laptop", "gen2"]]))
    assert.isUndefined(reg.lookup("laptop", rootInit.secret, "gen2"))

    // Linux /proc/net/tcp IPv4, IPv6, and IPv4-mapped IPv6 parsing + socket state filtering.
    const procV4 = [
      "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
      "   0: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1001        0 12345",
      "   1: 0100007F:C351 0100007F:1F90 08 00000000:00000000 00:00000000 00000000  1003        0 12346",
      "   2: 0100007F:C352 0100007F:1F90 06 00000000:00000000 00:00000000 00000000  1004        0 12347",
      "   3: 0100007F:C353 0100007F:1F90 0A 00000000:00000000 00:00000000 00000000  1005        0 12348",
    ].join("\n")
    assert.strictEqual(parseProcNetTcpUid(procV4, false, "127.0.0.1", 0xc350, "127.0.0.1", 0x1f90), 1001)
    assert.strictEqual(parseProcNetTcpUid(procV4, false, "127.0.0.1", 0xc351, "127.0.0.1", 0x1f90), 1003)
    assert.isUndefined(parseProcNetTcpUid(procV4, false, "127.0.0.1", 0xc352, "127.0.0.1", 0x1f90))
    assert.isUndefined(parseProcNetTcpUid(procV4, false, "127.0.0.1", 0xc353, "127.0.0.1", 0x1f90))
    assert.isUndefined(parseProcNetTcpUid(procV4, false, "127.0.0.1", 9999, "127.0.0.1", 0x1f90))

    const procV6 = [
      "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid",
      "   0: 00000000000000000000000001000000:D431 00000000000000000000000001000000:1F90 01 00000000:00000000 00:00000000 00000000  1002",
      "   1: 0000000000000000FFFF00000100007F:D432 0000000000000000FFFF00000100007F:1F90 01 00000000:00000000 00:00000000 00000000  1006",
    ].join("\n")
    assert.strictEqual(parseProcNetTcpUid(procV6, true, "::1", 0xd431, "::1", 0x1f90), 1002)
    assert.strictEqual(parseProcNetTcpUid(procV6, true, "::ffff:127.0.0.1", 0xd432, "::ffff:127.0.0.1", 0x1f90), 1006)
    assert.strictEqual(parseProcNetTcpUid(procV6, true, "127.0.0.1", 0xd432, "127.0.0.1", 0x1f90), 1006)
  })

  it("forwarder signs TLS 1.3 EKM Scro-Key-Proof on CONNECT, mints sessions over loopback control, and enforces peer UID", async () => {
    const dir = await mkdtemp(join(tmpdir(), "scro-fw-hw-"))
    try {
      const { keyPem, certPem } = await generateLoopbackTlsCert(dir)
      const created = await createMachineKey({ forceSoftware: true })
      const pubKey = createPublicKey({ key: created.signer.publicKeySpki, format: "der", type: "spki" })
      const tokenId = "AAECAwQFBgc"
      const capToken = `scro_${tokenId}_supersecretvalue123456`
      const fwSecret = newForwarderSecret()

      await Effect.runPromise(writeMachineKeyFile(dir, "laptop", created.file))
      await writeFile(
        join(dir, "laptop.json"),
        JSON.stringify({
          agent_id: "laptop",
          proxy_host: "127.0.0.1",
          proxy_port: 0, // updated once TLS stub listens
          token: capToken,
          ca_pem: certPem,
          secret_sha256: hashForwarderSecret(fwSecret),
          user: "alice",
          key_tier: "forwarder",
          key_file: "laptop.key",
          public_key: created.signer.publicKeyB64Url,
          token_id: tokenId,
        }),
        { mode: 0o600 },
      )

      const verifiedConnects: Array<{ readonly target: string; readonly claims?: unknown }> = []

      const upstream = createTlsServer({ key: keyPem, cert: certPem, minVersion: "TLSv1.3" }, (tlsSock: TLSSocket) => {
        let buf = Buffer.alloc(0)
        tlsSock.on("data", (chunk: Buffer) => {
          buf = Buffer.concat([buf, chunk])
          const end = buf.indexOf("\r\n\r\n")
          if (end < 0) return
          const head = buf.subarray(0, end).toString("latin1").split("\r\n")
          const target = head[0]?.split(" ")[1] ?? ""
          const proofLine = head.find((l) => /^scro-key-proof:/i.test(l))
          assert.isDefined(proofLine)
          const proofVal = (proofLine ?? "").slice((proofLine ?? "").indexOf(":") + 1).trim()
          const parts = proofVal.split(".")
          assert.strictEqual(parts[0], "v1")
          const sig = Buffer.from(parts[1] ?? "", "base64url")
          let claims: {
            instance_suffix?: string
            allowed_credential_ids?: Array<string>
            expires_at?: number
            display_hint?: string
          } = {}
          if (parts[2] !== undefined) {
            claims = JSON.parse(Buffer.from(parts[2], "base64url").toString("utf8"))
          }
          const ekm = tlsSock.exportKeyingMaterial(KEY_PROOF_EXPORTER_LEN, KEY_PROOF_EXPORTER_LABEL, Buffer.alloc(0))
          const msg = keyProofMessage({
            ekm,
            tokenId,
            agentId: "laptop",
            target,
            ...(claims.instance_suffix === undefined ? {} : { instanceSuffix: claims.instance_suffix }),
            ...(claims.allowed_credential_ids === undefined ? {} : { allowedCredentialIds: claims.allowed_credential_ids }),
            ...(claims.expires_at === undefined ? {} : { expiresAt: claims.expires_at }),
            ...(claims.display_hint === undefined ? {} : { displayHint: claims.display_hint }),
          })
          const ok = cryptoVerify("sha256", msg, { key: pubKey, dsaEncoding: "ieee-p1363" }, sig)
          assert.isTrue(ok, "upstream TLS 1.3 EKM Scro-Key-Proof signature must verify")
          verifiedConnects.push({ target, claims })
          tlsSock.end("HTTP/1.1 200 Connection Established\r\n\r\n")
        })
      })

      await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", () => r()))
      const upAddr = upstream.address()
      const upPort = typeof upAddr === "object" && upAddr !== null ? upAddr.port : 0

      // Update proxy_port in laptop.json.
      await writeFile(
        join(dir, "laptop.json"),
        JSON.stringify({
          agent_id: "laptop",
          proxy_host: "127.0.0.1",
          proxy_port: upPort,
          token: capToken,
          ca_pem: certPem,
          secret_sha256: hashForwarderSecret(fwSecret),
          user: "alice",
          key_tier: "forwarder",
          key_file: "laptop.key",
          public_key: created.signer.publicKeyB64Url,
          token_id: tokenId,
        }),
        { mode: 0o600 },
      )

      let fakePeerUid = 1000
      const fw = await startForwarderServer({
        port: 0,
        storeDir: dir,
        ipv4Only: true,
        lookupPeerUid: async () => fakePeerUid,
        resolveUserUid: async (u) => (u === "alice" ? 1000 : 2000),
      })

      try {
        const rootEndpoint = parseForwarderProxyUrl(`http://laptop:${fwSecret}@localhost:${fw.port}`)
        assert.isDefined(rootEndpoint)
        if (rootEndpoint === undefined) return
        assert.isFalse(rootEndpoint.isSession)

        // Mint a zero-credential session over loopback control.
        const minted = await mintForwarderSession(rootEndpoint, {
          mode: "init",
          label: "worker-a",
          allowedCredentialIds: [],
          ttlSeconds: 300,
        })
        assert.isTrue(isForwarderSessionUrl(minted.proxy_url))
        assert.deepStrictEqual(minted.session.allowed_credential_ids, [])

        // List active sessions.
        const listed = await listForwarderSessions(rootEndpoint)
        assert.strictEqual(listed.sessions.length, 1)
        assert.strictEqual(listed.key_tier, "forwarder")

        // CONNECT through forwarder using the minted session secret -> upstream verifies TLS 1.3 EKM key proof + claims!
        const connectResp = await new Promise<string>((resolve) => {
          const s = new Socket()
          const chunks: Array<Buffer> = []
          s.on("data", (c: Buffer) => chunks.push(c))
          s.on("close", () => resolve(Buffer.concat(chunks).toString("utf8")))
          s.connect(fw.port, "127.0.0.1", () => {
            const auth = Buffer.from(`laptop:${minted.secret}`, "utf8").toString("base64")
            s.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`)
          })
        })
        assert.include(connectResp, "HTTP/1.1 200 Connection Established")
        assert.strictEqual(verifiedConnects.length, 1)
        assert.strictEqual(verifiedConnects[0]?.target, "api.github.com:443")
        assert.deepStrictEqual(verifiedConnects[0]?.claims, {
          instance_suffix: minted.session.instance_suffix,
          allowed_credential_ids: [],
          expires_at: minted.session.expires_at,
          display_hint: "worker-a",
        })

        // Wrong peer UID is rejected with 403.
        fakePeerUid = 9999
        const peerDenied = await new Promise<string>((resolve) => {
          const s = new Socket()
          const chunks: Array<Buffer> = []
          s.on("data", (c: Buffer) => chunks.push(c))
          s.on("close", () => resolve(Buffer.concat(chunks).toString("utf8")))
          s.connect(fw.port, "127.0.0.1", () => {
            const auth = Buffer.from(`laptop:${minted.secret}`, "utf8").toString("base64")
            s.write(`CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`)
          })
        })
        assert.include(peerDenied, "HTTP/1.1 403 Forbidden")
        fakePeerUid = 1000

        // End the session and verify it can no longer authenticate.
        const ended = await endForwarderSession(rootEndpoint, { all: true })
        assert.strictEqual(ended, 1)
        assert.strictEqual((await listForwarderSessions(rootEndpoint)).sessions.length, 0)
      } finally {
        await fw.close()
        await new Promise<void>((r) => upstream.close(() => r()))
      }
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it("1-tap enrollment verifies possession proof, matches 8-digit code, and assembles token locally", async () => {
    const created = await createMachineKey({ forceSoftware: true })
    const challenge = Buffer.alloc(32, 0x42)
    const offerId = Buffer.alloc(16, 0x11)
    let savedCode = ""
    let statusCalls = 0

    const mockFetch = async (url: string, init?: { readonly method?: string; readonly body?: string }) => {
      if (url.endsWith("/v1/machine-offers/challenge")) {
        return {
          status: 200,
          text: async () =>
            JSON.stringify({
              challenge: challenge.toString("base64url"),
              nonce: Buffer.alloc(16, 0xaa).toString("base64url"),
              expires_at: "2026-12-20T05:02:00Z",
            }),
        }
      }
      if (url.endsWith("/v1/machine-offers") && init?.method === "POST") {
        const req = JSON.parse(init.body ?? "{}")
        // Secret itself must NEVER be sent in the offer body!
        assert.isUndefined(req.token)
        assert.isUndefined(req.secret)
        const pubBytes = Buffer.from(req.public_key, "base64url")
        const secHash = Buffer.from(req.secret_sha256, "base64url")
        const statusHash = Buffer.from(req.status_key_sha256, "base64url")
        const proof = Buffer.from(req.proof, "base64url")
        const msg = machineOfferPossessMessage({
          challenge,
          agentId: req.agent_id,
          keyTier: req.key_tier,
          secretSha256: secHash,
          statusKeySha256: statusHash,
          ...(typeof req.replace_token_id === "string" ? { replaceTokenId: req.replace_token_id } : {}),
        })
        const pub = createPublicKey({ key: pubBytes, format: "der", type: "spki" })
        assert.isTrue(cryptoVerify("sha256", msg, { key: pub, dsaEncoding: "ieee-p1363" }, proof))
        savedCode = machineOfferCode(offerId, pubBytes, secHash, typeof req.replace_token_id === "string" ? req.replace_token_id : "")
        return {
          status: 201,
          text: async () =>
            JSON.stringify({
              offer_id: offerId.toString("base64url"),
              code: savedCode,
              expires_at: "2026-12-20T05:10:00Z",
            }),
        }
      }
      if (url.endsWith("/v1/machine-offers/status")) {
        statusCalls++
        if (statusCalls === 1) {
          return { status: 200, text: async () => JSON.stringify({ state: "offered", expires_at: "2026-12-20T05:10:00Z" }) }
        }
        return {
          status: 200,
          text: async () =>
            JSON.stringify({
              state: "admitted",
              token_id: "AAECAwQFBgc",
              agent_id: "laptop",
              expires_at: "2027-03-20T05:00:00Z",
              ca_sha256: "a".repeat(64),
              proxy_host: "proxy.example.com",
              proxy_port: 8443,
            }),
        }
      }
      return { status: 404, text: async () => "{}" }
    }

    const offer = await openMachineOffer({
      vaultUrl: "https://vault.example.com",
      agentId: "laptop",
      signer: created.signer,
      replaceTokenId: "OLDTOKEN123",
      fetchFn: mockFetch,
    })
    assert.strictEqual(offer.code, savedCode)
    // Changing replaceTokenId changes the verification code (replaceTokenId is bound into the code).
    assert.notStrictEqual(
      machineOfferCode(offerId, created.signer.publicKeySpki, createHash("sha256").update(offer.secretRaw).digest(), "OLDTOKEN123"),
      machineOfferCode(offerId, created.signer.publicKeySpki, createHash("sha256").update(offer.secretRaw).digest(), ""),
    )
    assert.strictEqual(offer.vaultLink, `https://vault.example.com/#machine-offer=${offerId.toString("base64url")}`)

    // normalizeVaultOrigin requires https:// except on loopback.
    assert.strictEqual(normalizeVaultOrigin("https://vault.example.com/foo"), "https://vault.example.com")
    assert.strictEqual(normalizeVaultOrigin("http://127.0.0.1:8443/"), "http://127.0.0.1:8443")
    let httpErr = ""
    try {
      normalizeVaultOrigin("http://vault.example.com")
    } catch (e) {
      httpErr = e instanceof Error ? e.message : String(e)
    }
    assert.include(httpErr, "https://")

    // parseEnrollProxyHostPort accepts HOST:PORT and refuses URLs/credentials.
    assert.deepStrictEqual(parseEnrollProxyHostPort("vault.example.com:8080"), { host: "vault.example.com", port: 8080 })
    assert.isString(parseEnrollProxyHostPort("https://agent:tok@vault.example.com:8080"))

    const admitted = await waitForMachineOffer({
      vaultUrl: "https://vault.example.com",
      offer,
      pollIntervalMs: 1,
      fetchFn: mockFetch,
      sleepFn: async () => undefined,
    })
    assert.strictEqual(admitted.tokenId, "AAECAwQFBgc")
    assert.strictEqual(admitted.token, `scro_AAECAwQFBgc_${offer.secretRaw.toString("base64url")}`)
    assert.strictEqual(admitted.proxyHost, "proxy.example.com")
    assert.strictEqual(admitted.proxyPort, 8443)
  })

  it("renders Linux systemd unit with tss/tpmrm0 only when tpm2 is true while preserving ProtectSystem=strict", () => {
    const plain = renderForwarderSystemdUnit({ user: "scro", group: "scro", binaryPath: "/opt/scro/scro", storeDir: "/var/lib/scro/tokens" })
    assert.include(plain, "ProtectSystem=strict")
    assert.notInclude(plain, "SupplementaryGroups=tss")
    assert.notInclude(plain, "/dev/tpmrm0")

    const withTpm = renderForwarderSystemdUnit({
      user: "scro",
      group: "scro",
      binaryPath: "/opt/scro/scro",
      storeDir: "/var/lib/scro/tokens",
      tpm2: true,
    })
    assert.include(withTpm, "ProtectSystem=strict")
    assert.include(withTpm, "SupplementaryGroups=tss")
    assert.include(withTpm, "DeviceAllow=/dev/tpmrm0 rw")
  })

  it("preserves scrofw_s_... across withEnvFileLoaded and refuses --agent switching inside a scoped session", async () => {
    const dir = await mkdtemp(join(tmpdir(), "scro-session-env-"))
    try {
      const { mkdir } = await import("node:fs/promises")
      const cfgDir = join(dir, ".config", "scro")
      await mkdir(cfgDir, { recursive: true, mode: 0o700 })
      const envPath = join(cfgDir, "env")
      await writeFile(
        envPath,
        'export HTTPS_PROXY=http://laptop:scrofw_rootsecret@localhost:41234\nexport https_proxy="$HTTPS_PROXY"\n',
        { mode: 0o600 },
      )
      const sessionProxy = "http://laptop:scrofw_s_scopedsecret@localhost:41234"
      const machineLayer = AgentMachine.of({
        home: dir,
        cwd: dir,
        etc: dir,
        env: { HOME: dir, PATH: process.env["PATH"] ?? "/usr/bin:/bin", HTTPS_PROXY: sessionProxy, https_proxy: sessionProxy },
      })

      // 1. runWithEnvFile refuses --agent <other> when already inside a scoped forwarder session.
      const switched = await Effect.runPromise(
        runWithEnvFile(["true"], "other-machine").pipe(
          Effect.provideService(AgentMachine, machineLayer),
          Effect.provideService(SelfCommand, SelfCommand.of({ argv: ["/bin/true"] })),
        ),
      )
      assert.strictEqual(switched._tag, "Refused")
      if (switched._tag === "Refused") assert.include(switched.reason, "scoped forwarder session")

      // 2. withEnvFileLoaded (used by `scro key release`) keeps scrofw_s_... instead of reverting to root scrofw_...
      const outPath = join(dir, "captured-proxy.txt")
      const captureScript = join(dir, "capture.sh")
      await writeFile(captureScript, `#!/bin/sh\nprintf '%s' "$HTTPS_PROXY" > "${outPath}"\n`, { mode: 0o755 })
      const code = await Effect.runPromise(
        withEnvFileLoaded(["key", "release", "github-main"], Effect.succeed(0)).pipe(
          Effect.provideService(AgentMachine, machineLayer),
          Effect.provideService(SelfCommand, SelfCommand.of({ argv: [captureScript] })),
        ),
      )
      assert.strictEqual(code, 0)
      const { readFile } = await import("node:fs/promises")
      assert.strictEqual(await readFile(outPath, "utf8"), sessionProxy)
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})
