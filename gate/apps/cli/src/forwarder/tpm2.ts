/**
 * Pure TypeScript TPM 2.0 `/dev/tpmrm0` client for non-exportable NIST P-256
 * machine keys on Linux (no external `tpm2-tools` binary required).
 *
 * Implements the minimal TPM 2.0 command set over the kernel resource manager:
 * - `TPM2_CreatePrimary` under `TPM_RH_OWNER` (ECC P-256 SRK storage parent)
 * - `TPM2_Create` (ECC P-256 ECDSA-SHA256 signing child with
 *   `FixedTPM | FixedParent | SensitiveDataOrigin | UserWithAuth | Sign`)
 * - `TPM2_Load` + `TPM2_Sign` (returns raw 64-byte IEEE P1363 `r || s`)
 * - `TPM2_FlushContext` (always flushes transient handles)
 */
import { createHash } from "node:crypto"
import { constants as fsConstants } from "node:fs"
import { access, type FileHandle, open } from "node:fs/promises"

// TPM2 constants (TCG TPM 2.0 Library Specification Part 2)
export const TPM_ST_NO_SESSIONS = 0x8001
export const TPM_ST_SESSIONS = 0x8002

export const TPM_CC_CREATE_PRIMARY = 0x00000131
export const TPM_CC_CREATE = 0x00000153
export const TPM_CC_LOAD = 0x00000157
export const TPM_CC_SIGN = 0x0000015d
export const TPM_CC_FLUSH_CONTEXT = 0x00000165

export const TPM_RH_OWNER = 0x40000001
export const TPM_RS_PW = 0x40000009

export const TPM_ALG_SHA256 = 0x000b
export const TPM_ALG_NULL = 0x0010
export const TPM_ALG_AES = 0x0006
export const TPM_ALG_CFB = 0x0043
export const TPM_ALG_ECDSA = 0x0018
export const TPM_ALG_ECC = 0x0023
export const TPM_ECC_NIST_P256 = 0x0003

// TPMA_OBJECT bitmask values
const OBJ_FIXED_TPM = 1 << 1
const OBJ_FIXED_PARENT = 1 << 4
const OBJ_SENSITIVE_DATA_ORIGIN = 1 << 5
const OBJ_USER_WITH_AUTH = 1 << 6
const OBJ_RESTRICTED = 1 << 16
const OBJ_DECRYPT = 1 << 17
const OBJ_SIGN_ENCRYPT = 1 << 18

const SRK_ATTRS = OBJ_FIXED_TPM | OBJ_FIXED_PARENT | OBJ_SENSITIVE_DATA_ORIGIN | OBJ_USER_WITH_AUTH | OBJ_RESTRICTED | OBJ_DECRYPT
const SIGN_KEY_ATTRS = OBJ_FIXED_TPM | OBJ_FIXED_PARENT | OBJ_SENSITIVE_DATA_ORIGIN | OBJ_USER_WITH_AUTH | OBJ_SIGN_ENCRYPT

// Fixed 26-byte DER SPKI prefix for uncompressed NIST P-256 public key (0x04 || X || Y).
const P256_SPKI_PREFIX = Buffer.from([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
])

export interface TpmTransport {
  readonly transceive: (command: Uint8Array) => Promise<Uint8Array>
  /**
   * Holds a single `/dev/tpmrm0` resource-manager file descriptor open for the
   * entire multi-command sequence (`CreatePrimary -> Create/Load -> Sign -> FlushContext`)
   * and serializes concurrent operations so closing the fd never flushes live
   * transient handles mid-operation.
   */
  readonly runSession?: <T>(fn: (transport: TpmTransport) => Promise<T>) => Promise<T>
}

export interface Tpm2KeyBlob {
  /** Raw `TPM2B_PRIVATE` payload (without the 2-byte length prefix). */
  readonly privateBytes: Buffer
  /** Raw `TPM2B_PUBLIC` payload (without the 2-byte length prefix). */
  readonly publicBytes: Buffer
  /** 91-byte DER SubjectPublicKeyInfo for NIST P-256. */
  readonly publicKeySpki: Buffer
}

export const defaultTpmDevicePath = "/dev/tpmrm0"

/** Returns true when `/dev/tpmrm0` exists and is readable + writable by this process. */
export const isTpm2Available = async (devicePath: string = defaultTpmDevicePath): Promise<boolean> => {
  try {
    await access(devicePath, fsConstants.R_OK | fsConstants.W_OK)
    return true
  } catch {
    return false
  }
}

const transceiveOnHandle = async (handle: FileHandle, command: Uint8Array): Promise<Uint8Array> => {
  let written = 0
  while (written < command.byteLength) {
    const res = await handle.write(command, written, command.byteLength - written)
    if (res.bytesWritten <= 0) throw new Error("TPM2 short write")
    written += res.bytesWritten
  }
  const buf = Buffer.alloc(4096)
  const res = await handle.read(buf, 0, buf.length, null)
  if (res.bytesRead < 10) throw new Error(`TPM2 response too short (${res.bytesRead} bytes)`)
  const respLen = buf.readUInt32BE(2)
  if (respLen < 10 || respLen > res.bytesRead) {
    throw new Error(`TPM2 response length mismatch (header=${respLen}, read=${res.bytesRead})`)
  }
  return Buffer.from(buf.subarray(0, respLen))
}

/**
 * Returns a serialized `/dev/tpmrm0` transport that keeps one open fd across
 * each `runSession` call so the kernel resource manager preserves transient
 * `0x80000000+` handles between `CreatePrimary`, `Create`/`Load`, `Sign`, and
 * `FlushContext`.
 */
export const deviceTpmTransport = (devicePath: string = defaultTpmDevicePath): TpmTransport => {
  let tail: Promise<void> = Promise.resolve()

  const runSession = <T>(fn: (transport: TpmTransport) => Promise<T>): Promise<T> => {
    const result = tail.then(async () => {
      const handle = await open(devicePath, "r+")
      try {
        const sessionTransport: TpmTransport = {
          transceive: (command) => transceiveOnHandle(handle, command),
        }
        return await fn(sessionTransport)
      } finally {
        await handle.close()
      }
    })
    tail = result.then(
      () => undefined,
      () => undefined,
    )
    return result
  }

  return {
    transceive: (command) => runSession((session) => session.transceive(command)),
    runSession,
  }
}

const withTpmSession = <T>(transport: TpmTransport, fn: (session: TpmTransport) => Promise<T>): Promise<T> =>
  transport.runSession !== undefined ? transport.runSession(fn) : fn(transport)

// ---- Binary marshaling helpers ----

const u16 = (n: number): Buffer => {
  const b = Buffer.alloc(2)
  b.writeUInt16BE(n, 0)
  return b
}

const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4)
  b.writeUInt32BE(n >>> 0, 0)
  return b
}

const tpm2b = (payload: Uint8Array): Buffer => Buffer.concat([u16(payload.byteLength), payload])

/** Builds an empty password authorization area (`TPM_RS_PW`, empty nonce, sessionAttributes=0, empty hmac). */
const emptyPasswordAuthArea = (): Buffer => {
  const session = Buffer.concat([u32(TPM_RS_PW), u16(0), Buffer.from([0x00]), u16(0)])
  return Buffer.concat([u32(session.length), session])
}

const buildCommand = (tag: number, cc: number, body: ReadonlyArray<Buffer>): Buffer => {
  const payload = Buffer.concat(body)
  return Buffer.concat([u16(tag), u32(10 + payload.length), u32(cc), payload])
}

const parseResponseHeader = (resp: Uint8Array, op: string): { readonly tag: number; readonly body: Buffer } => {
  const buf = Buffer.from(resp)
  if (buf.length < 10) throw new Error(`${op}: response truncated (${buf.length} bytes)`)
  const tag = buf.readUInt16BE(0)
  const size = buf.readUInt32BE(2)
  const rc = buf.readUInt32BE(6)
  if (size !== buf.length) throw new Error(`${op}: response size mismatch (${size} != ${buf.length})`)
  if (rc !== 0) throw new Error(`${op}: TPM2 error 0x${rc.toString(16).padStart(8, "0")}`)
  return { tag, body: buf.subarray(10) }
}

const readTpm2b = (buf: Buffer, offset: number, label: string): { readonly data: Buffer; readonly next: number } => {
  if (offset + 2 > buf.length) throw new Error(`TPM2 truncated length for ${label}`)
  const len = buf.readUInt16BE(offset)
  const start = offset + 2
  const end = start + len
  if (end > buf.length) throw new Error(`TPM2 truncated payload for ${label}`)
  return { data: Buffer.from(buf.subarray(start, end)), next: end }
}

const padCoord32 = (raw: Buffer): Buffer => {
  if (raw.length === 32) return raw
  if (raw.length > 32) {
    // Strip leading zero bytes if present; reject if significant bits exceed 32 bytes.
    const trimmed = raw.subarray(raw.length - 32)
    for (let i = 0; i < raw.length - 32; i++) {
      if (raw[i] !== 0) throw new Error(`TPM2 P-256 coordinate exceeds 32 bytes (${raw.length})`)
    }
    return Buffer.from(trimmed)
  }
  const out = Buffer.alloc(32)
  raw.copy(out, 32 - raw.length)
  return out
}

/**
 * Extracts a 91-byte DER P-256 SPKI from a raw `TPMT_PUBLIC` buffer (the payload
 * inside `TPM2B_PUBLIC`).
 */
export const spkiFromTpm2Public = (tpmtPublic: Uint8Array): Buffer => {
  const buf = Buffer.from(tpmtPublic)
  let off = 0
  if (buf.length < 10) throw new Error("TPM2 public area too short")
  const type = buf.readUInt16BE(off)
  off += 2
  if (type !== TPM_ALG_ECC) throw new Error(`TPM2 public key type is 0x${type.toString(16)}, expected ECC`)
  off += 2 // nameAlg
  off += 4 // objectAttributes
  const authPolicy = readTpm2b(buf, off, "authPolicy")
  off = authPolicy.next
  // TPMS_ECC_PARMS: symmetric (2B alg + optional), scheme (2B alg + optional), curveID (2B), kdf (2B alg)
  if (off + 2 > buf.length) throw new Error("TPM2 truncated ECC symmetric")
  const symAlg = buf.readUInt16BE(off)
  off += 2
  if (symAlg !== TPM_ALG_NULL) off += 4 // keyBits (2B) + mode (2B)
  if (off + 2 > buf.length) throw new Error("TPM2 truncated ECC scheme")
  const schemeAlg = buf.readUInt16BE(off)
  off += 2
  if (schemeAlg === TPM_ALG_ECDSA) off += 2 // hashAlg
  if (off + 4 > buf.length) throw new Error("TPM2 truncated ECC curve/kdf")
  const curveId = buf.readUInt16BE(off)
  off += 2
  if (curveId !== TPM_ECC_NIST_P256) throw new Error(`TPM2 ECC curve is 0x${curveId.toString(16)}, expected NIST P-256`)
  off += 2 // kdf scheme (TPM_ALG_NULL)
  // TPMS_ECC_POINT unique: x (TPM2B_ECC_PARAMETER) + y (TPM2B_ECC_PARAMETER)
  const x = readTpm2b(buf, off, "ecc.x")
  const y = readTpm2b(buf, x.next, "ecc.y")
  return Buffer.concat([P256_SPKI_PREFIX, Buffer.from([0x04]), padCoord32(x.data), padCoord32(y.data)])
}

/** Builds `TPM2B_PUBLIC` template for the Owner ECC P-256 SRK primary key. */
const srkPublicTemplate = (): Buffer =>
  tpm2b(
    Buffer.concat([
      u16(TPM_ALG_ECC),
      u16(TPM_ALG_SHA256),
      u32(SRK_ATTRS),
      u16(0), // authPolicy (empty)
      // TPMS_ECC_PARMS: AES-128-CFB symmetric, NULL scheme, NIST P-256, NULL KDF
      u16(TPM_ALG_AES),
      u16(128),
      u16(TPM_ALG_CFB),
      u16(TPM_ALG_NULL),
      u16(TPM_ECC_NIST_P256),
      u16(TPM_ALG_NULL),
      // Empty unique point (x=0, y=0)
      u16(0),
      u16(0),
    ]),
  )

/** Builds `TPM2B_PUBLIC` template for the non-exportable ECC P-256 ECDSA-SHA256 signing key. */
const signingKeyPublicTemplate = (): Buffer =>
  tpm2b(
    Buffer.concat([
      u16(TPM_ALG_ECC),
      u16(TPM_ALG_SHA256),
      u32(SIGN_KEY_ATTRS),
      u16(0), // authPolicy (empty)
      // TPMS_ECC_PARMS: NULL symmetric, ECDSA-SHA256 scheme, NIST P-256, NULL KDF
      u16(TPM_ALG_NULL),
      u16(TPM_ALG_ECDSA),
      u16(TPM_ALG_SHA256),
      u16(TPM_ECC_NIST_P256),
      u16(TPM_ALG_NULL),
      // Empty unique point
      u16(0),
      u16(0),
    ]),
  )

/** Builds an empty `TPM2B_SENSITIVE_CREATE` (empty userAuth, empty data). */
const emptySensitiveCreate = (): Buffer => tpm2b(Buffer.concat([u16(0), u16(0)]))

const flushContext = async (transport: TpmTransport, handle: number): Promise<void> => {
  try {
    const cmd = buildCommand(TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT, [u32(handle)])
    await transport.transceive(cmd)
  } catch {
    // best-effort cleanup of transient handle
  }
}

const createSrkPrimary = async (transport: TpmTransport): Promise<number> => {
  const cmd = buildCommand(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY, [
    u32(TPM_RH_OWNER),
    emptyPasswordAuthArea(),
    emptySensitiveCreate(),
    srkPublicTemplate(),
    u16(0), // outsideInfo
    u32(0), // creationPCR (count = 0)
  ])
  const resp = await transport.transceive(cmd)
  const { body } = parseResponseHeader(resp, "TPM2_CreatePrimary")
  if (body.length < 4) throw new Error("TPM2_CreatePrimary: missing handle")
  return body.readUInt32BE(0)
}

/** Creates a non-exportable NIST P-256 ECDSA-SHA256 signing key wrapped under the Owner SRK. */
export const tpm2CreateSigningKey = async (transport: TpmTransport = deviceTpmTransport()): Promise<Tpm2KeyBlob> =>
  withTpmSession(transport, async (session) => {
    const primary = await createSrkPrimary(session)
    try {
      const cmd = buildCommand(TPM_ST_SESSIONS, TPM_CC_CREATE, [
        u32(primary),
        emptyPasswordAuthArea(),
        emptySensitiveCreate(),
        signingKeyPublicTemplate(),
        u16(0), // outsideInfo
        u32(0), // creationPCR
      ])
      const resp = await session.transceive(cmd)
      const { body } = parseResponseHeader(resp, "TPM2_Create")
      // TPM_ST_SESSIONS response: parameterSize (4B) + outPrivate (TPM2B) + outPublic (TPM2B) + ...
      if (body.length < 4) throw new Error("TPM2_Create: missing parameterSize")
      let off = 4
      const priv = readTpm2b(body, off, "outPrivate")
      off = priv.next
      const pub = readTpm2b(body, off, "outPublic")
      const publicKeySpki = spkiFromTpm2Public(pub.data)
      return { privateBytes: priv.data, publicBytes: pub.data, publicKeySpki }
    } finally {
      await flushContext(session, primary)
    }
  })

/** Signs `message` (hashed with SHA-256) with a TPM2-wrapped P-256 key, returning 64-byte raw `r || s`. */
export const tpm2Sign = async (
  privateBytes: Uint8Array,
  publicBytes: Uint8Array,
  message: Uint8Array,
  transport: TpmTransport = deviceTpmTransport(),
): Promise<Buffer> =>
  withTpmSession(transport, async (session) => {
    const primary = await createSrkPrimary(session)
    let keyHandle: number | undefined
    try {
      const loadCmd = buildCommand(TPM_ST_SESSIONS, TPM_CC_LOAD, [
        u32(primary),
        emptyPasswordAuthArea(),
        tpm2b(privateBytes),
        tpm2b(publicBytes),
      ])
      const loadResp = await session.transceive(loadCmd)
      const { body: loadBody } = parseResponseHeader(loadResp, "TPM2_Load")
      if (loadBody.length < 4) throw new Error("TPM2_Load: missing handle")
      keyHandle = loadBody.readUInt32BE(0)

      const digest = createHash("sha256").update(message).digest()
      // TPMT_TK_HASHCHECK (null ticket): tag=TPM_ST_HASHCHECK (0x8024), hierarchy=TPM_RH_NULL (0x40000007), digest=empty
      const nullTicket = Buffer.concat([u16(0x8024), u32(0x40000007), u16(0)])
      const signCmd = buildCommand(TPM_ST_SESSIONS, TPM_CC_SIGN, [
        u32(keyHandle),
        emptyPasswordAuthArea(),
        tpm2b(digest),
        u16(TPM_ALG_NULL), // inScheme: use key's configured ECDSA-SHA256
        nullTicket,
      ])
      const signResp = await session.transceive(signCmd)
      const { body: signBody } = parseResponseHeader(signResp, "TPM2_Sign")
      if (signBody.length < 8) throw new Error("TPM2_Sign: response truncated")
      // parameterSize (4B) + TPMT_SIGNATURE: sigAlg (2B) + hashAlg (2B) + r (TPM2B) + s (TPM2B)
      let off = 4
      const sigAlg = signBody.readUInt16BE(off)
      off += 2
      if (sigAlg !== TPM_ALG_ECDSA) throw new Error(`TPM2_Sign: unexpected sigAlg 0x${sigAlg.toString(16)}`)
      off += 2 // hashAlg
      const r = readTpm2b(signBody, off, "signature.r")
      const s = readTpm2b(signBody, r.next, "signature.s")
      return Buffer.concat([padCoord32(r.data), padCoord32(s.data)])
    } finally {
      if (keyHandle !== undefined) await flushContext(session, keyHandle)
      await flushContext(session, primary)
    }
  })
