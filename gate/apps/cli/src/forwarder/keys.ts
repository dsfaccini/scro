/**
 * Unified hardware/software P-256 machine key custody and TLS 1.3 CONNECT
 * key-proof builder (`Scro-Key-Proof`) for the scro token forwarder.
 *
 * Custody tiers:
 * - `secure_enclave`: macOS Secure Enclave via `libscro_se.dylib` (CryptoKit)
 * - `tpm2`: Linux TPM 2.0 via `/dev/tpmrm0`
 * - `forwarder`: software P-256 PKCS#8 key in mode-0600 file owned by `_scro`/`scro`
 *
 * Fail closed: if an enrolled `AgentTokenRecord` names a `key_tier` / `public_key`
 * / `key_file` and that key material is missing or mismatches `public_key`,
 * loading refuses rather than silently regenerating a new key.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject, sign as cryptoSign } from "node:crypto"
import { constants as fsConstants } from "node:fs"
import { open } from "node:fs/promises"
import { join } from "node:path"
import type { TLSSocket } from "node:tls"
import { Option, Schema } from "effect"
import { loadSecureEnclaveClient, type SecureEnclaveClient } from "./se"
import { deviceTpmTransport, isTpm2Available, spkiFromTpm2Public, tpm2CreateSigningKey, tpm2Sign, type TpmTransport } from "./tpm2"
import { type FileOwner, type KeyTier, KeyTierSchema, writeJsonAtomically } from "./store"

export { type KeyTier, KeyTierSchema }

export const KEY_PROOF_HEADER = "Scro-Key-Proof"
export const KEY_PROOF_EXPORTER_LABEL = "EXPORTER-scro-connect-v1"
export const KEY_PROOF_EXPORTER_LEN = 32
export const KEY_PROOF_DOMAIN = "scro/v1/connect-key\x00"
export const KEY_PROOF_H2_MUX_TARGET = "*"

const MACHINE_OFFER_CODE_DOMAIN = "scro/v1/machine-offer-code\x00"
const MACHINE_OFFER_POSSESS_DOMAIN = "scro/v1/machine-offer-possess\x00"

/** Stored on-disk key blob inside `<storeDir>/<agent>.key` (mode `0600`, `_scro`/`scro`). */
export const StoredKeyFileSchema = Schema.Union([
  Schema.Struct({
    key_tier: Schema.Literal("secure_enclave"),
    public_key_spki_b64: Schema.String,
    se_blob_b64: Schema.String,
  }),
  Schema.Struct({
    key_tier: Schema.Literal("tpm2"),
    public_key_spki_b64: Schema.String,
    tpm_private_b64: Schema.String,
    tpm_public_b64: Schema.String,
  }),
  Schema.Struct({
    key_tier: Schema.Literal("forwarder"),
    public_key_spki_b64: Schema.String,
    pkcs8_der_b64: Schema.String,
  }),
])
export type StoredKeyFile = typeof StoredKeyFileSchema.Type

export interface MachineKeySigner {
  readonly keyTier: KeyTier
  readonly publicKeySpki: Buffer
  readonly publicKeyB64Url: string
  readonly sign: (message: Uint8Array) => Promise<Buffer>
}

export interface KeyProofClaims {
  readonly instance_suffix?: string
  readonly ancestor_suffixes?: ReadonlyArray<string>
  readonly allowed_credential_ids?: ReadonlyArray<string>
  readonly expires_at?: number
  readonly display_hint?: string
}

const invisibleDisplayHintChar = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u
const whitespaceDisplayHintChar = /\s/u
const maxDisplayHintRunes = 80

/** Matches `store.SanitizeDisplayHint` in Go (`proxy/internal/store/jwt_trust.go`) rune-for-rune. */
export const sanitizeDisplayHint = (hint: string | undefined): string => {
  if (hint === undefined || hint === "") return ""
  let out = ""
  let runes = 0
  let prevSpace = true
  for (const ch of hint) {
    if (invisibleDisplayHintChar.test(ch)) continue
    if (whitespaceDisplayHintChar.test(ch)) {
      if (prevSpace) continue
      out += " "
      runes++
      prevSpace = true
    } else {
      out += ch
      runes++
      prevSpace = false
    }
    if (runes >= maxDisplayHintRunes) break
  }
  return out.endsWith(" ") ? out.slice(0, -1) : out
}

/** Matches `proxy.KeyProofCredScope` in Go: `"*"` when unrestricted, `"set:<sorted>"` when narrowed (including `"set:"` for empty). */
export const keyProofCredScope = (allowedCredentialIds: ReadonlyArray<string> | undefined): string => {
  if (allowedCredentialIds === undefined) return "*"
  const sorted = [...new Set(allowedCredentialIds)].sort()
  return `set:${sorted.join(",")}`
}

/** Matches `proxy.KeyProofMessage` byte-for-byte (`proxy/internal/proxy/keyproof.go`). */
export const keyProofMessage = (input: {
  readonly ekm: Uint8Array
  readonly tokenId: string
  readonly agentId: string
  readonly target: string
  readonly instanceSuffix?: string
  readonly ancestorSuffixes?: ReadonlyArray<string>
  readonly allowedCredentialIds?: ReadonlyArray<string>
  readonly expiresAt?: number
  readonly displayHint?: string
}): Buffer => {
  if (input.ekm.byteLength !== KEY_PROOF_EXPORTER_LEN) {
    throw new Error(`EKM must be ${KEY_PROOF_EXPORTER_LEN} bytes`)
  }
  const parts: Array<Buffer> = [
    Buffer.from(KEY_PROOF_DOMAIN, "utf8"),
    Buffer.from(input.ekm),
    Buffer.from(input.tokenId, "utf8"),
    Buffer.from([0]),
    Buffer.from(input.agentId.toLowerCase(), "utf8"),
    Buffer.from([0]),
    Buffer.from(input.target, "utf8"),
    Buffer.from([0]),
    Buffer.from(input.instanceSuffix ?? "", "utf8"),
    Buffer.from([0]),
    Buffer.from(keyProofCredScope(input.allowedCredentialIds), "utf8"),
    Buffer.from([0]),
    Buffer.from(String(input.expiresAt ?? 0), "utf8"),
    Buffer.from([0]),
    Buffer.from(sanitizeDisplayHint(input.displayHint), "utf8"),
  ]
  if (input.ancestorSuffixes !== undefined && input.ancestorSuffixes.length > 0) {
    parts.push(Buffer.from([0]), Buffer.from(input.ancestorSuffixes.join(","), "utf8"))
  }
  return Buffer.concat(parts)
}

/** Builds a `Scro-Key-Proof` header value: `v1.<b64u(sig)>[.<b64u(claimsJson)>]`. */
export const signKeyProofHeader = async (
  signer: Pick<MachineKeySigner, "sign">,
  input: {
    readonly ekm: Uint8Array
    readonly tokenId: string
    readonly agentId: string
    readonly target: string
    readonly claims?: KeyProofClaims
  },
): Promise<string> => {
  const c = input.claims
  const sanitizedHint = sanitizeDisplayHint(c?.display_hint)
  const sortedCreds = c?.allowed_credential_ids !== undefined ? [...new Set(c.allowed_credential_ids)].sort() : undefined
  const ancestors =
    c?.ancestor_suffixes !== undefined && c.ancestor_suffixes.length > 0 ? c.ancestor_suffixes : undefined
  const hasClaims =
    c !== undefined &&
    ((c.instance_suffix !== undefined && c.instance_suffix !== "") ||
      ancestors !== undefined ||
      sortedCreds !== undefined ||
      (c.expires_at !== undefined && c.expires_at !== 0) ||
      sanitizedHint !== "")

  let claimsEnc = ""
  if (hasClaims) {
    const payload: Record<string, unknown> = {}
    if (c.instance_suffix !== undefined && c.instance_suffix !== "") payload["instance_suffix"] = c.instance_suffix
    if (ancestors !== undefined) payload["ancestor_suffixes"] = ancestors
    if (sortedCreds !== undefined) payload["allowed_credential_ids"] = sortedCreds
    if (c.expires_at !== undefined && c.expires_at !== 0) payload["expires_at"] = c.expires_at
    if (sanitizedHint !== "") payload["display_hint"] = sanitizedHint
    claimsEnc = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url")
  }

  const msg = keyProofMessage({
    ekm: input.ekm,
    tokenId: input.tokenId,
    agentId: input.agentId,
    target: input.target,
    ...(c?.instance_suffix === undefined ? {} : { instanceSuffix: c.instance_suffix }),
    ...(ancestors === undefined ? {} : { ancestorSuffixes: ancestors }),
    ...(sortedCreds === undefined ? {} : { allowedCredentialIds: sortedCreds }),
    ...(c?.expires_at === undefined ? {} : { expiresAt: c.expires_at }),
    ...(sanitizedHint === "" ? {} : { displayHint: sanitizedHint }),
  })
  const sig = await signer.sign(msg)
  if (sig.byteLength !== 64) throw new Error(`key proof signature must be 64 bytes, got ${sig.byteLength}`)
  const sigEnc = sig.toString("base64url")
  return claimsEnc === "" ? `v1.${sigEnc}` : `v1.${sigEnc}.${claimsEnc}`
}

/** Extracts TLS 1.3 RFC 8446 §7.5 EKM from a connected TLS socket. */
export const exportConnectKeyingMaterial = (socket: TLSSocket): Buffer => {
  const proto = socket.getProtocol()
  if (proto !== "TLSv1.3") {
    throw new Error(`machine key proof requires TLS 1.3 (negotiated ${proto ?? "none"})`)
  }
  // In TLS 1.3 (RFC 8446 §7.5), absent context and empty context are identical (Hash("")).
  return socket.exportKeyingMaterial(KEY_PROOF_EXPORTER_LEN, KEY_PROOF_EXPORTER_LABEL, Buffer.alloc(0))
}

/** Matches `admin.MachineOfferCode` (`proxy/internal/admin/machine_offers.go`) byte-for-byte. */
export const machineOfferCode = (
  offerId: Uint8Array,
  pubKeySpki: Uint8Array,
  secretSha256: Uint8Array,
  replaceTokenId = "",
): string => {
  const sum = createHash("sha256")
    .update(MACHINE_OFFER_CODE_DOMAIN, "utf8")
    .update(offerId)
    .update(pubKeySpki)
    .update(secretSha256)
    .update(Buffer.from([0]))
    .update(replaceTokenId, "utf8")
    .digest()
  const n = sum.readUInt32BE(0) % 100_000_000
  const hi = String(Math.floor(n / 10_000)).padStart(4, "0")
  const lo = String(n % 10_000).padStart(4, "0")
  return `${hi} ${lo}`
}

/** Matches `admin.MachineOfferPossessMessage` (`proxy/internal/admin/machine_offers.go`) byte-for-byte. */
export const machineOfferPossessMessage = (input: {
  readonly challenge: Uint8Array
  readonly agentId: string
  readonly keyTier: KeyTier
  readonly secretSha256: Uint8Array
  readonly statusKeySha256: Uint8Array
  readonly replaceTokenId?: string
}): Buffer =>
  Buffer.concat([
    Buffer.from(MACHINE_OFFER_POSSESS_DOMAIN, "utf8"),
    Buffer.from(input.challenge),
    Buffer.from(input.agentId.toLowerCase(), "utf8"),
    Buffer.from([0]),
    Buffer.from(input.keyTier, "utf8"),
    Buffer.from([0]),
    Buffer.from(input.secretSha256),
    Buffer.from(input.statusKeySha256),
    Buffer.from([0]),
    Buffer.from(input.replaceTokenId ?? "", "utf8"),
  ])

/** Extracts the 11-character token ID from a `scro_<id>_<secret>` token string. */
export const tokenIdFromCapabilityToken = (token: string): string | undefined => {
  const match = /^scro_([A-Za-z0-9_-]{11})_/.exec(token)
  return match?.[1]
}

/** Software P-256 signer backed by a Node `KeyObject`. */
export const softwareSignerFromPrivateKey = (priv: KeyObject): MachineKeySigner => {
  const pub = createPublicKey(priv)
  const spki = pub.export({ type: "spki", format: "der" })
  const publicKeySpki = Buffer.isBuffer(spki) ? spki : Buffer.from(spki)
  return {
    keyTier: "forwarder",
    publicKeySpki,
    publicKeyB64Url: publicKeySpki.toString("base64url"),
    sign: async (message) =>
      cryptoSign("sha256", Buffer.from(message), { key: priv, dsaEncoding: "ieee-p1363" }),
  }
}

export interface KeyCustodyOptions {
  readonly platform?: string
  readonly seClient?: SecureEnclaveClient | null
  readonly tpmTransport?: TpmTransport | null
  readonly tpmDevicePath?: string
  readonly forceSoftware?: boolean
  readonly seLibPath?: string
  readonly requireRootOwnedSeLib?: boolean
}

/**
 * Generates a new P-256 machine key using the strongest custody tier available
 * on this host (`secure_enclave` on Apple Silicon macOS, `tpm2` on Linux with
 * `/dev/tpmrm0`, else `forwarder` software key).
 */
export const createMachineKey = async (
  options?: KeyCustodyOptions,
): Promise<{ readonly file: StoredKeyFile; readonly signer: MachineKeySigner }> => {
  const platform = options?.platform ?? process.platform
  if (options?.forceSoftware !== true) {
    if (platform === "darwin") {
      const se =
        options?.seClient !== undefined
          ? options.seClient
          : await loadSecureEnclaveClient({
              ...(options?.seLibPath === undefined ? {} : { libPath: options.seLibPath }),
              ...(options?.requireRootOwnedSeLib === undefined ? {} : { requireRootOwned: options.requireRootOwnedSeLib }),
              platform,
            })
      if (se !== null && se !== undefined && se.available()) {
        const created = se.createKey()
        const file: StoredKeyFile = {
          key_tier: "secure_enclave",
          public_key_spki_b64: created.publicKeySpki.toString("base64url"),
          se_blob_b64: created.blob.toString("base64url"),
        }
        const signer: MachineKeySigner = {
          keyTier: "secure_enclave",
          publicKeySpki: created.publicKeySpki,
          publicKeyB64Url: created.publicKeySpki.toString("base64url"),
          sign: async (msg) => se.sign(created.blob, msg),
        }
        return { file, signer }
      }
    }
    if (platform === "linux") {
      const hasTpm =
        options?.tpmTransport !== undefined
          ? options.tpmTransport !== null
          : await isTpm2Available(options?.tpmDevicePath)
      if (hasTpm) {
        const transport = options?.tpmTransport ?? deviceTpmTransport(options?.tpmDevicePath)
        const created = await tpm2CreateSigningKey(transport)
        const file: StoredKeyFile = {
          key_tier: "tpm2",
          public_key_spki_b64: created.publicKeySpki.toString("base64url"),
          tpm_private_b64: created.privateBytes.toString("base64url"),
          tpm_public_b64: created.publicBytes.toString("base64url"),
        }
        const signer: MachineKeySigner = {
          keyTier: "tpm2",
          publicKeySpki: created.publicKeySpki,
          publicKeyB64Url: created.publicKeySpki.toString("base64url"),
          sign: (msg) => tpm2Sign(created.privateBytes, created.publicBytes, msg, transport),
        }
        return { file, signer }
      }
    }
  }

  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" })
  const pkcs8Buf = Buffer.isBuffer(pkcs8) ? pkcs8 : Buffer.from(pkcs8)
  const signer = softwareSignerFromPrivateKey(privateKey)
  const file: StoredKeyFile = {
    key_tier: "forwarder",
    public_key_spki_b64: signer.publicKeyB64Url,
    pkcs8_der_b64: pkcs8Buf.toString("base64url"),
  }
  return { file, signer }
}

/** Writes `<storeDir>/<agent>.key` atomically with mode `0600` owned by `owner`. */
export const writeMachineKeyFile = (
  storeDir: string,
  agentId: string,
  file: StoredKeyFile,
  owner?: FileOwner,
) => writeJsonAtomically(join(storeDir, `${agentId.toLowerCase()}.key`), file, 0o600, owner)

/**
 * Loads an enrolled machine key file strictly without following symlinks and
 * verifies its tier and public key match the enrolled `AgentTokenRecord`.
 * Never regenerates a missing key (fails closed with an actionable error).
 */
export const loadMachineSigner = async (
  keyFilePath: string,
  expected: { readonly keyTier: KeyTier; readonly publicKeyB64Url: string },
  options?: KeyCustodyOptions,
): Promise<MachineKeySigner> => {
  let raw: string
  try {
    const handle = await open(keyFilePath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
    try {
      const st = await handle.stat()
      if (!st.isFile()) throw new Error(`${keyFilePath} is not a regular file`)
      raw = await handle.readFile("utf8")
    } finally {
      await handle.close()
    }
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error)
    throw new Error(
      `enrolled machine key file ${keyFilePath} is unavailable (${msg}); re-enroll this machine with sudo scro setup forwarder --enroll --replace`,
    )
  }

  const decoded = Schema.decodeUnknownOption(Schema.fromJsonString(StoredKeyFileSchema))(raw)
  if (Option.isNone(decoded)) {
    throw new Error(`enrolled machine key file ${keyFilePath} is corrupt; re-enroll this machine`)
  }
  const file = decoded.value
  if (file.key_tier !== expected.keyTier) {
    throw new Error(`machine key tier mismatch (record=${expected.keyTier}, file=${file.key_tier})`)
  }

  if (file.key_tier === "secure_enclave") {
    const se =
      options?.seClient !== undefined
        ? options.seClient
        : await loadSecureEnclaveClient({
            ...(options?.seLibPath === undefined ? {} : { libPath: options.seLibPath }),
            ...(options?.requireRootOwnedSeLib === undefined ? {} : { requireRootOwned: options.requireRootOwnedSeLib }),
            platform: options?.platform ?? process.platform,
          })
    if (se === null || se === undefined || !se.available()) {
      throw new Error("Secure Enclave helper is unavailable for enrolled secure_enclave machine key")
    }
    const blob = Buffer.from(file.se_blob_b64, "base64url")
    const spki = se.publicKeySpki(blob)
    if (spki.toString("base64url") !== expected.publicKeyB64Url) {
      throw new Error("Secure Enclave key public key does not match enrolled record")
    }
    return {
      keyTier: "secure_enclave",
      publicKeySpki: spki,
      publicKeyB64Url: spki.toString("base64url"),
      sign: async (msg) => se.sign(blob, msg),
    }
  }

  if (file.key_tier === "tpm2") {
    const privBytes = Buffer.from(file.tpm_private_b64, "base64url")
    const pubBytes = Buffer.from(file.tpm_public_b64, "base64url")
    const spki = spkiFromTpm2Public(pubBytes)
    if (spki.toString("base64url") !== expected.publicKeyB64Url) {
      throw new Error("TPM2 key public key does not match enrolled record")
    }
    const transport = options?.tpmTransport ?? deviceTpmTransport(options?.tpmDevicePath)
    return {
      keyTier: "tpm2",
      publicKeySpki: spki,
      publicKeyB64Url: spki.toString("base64url"),
      sign: (msg) => tpm2Sign(privBytes, pubBytes, msg, transport),
    }
  }

  const pkcs8 = Buffer.from(file.pkcs8_der_b64, "base64url")
  const privKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" })
  const signer = softwareSignerFromPrivateKey(privKey)
  if (signer.publicKeyB64Url !== expected.publicKeyB64Url) {
    throw new Error("software machine key public key does not match enrolled record")
  }
  return signer
}

/**
 * Best-effort Linux process hardening (`prctl(PR_SET_DUMPABLE, 0)`) to reduce
 * ptrace/core-dump exposure of software-tier machine keys.
 */
export const hardenForwarderProcess = async (): Promise<void> => {
  if (process.platform !== "linux") return
  try {
    const mod: unknown = await import("bun:ffi")
    if (typeof mod === "object" && mod !== null && "dlopen" in mod && typeof mod.dlopen === "function") {
      const dlopen = mod.dlopen
      const libc: unknown = dlopen("libc.so.6", {
        prctl: { args: ["i32", "u64", "u64", "u64", "u64"], returns: "i32" },
      })
      if (typeof libc === "object" && libc !== null && "symbols" in libc) {
        const syms = libc.symbols
        if (typeof syms === "object" && syms !== null && "prctl" in syms && typeof syms.prctl === "function") {
          // PR_SET_DUMPABLE = 4, value = 0
          syms.prctl(4, 0, 0, 0, 0)
        }
      }
    }
  } catch {
    // Non-fatal: LimitCORE=0 in systemd/launchd still protects core dumps.
  }
}
