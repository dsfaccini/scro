/**
 * The hashed certificate directory the env file's `SSL_CERT_DIR` line names
 * (C202, C248): `~/.config/scro/certs`, a link to `certs.<hash>`, which holds
 * the proxy CA as `<hash>.0`, the name OpenSSL looks it up by. The vault
 * page's setup command makes it with `mkdir -p`, `cp` and `ln -sfn`; `scro
 * setup env` makes the same from `~/.config/scro/ca.pem` whenever the env
 * file sets `SSL_CERT_DIR`, since a file rewritten by it may name a
 * directory no setup command made.
 */
import { createHash, randomBytes } from "node:crypto"
import { lstat, mkdir, readFile, readlink, rename, symlink, unlink } from "node:fs/promises"
import { dirname, join } from "node:path"
import { Effect } from "effect"
import { writeAtomically } from "../intake/rewrite"
import { verifyCertDirectory } from "./setup-trust"

export const certDirLine = 'export SSL_CERT_DIR="$HOME/.config/scro/certs"'

/** One DER element at `at`: its tag and where its content starts and ends, or `undefined` when it runs past `end`. */
const element = (der: Uint8Array, at: number, end: number) => {
  const tag = der[at]
  const first = der[at + 1]
  if (tag === undefined || first === undefined) return undefined
  let length = first
  let start = at + 2
  if (first & 0x80) {
    const bytes = first & 0x7f
    if (bytes < 1 || bytes > 3) return undefined
    length = 0
    for (let i = 0; i < bytes; i++) length = length * 256 + (der[start + i] ?? 0)
    start += bytes
  }
  return start + length > end ? undefined : { tag, start, end: start + length }
}

/** The elements in bytes `start` to `end`. */
const children = (der: Uint8Array, start: number, end: number) => {
  const out: Array<{ readonly tag: number; readonly at: number; readonly start: number; readonly end: number }> = []
  for (let at = start; at < end; ) {
    const e = element(der, at, end)
    if (e === undefined) return undefined
    out.push({ ...e, at })
    at = e.end
  }
  return out
}

const encodeLength = (n: number) => (n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff])
const tlv = (tag: number, content: Uint8Array) => Uint8Array.from([tag, ...encodeLength(content.length), ...content])
const concat = (parts: ReadonlyArray<Uint8Array>) => Uint8Array.from(parts.flatMap((p) => [...p]))

/** UTF8String, PrintableString and IA5String: the string types a proxy CA's subject holds. */
const stringTags = new Set([0x0c, 0x13, 0x16])

/**
 * OpenSSL's `X509_NAME_hash` of the certificate in `pem`, as the proxy
 * process computes it (`ca.CA.SubjectHash`): the first four bytes, little
 * endian, of the SHA-1 of the subject's canonical encoding, where each
 * attribute value is a UTF8String, lower case, with its white space trimmed
 * and collapsed. `undefined` when `pem` holds no certificate it can read.
 */
export const subjectHash = (pem: string): string | undefined => {
  const body = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/.exec(pem)?.[1]
  if (body === undefined) return undefined
  const der = Uint8Array.from(Buffer.from(body.replace(/\s/g, ""), "base64"))
  const cert = element(der, 0, der.length)
  const tbs = cert === undefined ? undefined : element(der, cert.start, cert.end)
  const fields = tbs === undefined ? undefined : children(der, tbs.start, tbs.end)
  if (fields === undefined) return undefined
  // version [0] is optional, then serial, signature, issuer, validity, subject.
  const subject = fields[(fields[0]?.tag === 0xa0 ? 1 : 0) + 4]
  const rdns = subject?.tag === 0x30 ? children(der, subject.start, subject.end) : undefined
  if (rdns === undefined) return undefined
  const sets: Array<Uint8Array> = []
  for (const rdn of rdns) {
    const atvs = rdn.tag === 0x31 ? children(der, rdn.start, rdn.end) : undefined
    if (atvs === undefined) return undefined
    const canonical: Array<Uint8Array> = []
    for (const atv of atvs) {
      const [oid, value, ...rest] = (atv.tag === 0x30 ? children(der, atv.start, atv.end) : undefined) ?? []
      if (oid?.tag !== 0x06 || value === undefined || !stringTags.has(value.tag) || rest.length > 0) return undefined
      const text = new TextDecoder().decode(der.subarray(value.start, value.end)).toLowerCase().split(/\s+/).filter((w) => w !== "").join(" ")
      canonical.push(tlv(0x30, concat([der.subarray(oid.at, oid.end), tlv(0x0c, new TextEncoder().encode(text))])))
    }
    sets.push(tlv(0x31, concat(canonical)))
  }
  return createHash("sha1").update(concat(sets)).digest().readUInt32LE(0).toString(16).padStart(8, "0")
}

export type CertDir =
  | { readonly _tag: "InPlace" }
  | { readonly _tag: "Written"; readonly hash: string }
  | { readonly _tag: "Failed"; readonly reason: string }

const errorCode = (error: unknown) => (error instanceof Error && "code" in error ? error.code : undefined)

/**
 * Makes `certs.<hash>/<hash>.0` in `dir`, `~/.config/scro`, a copy of its
 * `ca.pem`, and points the link `certs` at it, as the vault page's
 * `ln -sfn` does. A copy for another proxy CA stays in its own directory,
 * which nothing names any more.
 */
export const ensureCertDir = (dir: string): Effect.Effect<CertDir> =>
  Effect.promise(async (): Promise<CertDir> => {
    const pem = await readFile(join(dir, "ca.pem"), "utf8").catch(() => undefined)
    if (pem === undefined) return { _tag: "Failed", reason: "it found no proxy CA at ~/.config/scro/ca.pem" }
    const hash = subjectHash(pem)
    if (hash === undefined) return { _tag: "Failed", reason: "~/.config/scro/ca.pem holds no certificate it can read" }
    const name = `certs.${hash}`
    const copy = join(dir, name, `${hash}.0`)
    const link = join(dir, "certs")
    try {
      await verifyCertDirectory(dirname(dirname(dir)), join(dir, name))
    } catch (error) {
      return { _tag: "Failed", reason: error instanceof Error ? error.message : `~/.config/scro/${name} could not be verified` }
    }
    const linked = await readlink(link).catch(() => undefined)
    const held = await readFile(copy, "utf8").catch(() => undefined)
    if (linked === name && held === pem) return { _tag: "InPlace" }
    const existing = await lstat(link).then(
      (s) => (s.isSymbolicLink() ? "link" : "other"),
      (error: unknown) => (errorCode(error) === "ENOENT" ? "none" : "other"),
    )
    if (existing === "other") return { _tag: "Failed", reason: "~/.config/scro/certs is not a link, so it left it as it is" }
    try {
      await mkdir(join(dir, name), { recursive: true, mode: 0o700 })
      if (held !== pem) await writeAtomically(copy, new TextEncoder().encode(pem), 0o644, "ca")
      if (linked !== name) {
        const temp = join(dir, `.certs.scro-${randomBytes(6).toString("hex")}`)
        await symlink(name, temp)
        await rename(temp, link).catch(async (error: unknown) => {
          await unlink(temp).catch(() => undefined)
          throw error
        })
      }
    } catch {
      return { _tag: "Failed", reason: `~/.config/scro/${name} could not be written` }
    }
    return { _tag: "Written", hash }
  })
