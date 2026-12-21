/**
 * macOS Secure Enclave FFI bridge (`libscro_se.dylib`).
 *
 * Loads `libscro_se.dylib` dynamically via `bun:ffi` only on `darwin`,
 * verifying root ownership when loaded from the installed forwarder directory.
 * Returns `available: false` cleanly when running on non-macOS, inside a VM
 * without a Secure Enclave, or when the helper library is absent.
 */
import { existsSync } from "node:fs"
import { dirname, join } from "node:path"
import { checkRootOwnedPath } from "./store"

export interface SecureEnclaveKey {
  readonly blob: Buffer
  readonly publicKeySpki: Buffer
}

export interface SecureEnclaveClient {
  readonly available: () => boolean
  readonly createKey: () => SecureEnclaveKey
  readonly publicKeySpki: (blob: Uint8Array) => Buffer
  readonly sign: (blob: Uint8Array, message: Uint8Array) => Buffer
}

interface BunFfiModule {
  readonly dlopen: (
    path: string,
    symbols: Readonly<Record<string, { readonly args: ReadonlyArray<string>; readonly returns: string }>>,
  ) => { readonly symbols: Readonly<Record<string, (...args: ReadonlyArray<unknown>) => unknown>> }
  readonly ptr: (buf: ArrayBufferView) => number
  readonly toArrayBuffer: (pointer: number, byteOffset: number, byteLength: number) => ArrayBuffer
}

const ffiSpec = {
  scro_se_available: { args: [], returns: "i32" },
  scro_se_create: { args: ["ptr", "ptr", "ptr", "ptr"], returns: "i32" },
  scro_se_pubkey_spki: { args: ["ptr", "usize", "ptr", "ptr"], returns: "i32" },
  scro_se_sign: { args: ["ptr", "usize", "ptr", "usize", "ptr", "usize"], returns: "i32" },
  scro_se_free: { args: ["ptr"], returns: "void" },
} as const

const isBunFfi = (u: unknown): u is BunFfiModule =>
  typeof u === "object" &&
  u !== null &&
  "dlopen" in u &&
  typeof u.dlopen === "function" &&
  "ptr" in u &&
  typeof u.ptr === "function" &&
  "toArrayBuffer" in u &&
  typeof u.toArrayBuffer === "function"

const loadBunFfi = async (): Promise<BunFfiModule | undefined> => {
  try {
    // Dynamic import keeps Node-based test runners from failing at module load time.
    const mod: unknown = await import("bun:ffi")
    return isBunFfi(mod) ? mod : undefined
  } catch {
    return undefined
  }
}

export const defaultSecureEnclaveLibPath = "/Library/Application Support/scro/libscro_se.dylib"

/** Candidate locations for `libscro_se.dylib` beside the running binary or installed forwarder. */
export const candidateSecureEnclaveLibPaths = (execPath: string = process.execPath): ReadonlyArray<string> => {
  const override = process.env["SCRO_SE_LIB_PATH"]
  const list: Array<string> = []
  if (override !== undefined && override !== "") list.push(override)
  list.push(defaultSecureEnclaveLibPath)
  list.push(join(dirname(execPath), "libscro_se.dylib"))
  return list
}

const readPtrWord = (buf: BigUint64Array): number => Number(buf[0] ?? 0n)

/**
 * Loads the Secure Enclave FFI client from `libPath`. When `requireRootOwned`
 * is true (the default in production), refuses any dylib whose path or parent
 * directories are not root-owned and non-writable by group/others.
 */
export const loadSecureEnclaveClient = async (options?: {
  readonly libPath?: string
  readonly requireRootOwned?: boolean
  readonly platform?: string
}): Promise<SecureEnclaveClient | undefined> => {
  if ((options?.platform ?? process.platform) !== "darwin") return undefined
  const ffi = await loadBunFfi()
  if (ffi === undefined) return undefined

  const candidates = options?.libPath !== undefined ? [options.libPath] : candidateSecureEnclaveLibPaths()
  let chosen: string | undefined
  for (const p of candidates) {
    if (!existsSync(p)) continue
    if (options?.requireRootOwned !== false) {
      const err = await checkRootOwnedPath(p)
      if (err !== undefined) continue
    }
    chosen = p
    break
  }
  if (chosen === undefined) return undefined

  let lib: ReturnType<BunFfiModule["dlopen"]>
  try {
    lib = ffi.dlopen(chosen, ffiSpec)
  } catch {
    return undefined
  }

  const fnAvailable = lib.symbols["scro_se_available"]
  const fnCreate = lib.symbols["scro_se_create"]
  const fnPubKey = lib.symbols["scro_se_pubkey_spki"]
  const fnSign = lib.symbols["scro_se_sign"]
  const fnFree = lib.symbols["scro_se_free"]
  if (
    fnAvailable === undefined ||
    fnCreate === undefined ||
    fnPubKey === undefined ||
    fnSign === undefined ||
    fnFree === undefined
  ) {
    return undefined
  }

  const available = (): boolean => fnAvailable() === 1

  const copyAndFree = (rawPtr: number, len: number): Buffer => {
    if (rawPtr === 0 || len <= 0) throw new Error("Secure Enclave returned an empty buffer")
    try {
      const view = new Uint8Array(ffi.toArrayBuffer(rawPtr, 0, len))
      return Buffer.from(view)
    } finally {
      fnFree(rawPtr)
    }
  }

  const createKey = (): SecureEnclaveKey => {
    const outBlobPtr = new BigUint64Array(1)
    const outBlobLen = new BigUint64Array(1)
    const outPubPtr = new BigUint64Array(1)
    const outPubLen = new BigUint64Array(1)
    const rc = fnCreate(ffi.ptr(outBlobPtr), ffi.ptr(outBlobLen), ffi.ptr(outPubPtr), ffi.ptr(outPubLen))
    if (rc !== 0) {
      throw new Error(`Secure Enclave key creation failed (rc=${String(rc)})`)
    }
    const blob = copyAndFree(readPtrWord(outBlobPtr), readPtrWord(outBlobLen))
    const publicKeySpki = copyAndFree(readPtrWord(outPubPtr), readPtrWord(outPubLen))
    return { blob, publicKeySpki }
  }

  const publicKeySpki = (blob: Uint8Array): Buffer => {
    const outPubPtr = new BigUint64Array(1)
    const outPubLen = new BigUint64Array(1)
    const rc = fnPubKey(ffi.ptr(blob), blob.byteLength, ffi.ptr(outPubPtr), ffi.ptr(outPubLen))
    if (rc !== 0) {
      throw new Error(`Secure Enclave public key read failed (rc=${String(rc)})`)
    }
    return copyAndFree(readPtrWord(outPubPtr), readPtrWord(outPubLen))
  }

  const sign = (blob: Uint8Array, message: Uint8Array): Buffer => {
    const sigOut = new Uint8Array(64)
    const msgBuf = message.byteLength > 0 ? message : new Uint8Array(1)
    const rc = fnSign(ffi.ptr(blob), blob.byteLength, ffi.ptr(msgBuf), message.byteLength, ffi.ptr(sigOut), 64)
    if (rc !== 0) {
      throw new Error(`Secure Enclave signing failed (rc=${String(rc)})`)
    }
    return Buffer.from(sigOut)
  }

  return { available, createKey, publicKeySpki, sign }
}
