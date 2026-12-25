import { execFile } from "node:child_process"
import { constants, type Stats } from "node:fs"
import { lstat, mkdir, open, readdir, readlink } from "node:fs/promises"
import { dirname, isAbsolute, join, normalize } from "node:path"
import { promisify } from "node:util"
import { Effect } from "effect"
import { displayPath } from "../intake/source"

const errorCode = (error: unknown) => error instanceof Error && "code" in error ? error.code : undefined
const run = promisify(execFile)

/** A macOS ACL can grant access independently of the mode. Allow deny-only ACLs. */
export const aclOnlyDenies = (listing: string): boolean => {
  const [mode, ...entries] = listing.trimEnd().split("\n")
  if (mode === undefined || !/^[-dl][rwxstST-]{9}[+@ ]/.test(mode)) return false
  if (entries.length === 0) return mode[10] !== "+"
  return entries.every((line) => /^\s*\d+: .+ deny [a-z_]+(?:,[a-z_]+)*$/.test(line))
}

const verifyAcl = async (home: string, path: string) => {
  if (process.platform !== "darwin") return
  const shown = displayPath(path, home)
  const result = await run("/bin/ls", ["-ldebP", path], { env: { LC_ALL: "C" } }).catch(() => undefined)
  if (result === undefined || result.stderr !== "") throw new Error(`Could not verify access control entries for ${shown}`)
  if (!aclOnlyDenies(result.stdout)) throw new Error(`${shown} must have no granting access control entries`)
}

const ownerId = (): number => {
  const uid = process.geteuid?.()
  if (uid === undefined) throw new Error("Could not verify the current user's ownership of the scro config directory")
  return uid
}

const nodeAt = async (path: string): Promise<Stats | undefined> => {
  try {
    return await lstat(path)
  } catch (error) {
    if (errorCode(error) === "ENOENT") return undefined
    throw error
  }
}

const verify = (info: Stats, home: string, path: string, directory: boolean, uid: number, refusedBits = 0o022) => {
  const shown = displayPath(path, home)
  if (directory ? !info.isDirectory() : !info.isFile()) {
    throw new Error(`${shown} must be ${directory ? "a directory" : "a regular file"} without a symlink`)
  }
  if (info.uid !== uid) throw new Error(`${shown} must be owned by the current user`)
  if ((info.mode & refusedBits) !== 0) throw new Error(`${shown} grants write permission to the group or other users`)
}

/** Walk from the root so each path component is protected before looking up the next. */
const verifyAncestors = async (home: string, uid: number) => {
  let path = "/"
  let links = 0
  const remaining = dirname(home).split("/")
  while (true) {
    const info = await nodeAt(path)
    const shown = displayPath(path, home)
    if (info === undefined || (info.uid !== 0 && info.uid !== uid)) throw new Error(`${shown} must be owned by root or the current user`)
    await verifyAcl(home, path)
    if (info.isSymbolicLink()) {
      if (++links > 40) throw new Error("Too many symbolic links in the path to HOME")
      const target = await readlink(path)
      path = isAbsolute(target) ? "/" : dirname(path)
      remaining.unshift(...target.split("/"))
    } else {
      if (!info.isDirectory()) throw new Error(`${shown} must be a directory`)
      // The Linux sticky bit protects the next owned entry in directories such as /tmp.
      const protectedByStickyBit = process.platform === "linux" && (info.mode & 0o1000) !== 0
      if ((info.mode & 0o022) !== 0 && !protectedByStickyBit) {
        throw new Error(`${shown} grants write permission to the group or other users`)
      }
    }
    while (remaining[0] === "" || remaining[0] === ".") remaining.shift()
    const next = remaining.shift()
    if (next === undefined) return
    path = join(path, next)
  }
}

/** Check metadata before a setup path is read. A missing file is handled by the caller. */
export const verifySetupFile = async (home: string, path: string, uid = ownerId(), refusedBits = 0o022): Promise<boolean> => {
  const info = await nodeAt(path)
  if (info === undefined) return false
  verify(info, home, path, false, uid, refusedBits)
  await verifyAcl(home, path)
  return true
}

export const verifyCertDirectory = async (home: string, dir: string, uid = ownerId()): Promise<boolean> => {
  const info = await nodeAt(dir)
  if (info === undefined) return false
  verify(info, home, dir, true, uid)
  await verifyAcl(home, dir)
  for (const name of await readdir(dir)) await verifySetupFile(home, join(dir, name), uid)
  return true
}

/**
 * Whether the group can write `ca-bundle.pem`. Env files of CLIs before v0.11.0 left the bundle at the
 * shell's umask, so a umask of 0002 made it 0664.
 */
export const hasGroupWritableBundle = async (dir: string): Promise<boolean> =>
  (((await nodeAt(join(dir, "ca-bundle.pem")))?.mode ?? 0) & 0o020) !== 0

/**
 * Verifies the user-owned trust directory before reading its files or using their paths.
 * `replacesBundle` accepts a `ca-bundle.pem` its group can write: pass it only for ops that never read
 * that bundle, so forwarder setup can go on to rebuild it.
 */
export const prepareSetupDirectory = async (
  homePath: string,
  create = false,
  uid = ownerId(),
  options: { readonly replacesBundle?: boolean } = {},
): Promise<string | undefined> => {
  if (!isAbsolute(homePath) || homePath.split("/").includes("..")) throw new Error("HOME must be an absolute path without parent traversal")
  const home = normalize(homePath).replace(/\/+$/, "") || "/"
  await verifyAncestors(home, uid)
  const homeInfo = await nodeAt(home)
  if (homeInfo === undefined) throw new Error("The home directory does not exist")
  verify(homeInfo, home, home, true, uid)
  await verifyAcl(home, home)
  const config = join(home, ".config")
  const dir = join(config, "scro")
  for (const path of [config, dir]) {
    let info = await nodeAt(path)
    if (info === undefined && create) {
      await mkdir(path, { mode: 0o700 }).catch((error: unknown) => {
        if (errorCode(error) !== "EEXIST") throw error
      })
      info = await nodeAt(path)
    }
    if (info === undefined) return undefined
    verify(info, home, path, true, uid)
    await verifyAcl(home, path)
    if (path === dir && (info.mode & 0o7777) !== 0o700) {
      const handle = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
      try {
        const opened = await handle.stat()
        verify(opened, home, path, true, uid)
        if (opened.dev !== info.dev || opened.ino !== info.ino) throw new Error("The scro config directory changed during verification")
        await handle.chmod(0o700)
      } finally {
        await handle.close()
      }
    }
  }
  await verifySetupFile(home, join(dir, "ca.pem"), uid)
  await verifySetupFile(home, join(dir, "ca-bundle.pem"), uid, options.replacesBundle === true ? 0o002 : 0o022)
  const certs = join(dir, "certs")
  const link = await nodeAt(certs)
  if (link !== undefined) {
    if (!link.isSymbolicLink() || link.uid !== uid) throw new Error("~/.config/scro/certs must be a link owned by the current user")
    await verifyAcl(home, certs)
    const target = await readlink(certs)
    if (!/^certs\.[0-9a-f]{8}$/.test(target)) throw new Error("~/.config/scro/certs must point to a hashed certificate directory inside ~/.config/scro")
    await verifyCertDirectory(home, join(dir, target), uid)
  }
  return dir
}

export const setupTrustMessage = (error: unknown): string =>
  `${error instanceof Error ? error.message : "Could not verify the scro config directory"}. Secure the reported path, move ~/.config/scro aside, then run scro setup env --connect with a fresh setup line from the vault page. For a forwarded machine, run scro setup forwarder again instead.`

export const trustSetup = (home: string, create = false) =>
  Effect.tryPromise({ try: () => prepareSetupDirectory(home, create), catch: setupTrustMessage })

/** The shell may only source an owned env file beside the verified trust files. */
export const trustEnvFile = (home: string, path: string) =>
  Effect.tryPromise({
    try: () => {
      if (dirname(path) !== join(home, ".config", "scro")) throw new Error("The env file must be in ~/.config/scro")
      return verifySetupFile(home, path)
    },
    catch: setupTrustMessage,
  })

/** Opens the env file inside the verified directory and checks the object the shell will read. */
export const openTrustedEnvFile = async (home: string, path: string) => {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    verify(await handle.stat(), home, path, false, ownerId())
    await verifyAcl(home, path)
    return handle
  } catch (error) {
    await handle.close()
    throw error
  }
}
