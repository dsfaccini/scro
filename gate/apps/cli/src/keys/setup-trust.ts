import { execFile } from "node:child_process"
import { constants, type Stats } from "node:fs"
import { lstat, mkdir, open, readdir, readFile, readlink } from "node:fs/promises"
import { dirname, isAbsolute, join, normalize } from "node:path"
import { promisify } from "node:util"
import { Effect } from "effect"
import { displayPath } from "../intake/source"

const errorCode = (error: unknown) => error instanceof Error && "code" in error ? error.code : undefined
const run = promisify(execFile)

export interface PasswdEntry {
  readonly name: string
  readonly uid: number
  readonly gid: number
}

export interface GroupEntry {
  readonly name: string
  readonly gid: number
  readonly members: ReadonlyArray<string>
}

export interface GroupDatabase {
  readonly lookupGroup: (gid: number) => Promise<GroupEntry | undefined>
  readonly lookupUser: (uid: number) => Promise<PasswdEntry | undefined>
  readonly listUsers: () => Promise<ReadonlyArray<PasswdEntry> | undefined>
}

export interface SetupTrustOptions {
  readonly replacesBundle?: boolean
  readonly groupDatabase?: GroupDatabase
}

export const parseGroupLine = (line: string): GroupEntry | undefined => {
  const parts = line.replace(/\r$/, "").split(":")
  if (parts.length !== 4) return undefined
  const [name, , gidText, membersText] = parts
  if (name === undefined || name === "" || gidText === undefined || !/^\d+$/.test(gidText) || membersText === undefined) {
    return undefined
  }
  const gid = Number(gidText)
  if (!Number.isSafeInteger(gid)) return undefined
  const members = membersText === "" ? [] : membersText.split(",").filter((member) => member !== "")
  return { name, gid, members }
}

export const parsePasswdLine = (line: string): PasswdEntry | undefined => {
  const parts = line.replace(/\r$/, "").split(":")
  if (parts.length !== 7) return undefined
  const [name, , uidText, gidText] = parts
  if (
    name === undefined ||
    name === "" ||
    uidText === undefined ||
    gidText === undefined ||
    !/^\d+$/.test(uidText) ||
    !/^\d+$/.test(gidText)
  ) {
    return undefined
  }
  const uid = Number(uidText)
  const gid = Number(gidText)
  if (!Number.isSafeInteger(uid) || !Number.isSafeInteger(gid)) return undefined
  return { name, uid, gid }
}

const parsePasswdTable = (text: string): ReadonlyArray<PasswdEntry> | undefined => {
  const entries: Array<PasswdEntry> = []
  for (const raw of text.split("\n")) {
    if (raw.trim() === "") continue
    const parsed = parsePasswdLine(raw)
    if (parsed === undefined) return undefined
    entries.push(parsed)
  }
  return entries
}

const runGetent = async (
  args: ReadonlyArray<string>,
): Promise<{ readonly ok: true; readonly stdout: string } | { readonly ok: false; readonly missing: boolean }> => {
  try {
    const { stdout, stderr } = await run("getent", args, {
      env: { LC_ALL: "C", PATH: "/usr/bin:/bin" },
      timeout: 5_000,
    })
    if (stderr !== "") return { ok: false, missing: false }
    return { ok: true, stdout }
  } catch (error) {
    return { ok: false, missing: errorCode(error) === "ENOENT" }
  }
}

/** True only when NSS is absent (minimal containers) or resolves passwd and group strictly from local files. */
const nssUsesFilesOnly = async (): Promise<boolean> => {
  let text: string
  try {
    text = await readFile("/etc/nsswitch.conf", "utf8")
  } catch (error) {
    return errorCode(error) === "ENOENT"
  }
  for (const line of text.split("\n")) {
    const clean = line.replace(/#.*$/, "").trim()
    const match = /^(passwd|group):\s*(.+)$/.exec(clean)
    if (match === null) continue
    const sources = (match[2] ?? "").split(/\s+/).filter((source) => source !== "" && !source.startsWith("["))
    if (sources.length === 0 || sources.some((source) => source !== "files")) return false
  }
  return true
}

const readLocalPasswd = async (): Promise<ReadonlyArray<PasswdEntry> | undefined> => {
  if (!(await nssUsesFilesOnly())) return undefined
  const text = await readFile("/etc/passwd", "utf8").catch(() => undefined)
  return text === undefined ? undefined : parsePasswdTable(text)
}

const readLocalGroup = async (gid: number): Promise<GroupEntry | undefined> => {
  if (!(await nssUsesFilesOnly())) return undefined
  const text = await readFile("/etc/group", "utf8").catch(() => undefined)
  if (text === undefined) return undefined
  const matches: Array<GroupEntry> = []
  for (const raw of text.split("\n")) {
    if (raw.trim() === "") continue
    const parsed = parseGroupLine(raw)
    if (parsed === undefined) return undefined
    if (parsed.gid === gid) matches.push(parsed)
  }
  return matches.length === 1 ? matches[0] : undefined
}

const defaultGroupDatabase: GroupDatabase = {
  lookupGroup: async (gid) => {
    const res = await runGetent(["group", String(gid)])
    if (!res.ok) return res.missing ? readLocalGroup(gid) : undefined
    const lines = res.stdout.split("\n").filter((line) => line.trim() !== "")
    return lines.length === 1 && lines[0] !== undefined ? parseGroupLine(lines[0]) : undefined
  },
  lookupUser: async (uid) => {
    const res = await runGetent(["passwd", String(uid)])
    if (!res.ok) {
      if (!res.missing) return undefined
      const all = await readLocalPasswd()
      return all?.find((entry) => entry.uid === uid)
    }
    const lines = res.stdout.split("\n").filter((line) => line.trim() !== "")
    return lines.length === 1 && lines[0] !== undefined ? parsePasswdLine(lines[0]) : undefined
  },
  listUsers: async () => {
    const res = await runGetent(["passwd"])
    if (!res.ok) return res.missing ? readLocalPasswd() : undefined
    return parsePasswdTable(res.stdout)
  },
}

/**
 * Verifies that `gid` is a POSIX/Linux User Private Group belonging exclusively to `uid`:
 * `gid` is `uid`'s primary group, its name matches `uid`'s username (or `gid === uid` for a
 * regular user `uid >= 1000`), no other user has `gid` as their primary group, and no other
 * user appears in `gid`'s supplementary member list. Fails closed on missing or ambiguous data.
 */
export const isVerifiedUserPrivateGroup = (
  uid: number,
  gid: number,
  data: {
    readonly user: PasswdEntry | undefined
    readonly group: GroupEntry | undefined
    readonly allUsers: ReadonlyArray<PasswdEntry> | undefined
  },
): boolean => {
  if (data.user === undefined || data.group === undefined || data.allUsers === undefined || data.allUsers.length === 0) {
    return false
  }
  if (data.user.uid !== uid || data.group.gid !== gid) return false
  const ownerNames = new Set<string>([data.user.name])
  const ownerPrimaryGids = new Set<number>([data.user.gid])
  for (const entry of data.allUsers) {
    if (entry.uid === uid) {
      ownerNames.add(entry.name)
      ownerPrimaryGids.add(entry.gid)
    } else if (entry.gid === gid) {
      return false
    }
  }
  if (!ownerPrimaryGids.has(gid)) return false
  if (!ownerNames.has(data.group.name) && !(gid === uid && uid >= 1000)) return false
  return data.group.members.every((member) => ownerNames.has(member))
}

/** Whether `gid` is verified as a Linux User Private Group whose sole member is `uid`. */
export const isUserPrivateGroup = async (
  uid: number,
  gid: number,
  groupDatabase?: GroupDatabase,
): Promise<boolean> => {
  if (groupDatabase === undefined && process.platform !== "linux") return false
  const db = groupDatabase ?? defaultGroupDatabase
  const [group, allUsers] = await Promise.all([db.lookupGroup(gid), db.listUsers()])
  if (group === undefined || allUsers === undefined || allUsers.length === 0) return false
  const user = allUsers.find((entry) => entry.uid === uid) ?? (await db.lookupUser(uid))
  return isVerifiedUserPrivateGroup(uid, gid, { user, group, allUsers })
}

/**
 * Whether a directory grants write permission to any user other than `uid`.
 * World-write (`0o002`) is always refused. Group-write (`0o020`) is allowed only when the
 * directory is owned by `uid` and its group is verified as a sole-member User Private Group.
 */
export const isDirectoryWritableByOthers = async (
  info: Pick<Stats, "mode" | "uid" | "gid">,
  uid: number | undefined,
  checkPrivateGroup: (ownerUid: number, gid: number) => Promise<boolean> = isUserPrivateGroup,
): Promise<boolean> => {
  if ((info.mode & 0o002) !== 0) return true
  if ((info.mode & 0o020) === 0) return false
  if (uid === undefined || info.uid !== uid) return true
  return !(await checkPrivateGroup(uid, info.gid))
}

const safeUnquotedPath = /^[A-Za-z0-9._/@:+-]+$/
const singleQuote = (value: string) => `'${value.replace(/'/g, "'\\''")}'`

export const chmodTarget = (shown: string): string => {
  if (shown === "~") return "~"
  if (shown.startsWith("~/")) {
    const rest = shown.slice(2)
    return safeUnquotedPath.test(rest) ? shown : `~/${singleQuote(rest)}`
  }
  return safeUnquotedPath.test(shown) ? shown : singleQuote(shown)
}

const parentDirectoryWritableMessage = (shown: string): string =>
  `${shown} grants write permission to other users. Run chmod go-w ${chmodTarget(shown)}`

const hasChmodRemedy = (message: string): boolean => message.includes(". Run chmod go-w ")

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

const verify = async (
  info: Stats,
  home: string,
  path: string,
  directory: boolean,
  uid: number,
  refusedBits = 0o022,
  checkPrivateGroup: (ownerUid: number, gid: number) => Promise<boolean> = isUserPrivateGroup,
  isParentDir = false,
) => {
  const shown = displayPath(path, home)
  if (directory ? !info.isDirectory() : !info.isFile()) {
    throw new Error(`${shown} must be ${directory ? "a directory" : "a regular file"} without a symlink`)
  }
  if (info.uid !== uid) throw new Error(`${shown} must be owned by the current user`)
  if (directory) {
    if (await isDirectoryWritableByOthers(info, uid, checkPrivateGroup)) {
      throw new Error(
        isParentDir ? parentDirectoryWritableMessage(shown) : `${shown} grants write permission to the group or other users`,
      )
    }
    return
  }
  if ((info.mode & refusedBits) !== 0) throw new Error(`${shown} grants write permission to the group or other users`)
}

/** Walk from the root so each path component is protected before looking up the next. */
const verifyAncestors = async (
  home: string,
  uid: number,
  checkPrivateGroup: (ownerUid: number, gid: number) => Promise<boolean>,
) => {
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
      if (!protectedByStickyBit && (await isDirectoryWritableByOthers(info, uid, checkPrivateGroup))) {
        throw new Error(parentDirectoryWritableMessage(shown))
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
  await verify(info, home, path, false, uid, refusedBits)
  await verifyAcl(home, path)
  return true
}

export const verifyCertDirectory = async (
  home: string,
  dir: string,
  uid = ownerId(),
  checkPrivateGroup: (ownerUid: number, gid: number) => Promise<boolean> = isUserPrivateGroup,
): Promise<boolean> => {
  const info = await nodeAt(dir)
  if (info === undefined) return false
  await verify(info, home, dir, true, uid, 0o022, checkPrivateGroup)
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
  options: SetupTrustOptions = {},
): Promise<string | undefined> => {
  if (!isAbsolute(homePath) || homePath.split("/").includes("..")) throw new Error("HOME must be an absolute path without parent traversal")
  const home = normalize(homePath).replace(/\/+$/, "") || "/"
  const groupCache = new Map<string, Promise<boolean>>()
  const checkPrivateGroup = (ownerUid: number, gid: number): Promise<boolean> => {
    const key = `${ownerUid}:${gid}`
    const cached = groupCache.get(key)
    if (cached !== undefined) return cached
    const pending = isUserPrivateGroup(ownerUid, gid, options.groupDatabase)
    groupCache.set(key, pending)
    return pending
  }
  await verifyAncestors(home, uid, checkPrivateGroup)
  const homeInfo = await nodeAt(home)
  if (homeInfo === undefined) throw new Error("The home directory does not exist")
  await verify(homeInfo, home, home, true, uid, 0o022, checkPrivateGroup, true)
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
    const isParentDir = path === config
    await verify(info, home, path, true, uid, 0o022, checkPrivateGroup, isParentDir)
    await verifyAcl(home, path)
    if (path === dir && (info.mode & 0o7777) !== 0o700) {
      const handle = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
      try {
        const opened = await handle.stat()
        await verify(opened, home, path, true, uid, 0o022, checkPrivateGroup, false)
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
    await verifyCertDirectory(home, join(dir, target), uid, checkPrivateGroup)
  }
  return dir
}

export const setupTrustMessage = (error: unknown): string => {
  const message = error instanceof Error ? error.message : "Could not verify the scro config directory"
  if (hasChmodRemedy(message)) {
    return `${message}, then move ~/.config/scro aside and run scro setup env --connect with a fresh setup line from the vault page. For a forwarded machine, run scro setup forwarder again instead.`
  }
  return `${message}. Secure the reported path, move ~/.config/scro aside, then run scro setup env --connect with a fresh setup line from the vault page. For a forwarded machine, run scro setup forwarder again instead.`
}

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
    await verify(await handle.stat(), home, path, false, ownerId())
    await verifyAcl(home, path)
    return handle
  } catch (error) {
    await handle.close()
    throw error
  }
}
