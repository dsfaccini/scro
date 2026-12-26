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
  readonly listGroups: () => Promise<ReadonlyArray<GroupEntry> | undefined>
  readonly listUsers: () => Promise<ReadonlyArray<PasswdEntry> | undefined>
}

export interface SetupTrustOptions {
  readonly replacesBundle?: boolean
  readonly groupDatabase?: GroupDatabase
  readonly checkNoLinuxAcl?: (dirPath: string) => Promise<boolean>
}

export type NssMode = "files-only" | "local-enumerable" | "unsafe"

const allowedNssActions = new Set([
  "success=return",
  "success=merge",
  "success=continue",
  "notfound=continue",
  "unavail=continue",
  "tryagain=continue",
])

const parseNssDirectiveValue = (rest: string): ReadonlySet<string> | undefined => {
  const sources = new Set<string>()
  let index = 0
  const len = rest.length
  while (index < len) {
    while (index < len && /\s/.test(rest[index] ?? "")) index++
    if (index >= len) break
    const ch = rest[index]
    if (ch === "]") return undefined
    if (ch === "[") {
      const close = rest.indexOf("]", index + 1)
      if (close === -1) return undefined
      const inner = rest.slice(index + 1, close).trim()
      if (inner === "" || inner.includes("[")) return undefined
      for (const item of inner.split(/\s+/)) {
        if (!allowedNssActions.has(item.toLowerCase())) return undefined
      }
      index = close + 1
      continue
    }
    let end = index
    while (end < len && !/\s/.test(rest[end] ?? "") && rest[end] !== "[" && rest[end] !== "]") end++
    const token = rest.slice(index, end)
    if (token !== "files" && token !== "systemd") return undefined
    sources.add(token)
    index = end
  }
  return sources.size > 0 ? sources : undefined
}

export const parseGroupLine = (line: string): GroupEntry | undefined => {
  const parts = line.replace(/\r$/, "").split(":")
  if (parts.length !== 4) return undefined
  const [name, , gidText, membersText] = parts
  if (
    name === undefined ||
    name === "" ||
    name.startsWith("+") ||
    name.startsWith("-") ||
    gidText === undefined ||
    !/^\d+$/.test(gidText) ||
    membersText === undefined
  ) {
    return undefined
  }
  const gid = Number(gidText)
  if (!Number.isSafeInteger(gid)) return undefined
  const members = membersText === "" ? [] : membersText.split(",").filter((member) => member !== "")
  if (members.some((member) => member.startsWith("+") || member.startsWith("-"))) return undefined
  return { name, gid, members }
}

export const parsePasswdLine = (line: string): PasswdEntry | undefined => {
  const parts = line.replace(/\r$/, "").split(":")
  if (parts.length !== 7) return undefined
  const [name, , uidText, gidText] = parts
  if (
    name === undefined ||
    name === "" ||
    name.startsWith("+") ||
    name.startsWith("-") ||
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

const parseGroupTable = (text: string): ReadonlyArray<GroupEntry> | undefined => {
  const entries: Array<GroupEntry> = []
  for (const raw of text.split("\n")) {
    if (raw.trim() === "") continue
    const parsed = parseGroupLine(raw)
    if (parsed === undefined) return undefined
    entries.push(parsed)
  }
  return entries
}

/**
 * Classifies `/etc/nsswitch.conf` for safe, complete local user/group enumeration.
 * Parses physical lines (matching glibc, which does not apply `\` line continuations),
 * requires `passwd:` and `group:` to list only `files`/`systemd` with enumeration-preserving
 * `[...]` actions, rejects `passwd_compat:`/`group_compat:` and duplicate directives, and
 * requires any `initgroups:` source to also appear in `group:`.
 */
export const parseNsswitch = (text: string): NssMode => {
  const seen = new Set<string>()
  let passwdSources: ReadonlySet<string> | undefined
  let groupSources: ReadonlySet<string> | undefined
  let initgroupsSources: ReadonlySet<string> | undefined

  for (const raw of text.replace(/\r/g, "").split("\n")) {
    const trimmed = raw.replace(/#.*$/, "").trim()
    if (trimmed === "") continue
    const match = /^(passwd|group|initgroups|passwd_compat|group_compat)\s*:(.*)$/.exec(trimmed)
    if (match === null) continue
    const key = match[1] ?? ""
    const rest = (match[2] ?? "").trim()
    if (key === "passwd_compat" || key === "group_compat") return "unsafe"
    if (seen.has(key)) return "unsafe"
    seen.add(key)
    const sources = parseNssDirectiveValue(rest)
    if (sources === undefined) return "unsafe"
    if (key === "passwd") passwdSources = sources
    else if (key === "group") groupSources = sources
    else initgroupsSources = sources
  }

  if (passwdSources === undefined || groupSources === undefined) return "unsafe"
  if (initgroupsSources !== undefined) {
    for (const source of initgroupsSources) {
      if (!groupSources.has(source)) return "unsafe"
    }
  }
  return passwdSources.has("systemd") || groupSources.has("systemd") ? "local-enumerable" : "files-only"
}

const readNssMode = async (): Promise<NssMode> => {
  let text: string
  try {
    text = await readFile("/etc/nsswitch.conf", "utf8")
  } catch (error) {
    // Minimal containers (e.g. Alpine/musl) often lack /etc/nsswitch.conf and read /etc/{passwd,group} directly.
    return errorCode(error) === "ENOENT" ? "files-only" : "unsafe"
  }
  return parseNsswitch(text)
}

const runGetent = async (args: ReadonlyArray<string>): Promise<string | undefined> => {
  try {
    const { stdout, stderr } = await run("getent", args, {
      env: { LC_ALL: "C", PATH: "/usr/bin:/bin" },
      timeout: 5_000,
    })
    return stderr === "" ? stdout : undefined
  } catch {
    return undefined
  }
}

const createDefaultGroupDatabase = (): GroupDatabase => {
  let nssModePromise: Promise<NssMode> | undefined
  const getNssMode = () => {
    nssModePromise ??= readNssMode()
    return nssModePromise
  }
  return {
    listGroups: async () => {
      const mode = await getNssMode()
      if (mode === "unsafe") return undefined
      if (mode === "files-only") {
        const text = await readFile("/etc/group", "utf8").catch(() => undefined)
        return text === undefined ? undefined : parseGroupTable(text)
      }
      const stdout = await runGetent(["group"])
      return stdout === undefined ? undefined : parseGroupTable(stdout)
    },
    listUsers: async () => {
      const mode = await getNssMode()
      if (mode === "unsafe") return undefined
      if (mode === "files-only") {
        const text = await readFile("/etc/passwd", "utf8").catch(() => undefined)
        return text === undefined ? undefined : parsePasswdTable(text)
      }
      const stdout = await runGetent(["passwd"])
      return stdout === undefined ? undefined : parsePasswdTable(stdout)
    },
  }
}

/**
 * Verifies that `gid` is a non-root POSIX/Linux User Private Group belonging exclusively to `uid`:
 * `uid` appears in `allUsers`, `gid` has exactly one record in `allGroups`, `gid` is `uid`'s
 * primary group, the group name matches `uid`'s username, no other UID shares `gid` or that
 * username, and no other user appears in `gid`'s supplementary member list. Fails closed on
 * missing, duplicate, or ambiguous data.
 */
export const isVerifiedUserPrivateGroup = (
  uid: number,
  gid: number,
  data: {
    readonly allGroups: ReadonlyArray<GroupEntry> | undefined
    readonly allUsers: ReadonlyArray<PasswdEntry> | undefined
  },
): boolean => {
  if (uid === 0 || gid === 0) return false
  if (data.allGroups === undefined || data.allGroups.length === 0 || data.allUsers === undefined || data.allUsers.length === 0) {
    return false
  }
  const matchingGroups = data.allGroups.filter((entry) => entry.gid === gid)
  if (matchingGroups.length !== 1) return false
  const group = matchingGroups[0]
  if (group === undefined) return false

  const ownerNames = new Set<string>()
  const ownerPrimaryGids = new Set<number>()
  for (const entry of data.allUsers) {
    if (entry.uid === uid) {
      ownerNames.add(entry.name)
      ownerPrimaryGids.add(entry.gid)
    } else if (entry.gid === gid) {
      return false
    }
  }
  if (ownerNames.size === 0 || !ownerPrimaryGids.has(gid)) return false
  if (data.allUsers.some((entry) => entry.uid !== uid && ownerNames.has(entry.name))) return false
  if (!ownerNames.has(group.name)) return false
  return group.members.every((member) => ownerNames.has(member))
}

/** Whether `gid` is verified as a Linux User Private Group whose sole member is `uid`. */
export const isUserPrivateGroup = async (
  uid: number,
  gid: number,
  groupDatabase?: GroupDatabase,
): Promise<boolean> => {
  if (groupDatabase === undefined && process.platform !== "linux") return false
  const db = groupDatabase ?? createDefaultGroupDatabase()
  const [allGroups, allUsers] = await Promise.all([db.listGroups(), db.listUsers()])
  return isVerifiedUserPrivateGroup(uid, gid, { allGroups, allUsers })
}

/** Creates a per-call memoized UPG checker sharing one user/group table read across directories. */
export const createPrivateGroupChecker = (
  groupDatabase?: GroupDatabase,
): ((ownerUid: number, gid: number) => Promise<boolean>) => {
  if (groupDatabase === undefined && process.platform !== "linux") {
    return async () => false
  }
  const db = groupDatabase ?? createDefaultGroupDatabase()
  let tablesPromise: Promise<{
    readonly allGroups: ReadonlyArray<GroupEntry> | undefined
    readonly allUsers: ReadonlyArray<PasswdEntry> | undefined
  }> | undefined
  const cache = new Map<string, Promise<boolean>>()
  return (ownerUid: number, gid: number): Promise<boolean> => {
    const key = `${ownerUid}:${gid}`
    const cached = cache.get(key)
    if (cached !== undefined) return cached
    tablesPromise ??= Promise.all([db.listGroups(), db.listUsers()]).then(([allGroups, allUsers]) => ({
      allGroups,
      allUsers,
    }))
    const pending = tablesPromise.then((tables) => isVerifiedUserPrivateGroup(ownerUid, gid, tables))
    cache.set(key, pending)
    return pending
  }
}

/**
 * Parses Linux `ls -ldq -- <path>` output: returns true only when the single directory mode
 * field has no extended POSIX ACL marker (`+`). Accepts plain (`drwxrwxr-x`) and SELinux-only
 * (`drwxrwxr-x.`) modes; fails closed on `+`, unexpected flags, or malformed/multi-line output.
 */
export const linuxListingHasNoExtendedAcl = (listing: string): boolean => {
  const lines = listing.replace(/\r/g, "").split("\n").filter((line) => line !== "")
  if (lines.length !== 1) return false
  const firstLine = lines[0]
  if (firstLine === undefined) return false
  const modeField = firstLine.split(/\s+/)[0]
  if (modeField === undefined) return false
  return /^d[rwxstST-]{9}\.?$/.test(modeField)
}

const hasNoLinuxExtendedAcl = async (dirPath: string): Promise<boolean> => {
  if (process.platform !== "linux") return true
  try {
    const { stdout, stderr } = await run("ls", ["-ldq", "--", dirPath], {
      env: { LC_ALL: "C", PATH: "/usr/bin:/bin" },
      timeout: 5_000,
    })
    if (stderr !== "") return false
    return linuxListingHasNoExtendedAcl(stdout)
  } catch {
    return false
  }
}

/**
 * Whether a directory grants write permission to any user other than `uid`.
 * World-write (`0o002`) is always refused. Group-write (`0o020`) is allowed only when the
 * directory is owned by `uid`, its group is verified as a sole-member User Private Group,
 * and on Linux it carries no extended POSIX ACL (where `stat.mode` `0o070` reflects `ACL_MASK`).
 */
export const isDirectoryWritableByOthers = async (
  info: Pick<Stats, "mode" | "uid" | "gid">,
  uid: number | undefined,
  dirPath: string,
  options?: {
    readonly checkPrivateGroup?: (ownerUid: number, gid: number) => Promise<boolean>
    readonly checkNoLinuxAcl?: (path: string) => Promise<boolean>
  },
): Promise<boolean> => {
  if ((info.mode & 0o002) !== 0) return true
  if ((info.mode & 0o020) === 0) return false
  if (uid === undefined || info.uid !== uid) return true
  const checkPrivateGroup = options?.checkPrivateGroup ?? isUserPrivateGroup
  if (!(await checkPrivateGroup(uid, info.gid))) return true
  const checkNoLinuxAcl = options?.checkNoLinuxAcl ?? hasNoLinuxExtendedAcl
  return !(await checkNoLinuxAcl(dirPath))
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

class ParentDirectoryWritableError extends Error {
  constructor(shown: string) {
    super(`${shown} grants write permission to other users. Run chmod go-w ${chmodTarget(shown)}`)
    this.name = "ParentDirectoryWritableError"
  }
}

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
  checkNoLinuxAcl?: (dirPath: string) => Promise<boolean>,
) => {
  const shown = displayPath(path, home)
  if (directory ? !info.isDirectory() : !info.isFile()) {
    throw new Error(`${shown} must be ${directory ? "a directory" : "a regular file"} without a symlink`)
  }
  if (info.uid !== uid) throw new Error(`${shown} must be owned by the current user`)
  if (directory) {
    if (
      await isDirectoryWritableByOthers(info, uid, path, {
        checkPrivateGroup,
        ...(checkNoLinuxAcl === undefined ? {} : { checkNoLinuxAcl }),
      })
    ) {
      if (isParentDir) throw new ParentDirectoryWritableError(shown)
      throw new Error(`${shown} grants write permission to the group or other users`)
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
  checkNoLinuxAcl?: (dirPath: string) => Promise<boolean>,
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
      if (
        !protectedByStickyBit &&
        (await isDirectoryWritableByOthers(info, uid, path, {
          checkPrivateGroup,
          ...(checkNoLinuxAcl === undefined ? {} : { checkNoLinuxAcl }),
        }))
      ) {
        throw new ParentDirectoryWritableError(shown)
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
  checkNoLinuxAcl?: (dirPath: string) => Promise<boolean>,
): Promise<boolean> => {
  const info = await nodeAt(dir)
  if (info === undefined) return false
  await verify(info, home, dir, true, uid, 0o022, checkPrivateGroup, false, checkNoLinuxAcl)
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
  const checkPrivateGroup = createPrivateGroupChecker(options.groupDatabase)
  await verifyAncestors(home, uid, checkPrivateGroup, options.checkNoLinuxAcl)
  const homeInfo = await nodeAt(home)
  if (homeInfo === undefined) throw new Error("The home directory does not exist")
  await verify(homeInfo, home, home, true, uid, 0o022, checkPrivateGroup, true, options.checkNoLinuxAcl)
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
    await verify(info, home, path, true, uid, 0o022, checkPrivateGroup, isParentDir, options.checkNoLinuxAcl)
    await verifyAcl(home, path)
    if (path === dir && (info.mode & 0o7777) !== 0o700) {
      const handle = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
      try {
        const opened = await handle.stat()
        await verify(opened, home, path, true, uid, 0o022, checkPrivateGroup, false, options.checkNoLinuxAcl)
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
    await verifyCertDirectory(home, join(dir, target), uid, checkPrivateGroup, options.checkNoLinuxAcl)
  }
  return dir
}

export const setupTrustMessage = (error: unknown): string => {
  const message = error instanceof Error ? error.message : "Could not verify the scro config directory"
  if (error instanceof ParentDirectoryWritableError) {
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
