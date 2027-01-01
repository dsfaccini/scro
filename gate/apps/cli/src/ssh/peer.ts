/**
 * Who opened a connection to scro's SSH agent: the peer's process id, its
 * parent and its command line. All of it is a hint the person reads, never
 * something scro decides by.
 */
import { execFile } from "node:child_process"
import { readFile } from "node:fs/promises"
import { isIP, type Socket } from "node:net"

type PeerPidOf = (fd: number) => number | undefined
type FfiCall = (...args: ReadonlyArray<unknown>) => unknown

interface FfiModule {
  readonly dlopen: (
    path: string,
    symbols: Readonly<Record<string, { readonly args: ReadonlyArray<string>; readonly returns: string }>>,
  ) => { readonly symbols: Readonly<Record<string, FfiCall>> }
  readonly ptr: (buf: ArrayBufferView) => number
}

const isFfi = (u: unknown): u is FfiModule =>
  typeof u === "object" && u !== null && "dlopen" in u && typeof u.dlopen === "function" && "ptr" in u && typeof u.ptr === "function"

/** One function of a system library, where this runtime can call it. */
const systemCall = async (lib: string, name: string, args: ReadonlyArray<string>): Promise<{ readonly call: FfiCall; readonly ptr: FfiModule["ptr"] } | undefined> => {
  try {
    // Dynamic import keeps Node-based test runners from failing at module load time.
    const ffi: unknown = await import("bun:ffi")
    if (!isFfi(ffi)) return undefined
    const call = ffi.dlopen(lib, { [name]: { args, returns: "i32" } }).symbols[name]
    return call === undefined ? undefined : { call, ptr: ffi.ptr }
  } catch {
    return undefined
  }
}

const darwinSystem = "/usr/lib/libSystem.B.dylib"

/** `getsockopt` for the peer's process id: `LOCAL_PEERPID` on macOS, `SO_PEERCRED` on Linux. */
const peerPidReader = async (): Promise<PeerPidOf> => {
  const none: PeerPidOf = () => undefined
  const option =
    process.platform === "darwin"
      ? { lib: darwinSystem, level: 0, name: 2, bytes: 4 }
      : process.platform === "linux"
        ? { lib: "libc.so.6", level: 1, name: 17, bytes: 12 }
        : undefined
  if (option === undefined) return none
  const system = await systemCall(option.lib, "getsockopt", ["i32", "i32", "i32", "ptr", "ptr"])
  if (system === undefined) return none
  return (fd) => {
    const out = new Int32Array(option.bytes / 4)
    const length = new Uint32Array([option.bytes])
    const rc = system.call(fd, option.level, option.name, system.ptr(out), system.ptr(length))
    const pid = out[0]
    return rc === 0 && pid !== undefined && pid > 0 ? pid : undefined
  }
}

let reader: Promise<PeerPidOf> | undefined

/** The process id at the other end of a Unix socket, or `undefined` where the runtime cannot tell. */
export const peerPid = async (socket: Socket): Promise<number | undefined> => {
  const read = await (reader ??= peerPidReader())
  const handle: unknown = Reflect.get(socket, "_handle")
  const fd: unknown = typeof handle === "object" && handle !== null ? Reflect.get(handle, "fd") : undefined
  return typeof fd === "number" && fd >= 0 ? read(fd) : undefined
}

const ps = (pid: number, column: "ppid" | "command"): Promise<string | undefined> =>
  new Promise((resolve) => {
    execFile("/bin/ps", ["-ww", "-o", `${column}=`, "-p", String(pid)], { timeout: 1_000, maxBuffer: 256 * 1024 }, (error, stdout) =>
      resolve(error === null ? stdout.trim() : undefined),
    )
  })

/** The parent of `pid`. */
export const parentPid = async (pid: number): Promise<number | undefined> => {
  if (process.platform === "linux") {
    const stat = await readFile(`/proc/${pid}/stat`, "latin1").catch(() => undefined)
    // The command name, in parentheses, may itself hold spaces and parentheses.
    const parent = Number(stat?.slice(stat.lastIndexOf(")") + 2).split(" ")[1])
    return Number.isInteger(parent) && parent > 0 ? parent : undefined
  }
  const parent = Number(await ps(pid, "ppid"))
  return Number.isInteger(parent) && parent > 0 ? parent : undefined
}

/** The arguments in what `sysctl` answers for `KERN_PROCARGS2`: a count, the program's path and padding, then each argument and its NUL. */
export const argumentsOf = (procargs: Buffer): ReadonlyArray<string> | undefined => {
  if (procargs.length < 4) return undefined
  const count = procargs.readInt32LE(0)
  let at = procargs.indexOf(0, 4)
  if (count < 1 || at < 0) return undefined
  while (procargs[at] === 0) at++
  const out: Array<string> = []
  while (out.length < count) {
    const end = procargs.indexOf(0, at)
    if (end < 0) return undefined
    out.push(procargs.toString("utf8", at, end))
    at = end + 1
  }
  return out
}

let sysctl: ReturnType<typeof systemCall> | undefined
const maxArguments = 1024 * 1024

const darwinArguments = async (pid: number): Promise<ReadonlyArray<string> | undefined> => {
  const system = await (sysctl ??= systemCall(darwinSystem, "sysctl", ["ptr", "u32", "ptr", "ptr", "ptr", "u64"]))
  if (system === undefined) return undefined
  // CTL_KERN, KERN_PROCARGS2, the process.
  const name = new Int32Array([1, 49, pid])
  const out = Buffer.alloc(maxArguments)
  const length = new BigUint64Array([BigInt(out.length)])
  if (system.call(system.ptr(name), name.length, system.ptr(out), system.ptr(length), null, 0) !== 0) return undefined
  return argumentsOf(out.subarray(0, Number(length[0])))
}

export interface PeerCommand {
  /** The command's words, for display. */
  readonly words: ReadonlyArray<string>
  /** Its arguments as it got them; absent when only a flat line is known, whose spaces may belong to an argument. */
  readonly argv?: ReadonlyArray<string>
}

/** The command `pid` runs. */
export const commandOf = async (pid: number): Promise<PeerCommand | undefined> => {
  if (process.platform === "linux") {
    const raw = await readFile(`/proc/${pid}/cmdline`, "utf8").catch(() => "")
    if (raw === "") return undefined
    const argv = raw.replace(/\0$/, "").split("\0")
    return { words: argv, argv }
  }
  const argv = process.platform === "darwin" ? await darwinArguments(pid) : undefined
  if (argv !== undefined) return { words: argv, argv }
  const line = await ps(pid, "command")
  return line === undefined || line === "" ? undefined : { words: line.split(/\s+/) }
}

/** The `ssh` options that take a value (`man ssh`). */
const sshValued = new Set("BbcDEeFIiJLlmOoPpQRSWw")

const validDialHost = (raw: string): string | undefined => {
  const host = raw.toLowerCase()
  if (host === "" || host.includes("%")) return undefined
  if (isIP(host) !== 0) return host
  return /^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?$/.test(host) && !host.includes("..") ? host : undefined
}

/** Where an `ssh` command connects. `port` is absent when its arguments name none, since `~/.ssh/config` may. */
export interface SshDestination {
  readonly host: string
  readonly port?: number
}

const validPort = (raw: string): number | undefined => {
  if (!/^\d+$/.test(raw)) return undefined
  const digits = raw.replace(/^0+/, "")
  if (digits === "" || digits.length > 5) return undefined
  const port = Number(digits)
  return port >= 1 && port <= 65_535 ? port : undefined
}

const destinationOf = (word: string): { readonly host: string | undefined; readonly port?: number | undefined } => {
  const url = /^ssh:\/\/(.*)$/i.exec(word)
  if (url !== null) {
    const authority = (url[1] ?? "").replace(/\/.*$/, "").replace(/^.*@/, "")
    const parts = /^(?:\[([^\]]+)\]|([^[\]:]+))(?::(\d+))?$/.exec(authority)
    if (parts === null) return { host: undefined }
    return { host: validDialHost(parts[1] ?? parts[2] ?? ""), ...(parts[3] === undefined ? {} : { port: validPort(parts[3]) }) }
  }
  const bare = word.replace(/^.*@/, "")
  return { host: validDialHost(bare.startsWith("[") && bare.endsWith("]") ? bare.slice(1, -1) : bare) }
}

/** The port an `ssh` option sets, when it is one that sets a port. Locks first-wins even when non-numeric. */
const optionPort = (flag: string, value: string): { readonly port: number | undefined } | undefined => {
  if (flag === "p") return { port: validPort(value) }
  if (flag !== "o") return undefined
  const assigned = /^\s*port(?:\s*=\s*|\s+)(.*)$/i.exec(value)
  if (assigned === null) return undefined
  const raw = (assigned[1] ?? "").trim()
  const unquoted = raw.startsWith('"') && raw.endsWith('"') && raw.length >= 2 ? raw.slice(1, -1) : raw
  return { port: validPort(unquoted) }
}

/**
 * Where an `ssh` command's arguments say it connects, the host lowercase, or
 * `undefined` for another program or a non-hostname `~/.ssh/config` alias (such
 * as `prod:web`). The proxy process only compares it with enrolled targets to
 * refuse a server that shows another host key, so omitting an alias keeps valid
 * logins working.
 */
export const sshDestination = (argv: ReadonlyArray<string>): SshDestination | undefined => {
  const [program = "", ...rest] = argv
  if ((program.split("/").at(-1) ?? "") !== "ssh") return undefined
  let destination: ReturnType<typeof destinationOf> | undefined
  /** As `ssh` reads its arguments, the first port named wins. */
  let port: { readonly port: number | undefined } | undefined
  let optionsEnded = false
  for (let i = 0; i < rest.length; i++) {
    const word = rest[i] ?? ""
    if (!optionsEnded && word === "--") {
      optionsEnded = true
      continue
    }
    if (!optionsEnded && /^-./.test(word)) {
      // Flags cluster; the first one that takes a value takes the rest of the word, or the next word.
      const at = [...word].findIndex((c, n) => n > 0 && sshValued.has(c))
      if (at > 0) {
        const value = at === word.length - 1 ? (rest[++i] ?? "") : word.slice(at + 1)
        port ??= optionPort(word.charAt(at), value)
      }
      continue
    }
    // A second plain word starts the remote command.
    if (destination !== undefined) break
    destination = destinationOf(word)
    if (destination.port !== undefined) port ??= { port: destination.port }
    if (optionsEnded) break
  }
  if (destination?.host === undefined) return undefined
  return { host: destination.host, ...(port?.port === undefined ? {} : { port: port.port }) }
}
