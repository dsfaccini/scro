/**
 * Who opened a connection to scro's SSH agent: the peer's process id, its
 * parent and its command line. All of it is a hint the person reads, never
 * something scro decides by.
 */
import { execFile } from "node:child_process"
import { readFile } from "node:fs/promises"
import { isIP, type Socket } from "node:net"

type PeerPidOf = (fd: number) => number | undefined

interface FfiModule {
  readonly dlopen: (
    path: string,
    symbols: Readonly<Record<string, { readonly args: ReadonlyArray<string>; readonly returns: string }>>,
  ) => { readonly symbols: Readonly<Record<string, (...args: ReadonlyArray<unknown>) => unknown>> }
  readonly ptr: (buf: ArrayBufferView) => number
}

const isFfi = (u: unknown): u is FfiModule =>
  typeof u === "object" && u !== null && "dlopen" in u && typeof u.dlopen === "function" && "ptr" in u && typeof u.ptr === "function"

/** `getsockopt` for the peer's process id: `LOCAL_PEERPID` on macOS, `SO_PEERCRED` on Linux. */
const peerPidReader = async (): Promise<PeerPidOf> => {
  const none: PeerPidOf = () => undefined
  const option =
    process.platform === "darwin"
      ? { lib: "/usr/lib/libSystem.B.dylib", level: 0, name: 2, bytes: 4 }
      : process.platform === "linux"
        ? { lib: "libc.so.6", level: 1, name: 17, bytes: 12 }
        : undefined
  if (option === undefined) return none
  try {
    // Dynamic import keeps Node-based test runners from failing at module load time.
    const ffi: unknown = await import("bun:ffi")
    if (!isFfi(ffi)) return none
    const call = ffi.dlopen(option.lib, { getsockopt: { args: ["i32", "i32", "i32", "ptr", "ptr"], returns: "i32" } }).symbols["getsockopt"]
    if (call === undefined) return none
    return (fd) => {
      const out = new Int32Array(option.bytes / 4)
      const length = new Uint32Array([option.bytes])
      const rc = call(fd, option.level, option.name, ffi.ptr(out), ffi.ptr(length))
      const pid = out[0]
      return rc === 0 && pid !== undefined && pid > 0 ? pid : undefined
    }
  } catch {
    return none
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

/** The command line of `pid`, its words joined by spaces. */
export const commandLine = async (pid: number): Promise<string | undefined> => {
  if (process.platform === "linux") {
    const raw = await readFile(`/proc/${pid}/cmdline`, "utf8").catch(() => undefined)
    return raw === undefined || raw === "" ? undefined : raw.split("\0").filter((w) => w !== "").join(" ")
  }
  const line = await ps(pid, "command")
  return line === undefined || line === "" ? undefined : line
}

/** The `ssh` options that take a value (`man ssh`). */
const sshValued = new Set("BbcDEeFIiJLlmOoPpQRSWw")

const validDialHost = (raw: string): string | undefined => {
  const host = raw.toLowerCase()
  if (host === "" || host.includes("%")) return undefined
  if (isIP(host) !== 0) return host
  return /^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?$/.test(host) && !host.includes("..") ? host : undefined
}

const extractDialHost = (word: string): string | undefined => {
  const url = /^ssh:\/\/(.*)$/i.exec(word)
  if (url !== null) {
    const authority = (url[1] ?? "").replace(/\/.*$/, "").replace(/^.*@/, "")
    if (authority.startsWith("[")) {
      const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(authority)
      return bracketed === null ? undefined : validDialHost(bracketed[1] ?? "")
    }
    return validDialHost(authority.replace(/:\d+$/, ""))
  }
  const bare = word.replace(/^.*@/, "")
  if (bare.startsWith("[") && bare.endsWith("]")) {
    return validDialHost(bare.slice(1, -1))
  }
  return validDialHost(bare)
}

/**
 * The host an `ssh` command line names, lowercase, or `undefined` for another
 * program or a non-hostname `~/.ssh/config` alias (such as `prod:web`). The
 * proxy process only compares `dial_host` with enrolled targets to refuse one
 * that shows another host key, so omitting an alias keeps valid logins working.
 */
export const sshDestination = (command: string | undefined): string | undefined => {
  const words = (command ?? "").trim().split(/\s+/).filter((w) => w !== "")
  const [program = "", ...rest] = words
  if ((program.split("/").at(-1) ?? "") !== "ssh") return undefined
  let afterDoubleDash = false
  for (let i = 0; i < rest.length; i++) {
    const word = rest[i] ?? ""
    if (!afterDoubleDash) {
      if (word === "--") {
        afterDoubleDash = true
        continue
      }
      if (/^-./.test(word)) {
        // Flags cluster; the first one that takes a value takes the rest of the word, or the next word.
        const at = [...word].findIndex((c, n) => n > 0 && sshValued.has(c))
        if (at === word.length - 1) i++
        continue
      }
    }
    return extractDialHost(word)
  }
  return undefined
}
