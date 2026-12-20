/**
 * Socket activation helpers for `scro forwarder` and `scro gateway` on Linux
 * (systemd `.socket` units via `LISTEN_FDS` / `LISTEN_PID`) and macOS
 * (launchd `Sockets` via `bun:ffi` `launch_activate_socket`).
 *
 * When started by a service manager (`SCRO_SOCKET_ACTIVATED=1`), the service
 * refuses to bind the port on its own if no listening file descriptors were
 * handed over, so the listening socket never leaves the service manager across
 * restarts or crashes.
 */
import { closeSync } from "node:fs"
import { connect as connectTcp, createServer as createNetServer } from "node:net"

export const socketActivatedEnv = "SCRO_SOCKET_ACTIVATED"
export const launchdSocketName = "Listeners"

const maxActivatedFds = 16
const esrchErrno = 3
const enoentErrno = 2

/**
 * Parses systemd's `LISTEN_PID` / `LISTEN_FDS` socket-activation protocol
 * (`sd_listen_fds(3)`). Returns file descriptors `[3, 4, ...]` when the env
 * matches `pid` and names at least one socket, else `undefined`.
 */
export const systemdActivatedFds = (
  env: Readonly<Record<string, string | undefined>> = process.env,
  pid: number = process.pid,
): ReadonlyArray<number> | undefined => {
  const rawPid = env["LISTEN_PID"]
  const rawFds = env["LISTEN_FDS"]
  if (rawPid === undefined || rawFds === undefined) return undefined
  if (!/^\d+$/.test(rawPid) || !/^\d+$/.test(rawFds)) return undefined
  if (Number(rawPid) !== pid) return undefined
  const count = Number(rawFds)
  if (!Number.isInteger(count) || count < 1 || count > maxActivatedFds) return undefined
  const fds: Array<number> = []
  for (let i = 0; i < count; i++) fds.push(3 + i)
  return fds
}

/**
 * Calls macOS `launch_activate_socket(name, &fds, &cnt)` from `libSystem.B.dylib`
 * using `bun:ffi`. Returns the inherited listening file descriptors, or `undefined`
 * when not launched by launchd (`ESRCH`) or when the socket key is absent (`ENOENT`).
 */
export const launchdActivatedFds = async (socketName: string = launchdSocketName): Promise<ReadonlyArray<number> | undefined> => {
  if (process.platform !== "darwin") return undefined
  if (!("Bun" in globalThis)) return undefined
  const { dlopen, FFIType, ptr, read } = await import("bun:ffi")
  const lib = dlopen("/usr/lib/libSystem.B.dylib", {
    launch_activate_socket: {
      args: [FFIType.cstring, FFIType.ptr, FFIType.ptr],
      returns: FFIType.i32,
    },
    free: {
      args: [FFIType.u64],
      returns: FFIType.void,
    },
  })
  const nameBuf = Buffer.from(`${socketName}\0`, "utf8")
  const fdsPtrOut = new BigUint64Array(1)
  const countOut = new BigUint64Array(1)
  const rc = lib.symbols.launch_activate_socket(nameBuf, ptr(fdsPtrOut), ptr(countOut))
  if (rc === esrchErrno || rc === enoentErrno) return undefined
  if (rc !== 0) {
    throw new Error(`launch_activate_socket(${socketName}) failed with errno ${rc}`)
  }
  const count = Number(countOut[0] ?? 0n)
  const fdsAddr = fdsPtrOut[0] ?? 0n
  if (count > maxActivatedFds) {
    if (fdsAddr !== 0n) {
      try {
        for (let i = 0; i < count; i++) {
          const fd = read.i32(fdsAddr, i * 4)
          if (fd >= 0) {
            try {
              closeSync(fd)
            } catch {
              // ignore close errors during overflow cleanup
            }
          }
        }
      } finally {
        lib.symbols.free(fdsAddr)
      }
    }
    throw new Error(`launch_activate_socket(${socketName}) returned ${count} sockets (limit ${maxActivatedFds})`)
  }
  if (fdsAddr === 0n || count <= 0) {
    if (fdsAddr !== 0n) lib.symbols.free(fdsAddr)
    return undefined
  }
  const fds: Array<number> = []
  try {
    for (let i = 0; i < count; i++) {
      const fd = read.i32(fdsAddr, i * 4)
      if (fd >= 0) fds.push(fd)
    }
  } finally {
    lib.symbols.free(fdsAddr)
  }
  return fds.length > 0 ? fds : undefined
}

export interface ResolveActivatedFdsOptions {
  readonly env?: Readonly<Record<string, string | undefined>>
  readonly pid?: number
  readonly platform?: string
  readonly socketName?: string
  readonly launchd?: (name: string) => Promise<ReadonlyArray<number> | undefined>
}

/** The variables of the socket activation protocols, removed from the process environment once read (`sd_listen_fds(3)`). */
const activationVariables = ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", socketActivatedEnv] as const

/**
 * Resolves listening fds handed over by the service manager.
 * When `SCRO_SOCKET_ACTIVATED=1` is set in the environment and no fds were
 * handed over, throws an error so the service never binds the port itself.
 * Reading the process environment (no `options.env`), it removes the
 * protocol's variables, so no child process inherits them.
 */
export const resolveActivatedFds = async (options: ResolveActivatedFdsOptions = {}): Promise<ReadonlyArray<number> | undefined> => {
  const env = options.env ?? process.env
  const pid = options.pid ?? process.pid
  const platform = options.platform ?? process.platform
  const required = env[socketActivatedEnv] === "1"
  const fds =
    platform === "darwin"
      ? await (options.launchd ?? launchdActivatedFds)(options.socketName ?? launchdSocketName)
      : systemdActivatedFds(env, pid)
  if (options.env === undefined) {
    for (const name of activationVariables) delete process.env[name]
  }
  if (required && (fds === undefined || fds.length === 0)) {
    throw new Error(
      `scro: started with ${socketActivatedEnv}=1 but received no listening sockets from the service manager; refusing to bind the port directly`,
    )
  }
  return fds
}

/** A socket's local address and port. */
export interface ListenerAddress {
  readonly address: string
  readonly port: number
}

const afInet = 2

/** IPv6 text for the two addresses the check names, else all eight groups. */
const ipv6Text = (view: DataView, offset: number): string => {
  const groups = Array.from({ length: 8 }, (_, i) => view.getUint16(offset + i * 2))
  const zeroPrefix = groups.slice(0, 7).every((group) => group === 0)
  if (zeroPrefix && groups[7] === 1) return "::1"
  if (zeroPrefix && groups[7] === 0) return "::"
  return groups.map((group) => group.toString(16)).join(":")
}

/**
 * Reads socket `fd`'s local address with `getsockname(2)` through `bun:ffi`,
 * without listening on it: `listen` on an unbound socket would bind it on
 * every interface, and launchd keeps that socket. `undefined` outside Bun, for
 * a socket that is neither IPv4 nor IPv6, or when the call fails.
 */
export const socketAddress = async (fd: number): Promise<ListenerAddress | undefined> => {
  if (!("Bun" in globalThis)) return undefined
  const { dlopen, FFIType, ptr } = await import("bun:ffi")
  const darwin = process.platform === "darwin"
  const lib = dlopen(darwin ? "/usr/lib/libSystem.B.dylib" : "libc.so.6", {
    getsockname: { args: [FFIType.i32, FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
  })
  try {
    const storage = new Uint8Array(128)
    const length = new Uint32Array([storage.length])
    if (lib.symbols.getsockname(fd, ptr(storage), ptr(length)) !== 0) return undefined
    const view = new DataView(storage.buffer)
    // BSD's sockaddr starts with a length byte and a family byte; Linux's with a native-endian 16-bit family.
    const family = darwin ? view.getUint8(1) : view.getUint16(0, true)
    const port = view.getUint16(2)
    if (family === afInet) return { address: Array.from(storage.subarray(4, 8)).join("."), port }
    if (family === (darwin ? 30 : 10)) return { address: ipv6Text(view, 8), port }
    return undefined
  } finally {
    lib.close()
  }
}

/** What is wrong with the listening sockets a service manager handed over. */
export type AdoptedListenersProblem =
  | { readonly _tag: "NotLoopback"; readonly handed: string; readonly expected: string }
  | { readonly _tag: "NoIpv6" }

/**
 * Checks the addresses of the sockets a service manager handed over, before the
 * service listens on them. launchd hands over an unbound socket when another
 * process holds the port at load. Each socket must be bound to `127.0.0.1` or
 * `::1` at `port`, with `127.0.0.1` among them, and `::1` too when `ipv6` (this
 * host can bind IPv6 loopback, so setup names `::1`).
 */
export const adoptedListenersProblem = (
  listeners: ReadonlyArray<ListenerAddress | undefined>,
  port: number,
  ipv6: boolean,
): AdoptedListenersProblem | undefined => {
  const onPort = (listener: ListenerAddress | undefined) =>
    listener !== undefined && (listener.address === "127.0.0.1" || listener.address === "::1") && listener.port === port
  const has = (host: string) => listeners.some((listener) => listener?.address === host)
  if (!listeners.every(onPort) || !has("127.0.0.1")) {
    const show = (listener: ListenerAddress | undefined) =>
      listener === undefined
        ? "a socket with no address"
        : listener.address.includes(":")
          ? `[${listener.address}]:${listener.port}`
          : `${listener.address}:${listener.port}`
    return {
      _tag: "NotLoopback",
      handed: listeners.length === 0 ? "no socket" : listeners.map(show).join(", "),
      expected: ipv6 ? `127.0.0.1:${port} and [::1]:${port}` : `127.0.0.1:${port}`,
    }
  }
  return ipv6 && !has("::1") ? { _tag: "NoIpv6" } : undefined
}

/** Whether `127.0.0.1:<port>` accepts a TCP connection within `timeoutMillis`, trying again every 150 ms. */
export const loopbackPortAnswers = async (port: number, timeoutMillis: number): Promise<boolean> => {
  const deadline = Date.now() + timeoutMillis
  do {
    const ok = await new Promise<boolean>((resolve) => {
      const sock = connectTcp({ host: "127.0.0.1", port })
      const done = (answered: boolean) => {
        sock.destroy()
        resolve(answered)
      }
      sock.setTimeout(500, () => done(false))
      sock.once("connect", () => done(true))
      sock.once("error", () => done(false))
    })
    if (ok) return true
    await new Promise((r) => setTimeout(r, 150))
  } while (Date.now() < deadline)
  return false
}

/** Probes whether `::1` loopback sockets can be bound on this host. */
export const canBindIPv6Loopback = (): Promise<boolean> =>
  new Promise((resolve) => {
    const srv = createNetServer()
    srv.once("error", () => resolve(false))
    srv.listen({ host: "::1", port: 0, ipv6Only: true }, () => {
      srv.close(() => resolve(true))
    })
  })

/**
 * Whether a process may listen on `host:port`: only a connect the host refuses says none does. macOS drops a connect
 * to a port a socket holds without listening, which counts as one that may.
 */
export const someoneListens = (host: string, port: number): Promise<boolean> =>
  new Promise((resolve) => {
    const sock = connectTcp({ host, port })
    const done = (listens: boolean) => {
      sock.destroy()
      resolve(listens)
    }
    sock.setTimeout(1_000, () => done(true))
    sock.once("connect", () => done(true))
    sock.once("error", (err: Error & { code?: string }) => done(err.code !== "ECONNREFUSED"))
  })

/**
 * Checks whether `127.0.0.1:<port>` (and `[::1]:<port>` when `ipv6` is true)
 * is free for the service manager to bind. Returns `false` when another
 * process may listen there. A port this process cannot bind counts as free
 * when a connect to it is refused: for 30 s after a gateway closed
 * connections on sockets launchd had bound and was booted out, no bind of the
 * person's account succeeds, while launchd's does. A service manager that still cannot bind it fails the start,
 * which setup reports.
 */
export const isLoopbackPortFree = async (port: number, ipv6: boolean): Promise<boolean> => {
  const probe = (host: string, ipv6Only: boolean): Promise<"ok" | "in-use" | "no-v6"> =>
    new Promise<"ok" | "in-use" | "no-v6">((resolve) => {
      const srv = createNetServer()
      srv.once("error", (err: Error & { code?: string }) => {
        if (err.code === "EAFNOSUPPORT" || err.code === "EADDRNOTAVAIL") resolve("no-v6")
        else resolve("in-use")
      })
      srv.listen({ host, port, ...(ipv6Only ? { ipv6Only: true } : {}) }, () => {
        srv.close(() => resolve("ok"))
      })
    }).then(async (result) => (result === "in-use" && !(await someoneListens(host, port)) ? "ok" : result))
  const v4 = await probe("127.0.0.1", false)
  if (v4 !== "ok") return false
  if (ipv6) {
    const v6 = await probe("::1", true)
    if (v6 === "in-use") return false
  }
  return true
}
