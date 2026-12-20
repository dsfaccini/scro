/**
 * Both servers on sockets handed over the systemd way, under Bun: a Python
 * launcher binds them, sets `LISTEN_FDS` and `LISTEN_PID`, then execs Bun on
 * `socket-activation.harness.ts`. Needs `bun` and `python3` on PATH.
 */
import { type ChildProcess, spawn } from "node:child_process"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { createServer as createHttpServer } from "node:http"
import { createServer, type Server, Socket } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { TLSSocket } from "node:tls"
import { fileURLToPath } from "node:url"
import { afterAll, assert, describe, it } from "@effect/vitest"
import { testProxyCA } from "./keys/test-proxy-listener"
import { isLoopbackPortFree, someoneListens } from "./socket-activation"

const harness = fileURLToPath(new URL("socket-activation.harness.ts", import.meta.url))

/**
 * Binds the sockets for `mode`, passes them as fds 3 and on, prints the port, then execs Bun on the harness. In
 * `loopback` mode it binds one port on both 127.0.0.1 and ::1, picking another port while ::1 has it taken; it binds
 * 127.0.0.1 alone only where the host has no IPv6 loopback, as the servers then expect.
 */
const launcher = `
import errno, fcntl, os, socket, sys
mode, harness, service, store = sys.argv[1:5]
def loopback():
    for _ in range(50):
        v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        v4.bind(("127.0.0.1", 0)); v4.listen(16)
        port = v4.getsockname()[1]
        try:
            v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            v6.bind(("::1", port)); v6.listen(16)
            return [v4, v6], port
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                return [v4], port
            v4.close()
    sys.exit("no port is free on both 127.0.0.1 and ::1")
if mode == "loopback":
    socks, port = loopback()
else:
    v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if mode == "any": v4.bind(("0.0.0.0", 0)); v4.listen(16)
    port = v4.getsockname()[1] if mode != "unbound" else 1
    socks = [v4]
high = [fcntl.fcntl(s.fileno(), fcntl.F_DUPFD, 20) for s in socks]
for i, fd in enumerate(high):
    os.dup2(fd, 3 + i); os.set_inheritable(3 + i, True)
os.environ["LISTEN_FDS"] = str(len(high)); os.environ["LISTEN_PID"] = str(os.getpid())
print(port, flush=True)
os.execvp("bun", ["bun", harness, service, str(port), store] + sys.argv[5:])
`

interface Launched {
  readonly child: ChildProcess
  readonly port: number
  /** `ready` once serving, or the exit code and stderr of a refusal. */
  readonly outcome: Promise<{ readonly ready: boolean; readonly code: number | null; readonly stderr: string }>
}

const store = mkdtempSync(join(tmpdir(), "scro-fd-"))
const children: Array<ChildProcess> = []
afterAll(() => {
  for (const child of children) child.kill("SIGKILL")
  rmSync(store, { recursive: true, force: true })
})

const launch = (
  mode: "loopback" | "any" | "unbound",
  service: "gateway" | "forwarder",
  proxy?: { readonly url: string; readonly caFile: string },
): Promise<Launched> =>
  new Promise((resolve, reject) => {
    const args = ["-c", launcher, mode, harness, service, store, ...(proxy === undefined ? [] : [proxy.url, proxy.caFile])]
    const child = spawn("python3", args, { stdio: ["ignore", "pipe", "pipe"] })
    children.push(child)
    let stdout = ""
    let stderr = ""
    child.stderr?.on("data", (c: Buffer) => {
      stderr += c.toString("utf8")
    })
    const outcome = new Promise<{ ready: boolean; code: number | null; stderr: string }>((done) => {
      child.stdout?.on("data", (c: Buffer) => {
        stdout += c.toString("utf8")
        if (stdout.includes("ready")) done({ ready: true, code: null, stderr })
      })
      child.once("exit", (code) => done({ ready: false, code, stderr }))
    })
    child.stdout?.once("data", (c: Buffer) => {
      const port = Number(c.toString("utf8").split("\n")[0])
      if (Number.isInteger(port)) resolve({ child, port, outcome })
      else reject(new Error(`launcher printed no port: ${c.toString("utf8")}`))
    })
    child.once("error", reject)
  })

/** Listens on a free port of 127.0.0.1; resolves to the port. */
const listenOnLoopback = (server: Server): Promise<number> =>
  new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address()
      resolve(typeof addr === "object" && addr !== null ? addr.port : 0)
    }),
  )

const connect = (port: number): Promise<Socket> =>
  new Promise((resolve, reject) => {
    const sock = new Socket()
    sock.once("error", reject)
    sock.connect(port, "127.0.0.1", () => resolve(sock))
  })

describe("socket activation under Bun", () => {
  it("the forwarder serves on loopback sockets it was handed", { timeout: 30_000 }, async () => {
    const { child, port, outcome } = await launch("loopback", "forwarder")
    try {
      assert.isTrue((await outcome).ready, (await outcome).stderr)
      const sock = await connect(port)
      sock.write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
      const answer = await new Promise<string>((resolve) => {
        let buf = ""
        sock.on("data", (c: Buffer) => {
          buf += c.toString("utf8")
        })
        sock.once("close", () => resolve(buf))
      })
      assert.include(answer, "405 Method Not Allowed")
    } finally {
      child.kill("SIGKILL")
    }
  })

  it("the gateway closes a connection on a handed socket that sends nothing", { timeout: 30_000 }, async () => {
    const { child, port, outcome } = await launch("loopback", "gateway")
    try {
      assert.isTrue((await outcome).ready, (await outcome).stderr)
      const sock = await connect(port)
      const started = Date.now()
      const closed = await new Promise<boolean>((resolve) => {
        const t = setTimeout(() => resolve(false), 3_000)
        sock.once("close", () => {
          clearTimeout(t)
          resolve(true)
        })
      })
      assert.isTrue(closed)
      assert.isAtLeast(Date.now() - started, 250)
    } finally {
      child.kill("SIGKILL")
    }
  })

  it("the gateway closes a connection on a handed socket that sends its head a byte at a time", { timeout: 30_000 }, async () => {
    const { child, port, outcome } = await launch("loopback", "gateway")
    try {
      assert.isTrue((await outcome).ready, (await outcome).stderr)
      const sock = await connect(port)
      sock.on("error", () => undefined)
      sock.write(`GET /x/example.com/ HTTP/1.1\r\nHost: localhost:${port}\r\nX-A: `)
      const drip = setInterval(() => {
        if (!sock.destroyed) sock.write("a")
      }, 50)
      const started = Date.now()
      const closed = await new Promise<boolean>((resolve) => {
        const t = setTimeout(() => resolve(false), 3_000)
        sock.once("close", () => {
          clearTimeout(t)
          resolve(true)
        })
      })
      clearInterval(drip)
      assert.isTrue(closed)
      assert.isBelow(Date.now() - started, 2_000)
    } finally {
      child.kill("SIGKILL")
    }
  })

  it("the gateway closes the connection of a refused request whose body is still coming", { timeout: 30_000 }, async () => {
    const { child, port, outcome } = await launch("loopback", "gateway")
    try {
      assert.isTrue((await outcome).ready, (await outcome).stderr)
      const sock = await connect(port)
      sock.on("error", () => undefined)
      let answer = ""
      sock.on("data", (c: Buffer) => {
        answer += c.toString("utf8")
      })
      sock.write(`POST /example.com/ HTTP/1.1\r\nHost: localhost:${port}\r\nContent-Length: 100000\r\n\r\na`)
      const drip = setInterval(() => {
        if (!sock.destroyed) sock.write("a")
      }, 50)
      const closed = await new Promise<boolean>((resolve) => {
        const t = setTimeout(() => resolve(false), 3_000)
        sock.once("close", () => {
          clearTimeout(t)
          resolve(true)
        })
      })
      clearInterval(drip)
      assert.isTrue(closed)
      assert.include(answer, "403 Forbidden")
      assert.match(answer, /\r\nconnection: close\r\n/i)
    } finally {
      child.kill("SIGKILL")
    }
  })

  it("the gateway streams a pipelined request's answer past the head deadline, then closes the connection once it sends no head", { timeout: 30_000 }, async () => {
    // The gateway reaches the host through a stand-in token forwarder: it answers CONNECT with 200, then serves the
    // host over TLS. `/ok` answers at once, and `/stream` sends ten events over 1 s, past the harness's 300 ms deadline.
    const ca = testProxyCA(["DNS:example.com"])
    const caFile = join(store, "stream-ca.pem")
    writeFileSync(caFile, ca.pem)
    const host = createHttpServer((req, res) => {
      res.writeHead(200, { "content-type": "text/plain" })
      if (req.url !== "/stream") {
        res.end("ok\n")
        return
      }
      let sent = 0
      const timer = setInterval(() => {
        sent += 1
        res.write(`data: ${sent}\n\n`)
        if (sent === 10) {
          clearInterval(timer)
          res.end()
        }
      }, 100)
      res.on("close", () => clearInterval(timer))
    })
    const proxy = createServer((s) => {
      s.on("error", () => undefined)
      s.once("data", () => {
        s.write("HTTP/1.1 200 Connection Established\r\n\r\n")
        const tls = new TLSSocket(s, { isServer: true, key: ca.leaves[0]?.key, cert: `${ca.leaves[0]?.cert}${ca.pem}` })
        tls.on("error", () => undefined)
        host.emit("connection", tls)
      })
    })
    const { child, port, outcome } = await launch("loopback", "gateway", { url: `http://fd-test:token@127.0.0.1:${await listenOnLoopback(proxy)}`, caFile })
    try {
      assert.isTrue((await outcome).ready, (await outcome).stderr)
      const sock = await connect(port)
      sock.on("error", () => undefined)
      let answer = ""
      let lastDataAt = 0
      sock.on("data", (c: Buffer) => {
        answer += c.toString("utf8")
        lastDataAt = Date.now()
      })
      const closedAt = new Promise<number>((resolve) => sock.once("close", () => resolve(Date.now())))
      const get = (path: string) => `GET /scrogw_fdtestfdtestfdtest/example.com${path} HTTP/1.1\r\nHost: localhost:${port}\r\n\r\n`
      sock.write(get("/ok") + get("/stream"))
      const closedAfter = (await closedAt) - lastDataAt
      assert.lengthOf(answer.match(/^HTTP\/1\.1 200 /gm) ?? [], 2, answer)
      assert.lengthOf(answer.match(/^data: \d+$/gm) ?? [], 10, answer)
      assert.isAtLeast(closedAfter, 250)
      assert.isBelow(closedAfter, 2_000)
    } finally {
      child.kill("SIGKILL")
      proxy.close()
    }
  })

  it("the gateway stays up when the proxy listener hangs up before its TLS handshake ends", { timeout: 30_000 }, async () => {
    const caFile = join(store, "hangup-ca.pem")
    writeFileSync(caFile, testProxyCA([]).pem)
    const proxy = createServer((s) => {
      s.on("error", () => undefined)
      s.end()
    })
    const { child, port, outcome } = await launch("loopback", "gateway", { url: `https://fd-test:token@127.0.0.1:${await listenOnLoopback(proxy)}`, caFile })
    try {
      assert.isTrue((await outcome).ready, (await outcome).stderr)
      for (let i = 0; i < 2; i++) {
        const sock = await connect(port)
        sock.on("error", () => undefined)
        const closed = new Promise<string>((resolve) => {
          let answer = ""
          sock.on("data", (c: Buffer) => {
            answer += c.toString("utf8")
          })
          sock.once("close", () => resolve(answer))
        })
        const sentAt = Date.now()
        sock.write(`GET /scrogw_fdtestfdtestfdtest/example.com/ HTTP/1.1\r\nHost: localhost:${port}\r\n\r\n`)
        assert.match(await closed, /^HTTP\/1\.1 502 /)
        // The head deadline closed the connection, not the end of the process, which would close it at once.
        assert.isAtLeast(Date.now() - sentAt, 250)
        assert.isNull(child.exitCode)
      }
    } finally {
      child.kill("SIGKILL")
      proxy.close()
    }
  })

  it("the gateway keeps a handed connection open across a response, then closes it once it sends no head", { timeout: 30_000 }, async () => {
    const { child, port, outcome } = await launch("loopback", "gateway")
    try {
      assert.isTrue((await outcome).ready, (await outcome).stderr)
      const sock = await connect(port)
      sock.on("error", () => undefined)
      let answer = ""
      const answered = new Promise<number>((resolve) => {
        sock.on("data", (c: Buffer) => {
          answer += c.toString("utf8")
          if (answer.includes("\r\n\r\n")) resolve(Date.now())
        })
      })
      const closedAt = new Promise<number>((resolve) => sock.once("close", () => resolve(Date.now())))
      // The harness's proxy listener does not answer, so an authenticated request gets a 5xx, which keeps the connection.
      sock.write(`GET /scrogw_fdtestfdtestfdtest/example.com/ HTTP/1.1\r\nHost: localhost:${port}\r\n\r\n`)
      const at = await answered
      assert.match(answer, /^HTTP\/1\.1 5\d\d /)
      assert.notMatch(answer, /\r\nconnection: close\r\n/i)
      const closedAfter = (await closedAt) - at
      assert.isAtLeast(closedAfter, 250)
      assert.isBelow(closedAfter, 2_000)
    } finally {
      child.kill("SIGKILL")
    }
  })

  for (const service of ["gateway", "forwarder"] as const) {
    it(`the ${service} refuses an unbound socket without listening on it`, { timeout: 30_000 }, async () => {
      const { outcome } = await launch("unbound", service)
      const result = await outcome
      assert.isFalse(result.ready)
      assert.strictEqual(result.code, 1)
      assert.include(result.stderr, "scro: refused to start: the service manager handed over 0.0.0.0:0, not 127.0.0.1:1")
      assert.include(result.stderr, "--new-secret")
    })

    it(`the ${service} refuses a socket bound to every interface`, { timeout: 30_000 }, async () => {
      const { port, outcome } = await launch("any", service)
      const result = await outcome
      assert.isFalse(result.ready)
      assert.strictEqual(result.code, 1)
      assert.include(result.stderr, `scro: refused to start: the service manager handed over 0.0.0.0:${port}, not 127.0.0.1:${port}`)
    })
  }
})

describe("isLoopbackPortFree", () => {
  it("counts a port that a process listens on as in use, and asks whether one listens", { timeout: 15_000 }, async () => {
    const listener = createServer()
    const port = await listenOnLoopback(listener)
    try {
      assert.isFalse(await isLoopbackPortFree(port, false))
      assert.isTrue(await someoneListens("127.0.0.1", port))
    } finally {
      await new Promise<void>((resolve) => listener.close(() => resolve()))
    }

    // Nothing listens once it closed: the host refuses the connect, so the service manager may bind the port.
    assert.isFalse(await someoneListens("127.0.0.1", port))
  })
})
