import { execFile } from "node:child_process"
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { request as httpRequest } from "node:http"
import { request as httpsRequest } from "node:https"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { promisify } from "node:util"
import { assert, describe, expect, it } from "@effect/vitest"
import { resolveSystemdActivatedFds, startUiActivatedListeners } from "./listeners"

const execFileAsync = promisify(execFile)
const listenersSource = fileURLToPath(new URL("./listeners.ts", import.meta.url))

const makeTempDir = (prefix: string): string => {
  const dir = mkdtempSync(join("/tmp", prefix))
  chmodSync(dir, 0o700)
  return dir
}

const buildListenersBundle = async (outDir: string): Promise<string> => {
  const outfile = join(outDir, "listeners.mjs")
  await execFileAsync("bun", ["build", "--target=node", "--format=esm", "--outfile", outfile, listenersSource])
  return outfile
}

const pythonLauncher = `
import fcntl, json, os, socket, sys

spec = json.loads(sys.argv[1])
script_path = sys.argv[2]
bundle_path = sys.argv[3]
extra_args = sys.argv[4:]

keep_alive = []
fds = []
meta = []
for entry in spec["fds"]:
    kind = entry["kind"]
    if kind == "tcp":
        host = entry.get("host", "127.0.0.1")
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((host, 0))
        sock.listen(16)
        addr = sock.getsockname()
        keep_alive.append(sock)
        fds.append(sock.fileno())
        meta.append({"kind": "tcp", "host": host, "port": addr[1]})
    elif kind == "unix":
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(entry["path"])
        os.chmod(entry["path"], 0o600)
        sock.listen(16)
        keep_alive.append(sock)
        fds.append(sock.fileno())
        meta.append({"kind": "unix", "path": entry["path"]})
    elif kind == "file":
        fd = os.open(entry["path"], os.O_CREAT | os.O_RDWR, 0o600)
        fds.append(fd)
        meta.append({"kind": "file", "path": entry["path"]})
    else:
        raise ValueError(f"unknown kind: {kind}")

high = [fcntl.fcntl(fd, fcntl.F_DUPFD, 30) for fd in fds]
for fd in fds:
    if fd >= 3:
        os.set_inheritable(fd, False)
for i, fd in enumerate(high):
    os.dup2(fd, 3 + i)
    os.set_inheritable(3 + i, True)
    os.close(fd)

for k, v in spec.get("env", {}).items():
    os.environ[k] = v

if spec.get("setPid", True):
    os.environ["LISTEN_PID"] = str(os.getpid())

os.execvp("node", ["node", script_path, bundle_path, json.dumps(meta)] + extra_args)
`

const httpGet = (host: string, port: number, path: string, method = "GET"): Promise<number> =>
  new Promise((resolve, reject) => {
    const req = httpRequest({ host, port, path, method }, (res) => {
      res.resume()
      res.on("end", () => resolve(res.statusCode ?? 0))
    })
    req.on("error", reject)
    req.end()
  })

const httpsGet = (
  host: string,
  port: number,
  path: string,
  ca: string,
): Promise<{ status: number; hsts: string | undefined; protocol: string | null }> =>
  new Promise((resolve, reject) => {
    const req = httpsRequest({ host, port, path, ca, rejectUnauthorized: true }, (res) => {
      const tlsSocket = res.socket
      const protocol =
        "getProtocol" in tlsSocket && typeof tlsSocket.getProtocol === "function" ? tlsSocket.getProtocol() : null
      res.resume()
      res.on("end", () => {
        resolve({
          status: res.statusCode ?? 0,
          hsts: res.headers["strict-transport-security"],
          protocol,
        })
      })
    })
    req.on("error", reject)
    req.end()
  })

const unixRequest = (
  socketPath: string,
  method: string,
  path: string,
): Promise<{ status: number; body: string }> =>
  new Promise((resolve, reject) => {
    const req = httpRequest({ socketPath, host: "localhost", path, method }, (res) => {
      const chunks: Array<Buffer> = []
      res.on("data", (chunk: Buffer) => chunks.push(chunk))
      res.on("end", () => {
        resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") })
      })
    })
    req.on("error", reject)
    req.end()
  })

const hasIpv6Loopback = async (): Promise<boolean> => {
  try {
    const { stdout } = await execFileAsync("python3", [
      "-c",
      "import socket\ntry:\n s=socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)\n s.bind(('::1', 0)); s.close(); print('yes')\nexcept OSError:\n print('no')",
    ])
    return stdout.trim() === "yes"
  } catch {
    return false
  }
}

describe("resolveSystemdActivatedFds", () => {
  it("returns undefined and leaves env untouched when SCRO_SOCKET_ACTIVATED is not 1", () => {
    const unsetEnv: Record<string, string | undefined> = {
      LISTEN_PID: "42",
      LISTEN_FDS: "1",
      LISTEN_FDNAMES: "ui",
    }
    assert.strictEqual(resolveSystemdActivatedFds(unsetEnv, 42), undefined)
    assert.strictEqual(unsetEnv.LISTEN_PID, "42")

    const zeroEnv: Record<string, string | undefined> = {
      SCRO_SOCKET_ACTIVATED: "0",
      LISTEN_PID: "42",
      LISTEN_FDS: "1",
      LISTEN_FDNAMES: "ui",
    }
    assert.strictEqual(resolveSystemdActivatedFds(zeroEnv, 42), undefined)
    assert.strictEqual(zeroEnv.SCRO_SOCKET_ACTIVATED, "0")
  })

  it("clears activation env vars and fails closed on invalid SCRO_SOCKET_ACTIVATED values", () => {
    for (const bad of ["true", "2", "yes", " 1"]) {
      const env: Record<string, string | undefined> = {
        SCRO_SOCKET_ACTIVATED: bad,
        LISTEN_PID: "42",
        LISTEN_FDS: "1",
        LISTEN_FDNAMES: "ui",
      }
      expect(() => resolveSystemdActivatedFds(env, 42), bad).toThrow(/Invalid SCRO_SOCKET_ACTIVATED/)
      assert.strictEqual(env.SCRO_SOCKET_ACTIVATED, undefined, `${bad}: SCRO_SOCKET_ACTIVATED`)
      assert.strictEqual(env.LISTEN_PID, undefined, `${bad}: LISTEN_PID`)
      assert.strictEqual(env.LISTEN_FDS, undefined, `${bad}: LISTEN_FDS`)
      assert.strictEqual(env.LISTEN_FDNAMES, undefined, `${bad}: LISTEN_FDNAMES`)
    }
  })

  it("clears activation env vars and fails closed on invalid env combinations", () => {
    const cases: ReadonlyArray<{
      readonly name: string
      readonly env: Record<string, string | undefined>
      readonly pattern: RegExp
      readonly requireSeam?: boolean
    }> = [
      {
        name: "missing LISTEN_PID",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_FDS: "1", LISTEN_FDNAMES: "ui" },
        pattern: /LISTEN_PID/,
      },
      {
        name: "non-numeric LISTEN_PID",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "abc", LISTEN_FDS: "1", LISTEN_FDNAMES: "ui" },
        pattern: /LISTEN_PID/,
      },
      {
        name: "mismatched LISTEN_PID",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "99", LISTEN_FDS: "1", LISTEN_FDNAMES: "ui" },
        pattern: /does not match/,
      },
      {
        name: "missing LISTEN_FDS",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDNAMES: "ui" },
        pattern: /LISTEN_FDS/,
      },
      {
        name: "zero LISTEN_FDS",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDS: "0", LISTEN_FDNAMES: "" },
        pattern: /LISTEN_FDS/,
      },
      {
        name: "non-numeric LISTEN_FDS",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDS: "two", LISTEN_FDNAMES: "ui:seam" },
        pattern: /LISTEN_FDS/,
      },
      {
        name: "overflow LISTEN_FDS",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDS: "17", LISTEN_FDNAMES: "ui" },
        pattern: /LISTEN_FDS/,
      },
      {
        name: "missing LISTEN_FDNAMES",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDS: "1" },
        pattern: /LISTEN_FDNAMES/,
      },
      {
        name: "mismatched LISTEN_FDNAMES length",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDS: "2", LISTEN_FDNAMES: "ui" },
        pattern: /count/,
      },
      {
        name: "unknown fd name",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDS: "2", LISTEN_FDNAMES: "ui:metrics" },
        pattern: /unexpected fd name/,
      },
      {
        name: "empty fd name",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDS: "2", LISTEN_FDNAMES: "ui:" },
        pattern: /unexpected fd name/,
      },
      {
        name: "zero ui fds",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDS: "1", LISTEN_FDNAMES: "seam" },
        pattern: /at least one "ui" fd/,
      },
      {
        name: "more than one seam fd",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDS: "3", LISTEN_FDNAMES: "ui:seam:seam" },
        pattern: /at most one "seam" fd/,
      },
      {
        name: "missing seam fd when SCRO_GATE_SEAM_SOCKET is set",
        env: {
          SCRO_SOCKET_ACTIVATED: "1",
          LISTEN_PID: "42",
          LISTEN_FDS: "1",
          LISTEN_FDNAMES: "ui",
          SCRO_GATE_SEAM_SOCKET: "/tmp/gate.sock",
        },
        pattern: /requires a "seam" fd/,
      },
      {
        name: "missing seam fd when SCRO_GATE_UI_ONLY is true",
        env: {
          SCRO_SOCKET_ACTIVATED: "1",
          LISTEN_PID: "42",
          LISTEN_FDS: "1",
          LISTEN_FDNAMES: "ui",
          SCRO_GATE_UI_ONLY: "true",
        },
        pattern: /requires a "seam" fd/,
      },
      {
        name: "missing seam fd when requireSeam option is true",
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_PID: "42", LISTEN_FDS: "1", LISTEN_FDNAMES: "ui" },
        pattern: /requires a "seam" fd/,
        requireSeam: true,
      },
    ]

    for (const c of cases) {
      const env: Record<string, string | undefined> = { ...c.env }
      expect(
        () => resolveSystemdActivatedFds(env, 42, c.requireSeam === undefined ? undefined : { requireSeam: c.requireSeam }),
        c.name,
      ).toThrow(c.pattern)
      assert.strictEqual(env.SCRO_SOCKET_ACTIVATED, undefined, `${c.name}: SCRO_SOCKET_ACTIVATED`)
      assert.strictEqual(env.LISTEN_PID, undefined, `${c.name}: LISTEN_PID`)
      assert.strictEqual(env.LISTEN_FDS, undefined, `${c.name}: LISTEN_FDS`)
      assert.strictEqual(env.LISTEN_FDNAMES, undefined, `${c.name}: LISTEN_FDNAMES`)
    }
  })

  it("rejects empty fd list in startUiActivatedListeners", async () => {
    await expect(startUiActivatedListeners([], { uiOnly: true }, async () => new Response("ok"))).rejects.toThrow(
      /at least one file descriptor/,
    )
  })
})

describe("systemd named multi-socket activation under Node", () => {
  it("fails closed on a non-socket fd and clears activation env vars", async () => {
    const dir = makeTempDir("scro-sa-nonsock-")
    try {
      const bundlePath = await buildListenersBundle(dir)
      const regularFile = join(dir, "not-a-socket.txt")
      writeFileSync(regularFile, "plain-file", { mode: 0o600 })
      const scriptPath = join(dir, "check-nonsock.mjs")
      writeFileSync(
        scriptPath,
        `
import { resolveSystemdActivatedFds } from ${JSON.stringify(bundlePath)}
let threw = ""
try {
  resolveSystemdActivatedFds(process.env, process.pid)
} catch (err) {
  threw = err instanceof Error ? err.message : String(err)
}
const remaining = ["SCRO_SOCKET_ACTIVATED", "LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"].filter((k) => k in process.env)
console.log(JSON.stringify({ threw, remaining }))
`,
      )
      const spec = {
        fds: [{ kind: "file", path: regularFile }],
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_FDS: "1", LISTEN_FDNAMES: "ui" },
      }
      const { stdout } = await execFileAsync("python3", ["-c", pythonLauncher, JSON.stringify(spec), scriptPath, bundlePath])
      const result: { threw: string; remaining: Array<string> } = JSON.parse(stdout.trim())
      assert.match(result.threw, /not a socket/)
      assert.deepStrictEqual(result.remaining, [])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("adopts multiple UI fds and a seam UDS fd, enforces partitioning, and never unlinks the socket on close", async () => {
    const dir = makeTempDir("scro-sa-multi-")
    const sockPath = join(dir, "seam.sock")
    const useIpv6 = await hasIpv6Loopback()
    const secondHost = useIpv6 ? "::1" : "127.0.0.1"
    try {
      const bundlePath = await buildListenersBundle(dir)
      const scriptPath = join(dir, "serve-multi.mjs")
      writeFileSync(
        scriptPath,
        `
import readline from "node:readline"
import { resolveSystemdActivatedFds, startSeamActivatedListener, startUiActivatedListeners } from ${JSON.stringify(bundlePath)}
const meta = JSON.parse(process.argv[3])
const activated = resolveSystemdActivatedFds(process.env, process.pid, { requireSeam: true })
const remaining = ["SCRO_SOCKET_ACTIVATED", "LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"].filter((k) => k in process.env)
const seamCalls = []
const seam = await startSeamActivatedListener(
  activated.seamFd,
  async (req) => {
    seamCalls.push(req.method + " " + new URL(req.url).pathname)
    return Response.json({ surface: "seam", method: req.method, path: new URL(req.url).pathname })
  },
  { expectedUnixPath: ${JSON.stringify(sockPath)} },
)
const ui = await startUiActivatedListeners(activated.uiFds, { uiOnly: true }, async (req) =>
  Response.json({ surface: "ui", method: req.method, path: new URL(req.url).pathname }),
)
console.log(JSON.stringify({
  uiFds: activated.uiFds,
  seamFd: activated.seamFd,
  remaining,
  ports: ui.ports,
  uiKeepAlive: ui.servers.map((s) => s.keepAliveTimeout),
  seamKeepAlive: seam.server.keepAliveTimeout,
  seamCalls,
  meta,
}))
const rl = readline.createInterface({ input: process.stdin })
await new Promise((resolve) => rl.once("line", resolve))
await ui.close()
await seam.close()
rl.close()
console.log(JSON.stringify({ closed: true }))
`,
      )
      const spec = {
        fds: [
          { kind: "tcp", host: "127.0.0.1" },
          { kind: "tcp", host: secondHost },
          { kind: "unix", path: sockPath },
        ],
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_FDS: "3", LISTEN_FDNAMES: "ui:ui:seam" },
      }
      const { spawn } = await import("node:child_process")
      const child = spawn("python3", ["-c", pythonLauncher, JSON.stringify(spec), scriptPath, bundlePath], {
        stdio: ["pipe", "pipe", "pipe"],
      })
      const lines: Array<string> = []
      let stderr = ""
      child.stderr.on("data", (d: Buffer) => {
        stderr += d.toString("utf8")
      })
      const waitForLine = (index: number): Promise<string> =>
        new Promise((resolve, reject) => {
          const onLine = () => {
            if (lines.length > index) resolve(lines[index] ?? "")
          }
          let buf = ""
          const onData = (d: Buffer) => {
            buf += d.toString("utf8")
            let nl = buf.indexOf("\n")
            while (nl !== -1) {
              lines.push(buf.slice(0, nl))
              buf = buf.slice(nl + 1)
              nl = buf.indexOf("\n")
            }
            if (lines.length > index) {
              child.stdout.off("data", onData)
              onLine()
            }
          }
          child.stdout.on("data", onData)
          child.once("exit", (code) => {
            if (lines.length <= index) reject(new Error(`child exited (${code}): ${stderr}`))
          })
          onLine()
        })

      try {
        const readyLine = await waitForLine(0)
        const ready: {
          uiFds: Array<number>
          seamFd: number
          remaining: Array<string>
          ports: Array<number>
          uiKeepAlive: Array<number>
          seamKeepAlive: number
          seamCalls: Array<string>
        } = JSON.parse(readyLine)

        assert.deepStrictEqual(ready.uiFds, [3, 4])
        assert.strictEqual(ready.seamFd, 5)
        assert.deepStrictEqual(ready.remaining, [])
        assert.strictEqual(ready.ports.length, 2)
        assert.ok((ready.ports[0] ?? 0) > 0 && (ready.ports[1] ?? 0) > 0)
        assert.deepStrictEqual(ready.uiKeepAlive, [5_000, 5_000])
        assert.strictEqual(ready.seamKeepAlive, 5_000)
        assert.deepStrictEqual(ready.seamCalls, [], "activation probe must not reach baseFetch")

        const [port0, port1] = ready.ports
        assert.strictEqual(await httpGet("127.0.0.1", port0 ?? 0, "/approvals"), 200)
        assert.strictEqual(await httpGet("127.0.0.1", port0 ?? 0, "/v1/authorize", "POST"), 404)
        assert.strictEqual(await httpGet("127.0.0.1", port0 ?? 0, "/V1/authorize", "POST"), 404)
        assert.strictEqual(await httpGet(secondHost, port1 ?? 0, "/approvals"), 200)
        assert.strictEqual(await httpGet(secondHost, port1 ?? 0, "/v1/status"), 404)

        const authRes = await unixRequest(sockPath, "POST", "/v1/authorize")
        assert.strictEqual(authRes.status, 200)
        assert.deepStrictEqual(JSON.parse(authRes.body), { surface: "seam", method: "POST", path: "/v1/authorize" })

        const healthRes = await unixRequest(sockPath, "GET", "/api/health")
        assert.strictEqual(healthRes.status, 200)

        assert.strictEqual((await unixRequest(sockPath, "GET", "/")).status, 404)
        assert.strictEqual((await unixRequest(sockPath, "GET", "/approvals")).status, 404)

        child.stdin.write("close\n")
        const exitCode = await new Promise<number | null>((resolve) => {
          child.once("exit", (code) => resolve(code))
        })
        assert.strictEqual(exitCode, 0, stderr)
        assert.strictEqual(existsSync(sockPath), true, "externally activated UDS socket must not be unlinked on close")
      } finally {
        child.kill("SIGKILL")
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("supports native TLS 1.3 with HSTS on activated UI fds", async () => {
    const dir = makeTempDir("scro-sa-tls-")
    try {
      const certPath = join(dir, "cert.pem")
      const keyPath = join(dir, "key.pem")
      await execFileAsync("openssl", [
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        keyPath,
        "-out",
        certPath,
        "-days",
        "1",
        "-subj",
        "/CN=127.0.0.1",
        "-addext",
        "subjectAltName=IP:127.0.0.1",
      ])
      const cert = readFileSync(certPath, "utf8")
      const bundlePath = await buildListenersBundle(dir)
      const scriptPath = join(dir, "serve-tls.mjs")
      writeFileSync(
        scriptPath,
        `
import { readFileSync } from "node:fs"
import readline from "node:readline"
import { resolveSystemdActivatedFds, startUiActivatedListeners } from ${JSON.stringify(bundlePath)}
const activated = resolveSystemdActivatedFds(process.env, process.pid)
const ui = await startUiActivatedListeners(
  activated.uiFds,
  { uiOnly: true, tls: { cert: readFileSync(${JSON.stringify(certPath)}, "utf8"), key: readFileSync(${JSON.stringify(keyPath)}, "utf8") } },
  async () => new Response("tls-ok", { status: 200 }),
)
console.log(JSON.stringify({ port: ui.ports[0] }))
const rl = readline.createInterface({ input: process.stdin })
await new Promise((resolve) => rl.once("line", resolve))
await ui.close()
rl.close()
`,
      )
      const spec = {
        fds: [{ kind: "tcp", host: "127.0.0.1" }],
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_FDS: "1", LISTEN_FDNAMES: "ui" },
      }
      const { spawn } = await import("node:child_process")
      const child = spawn("python3", ["-c", pythonLauncher, JSON.stringify(spec), scriptPath, bundlePath], {
        stdio: ["pipe", "pipe", "pipe"],
      })
      let stderr = ""
      child.stderr.on("data", (d: Buffer) => {
        stderr += d.toString("utf8")
      })
      try {
        const line = await new Promise<string>((resolve, reject) => {
          let buf = ""
          child.stdout.on("data", (d: Buffer) => {
            buf += d.toString("utf8")
            const nl = buf.indexOf("\n")
            if (nl !== -1) resolve(buf.slice(0, nl))
          })
          child.once("exit", (code) => reject(new Error(`child exited (${code}): ${stderr}`)))
        })
        const { port }: { port: number } = JSON.parse(line)
        const ok = await httpsGet("127.0.0.1", port, "/approvals", cert)
        assert.strictEqual(ok.status, 200)
        assert.strictEqual(ok.hsts, "max-age=31536000")
        assert.strictEqual(ok.protocol, "TLSv1.3")

        const blocked = await httpsGet("127.0.0.1", port, "/v1/authorize", cert)
        assert.strictEqual(blocked.status, 404)
        assert.strictEqual(blocked.hsts, "max-age=31536000")

        child.stdin.write("close\n")
        const exitCode = await new Promise<number | null>((resolve) => {
          child.once("exit", (code) => resolve(code))
        })
        assert.strictEqual(exitCode, 0, stderr)
      } finally {
        child.kill("SIGKILL")
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("closes already-bound UI servers if adopting a later fd fails", async () => {
    const dir = makeTempDir("scro-sa-cleanup-")
    const regularFile = join(dir, "bad-fd.txt")
    writeFileSync(regularFile, "not-a-socket", { mode: 0o600 })
    try {
      const bundlePath = await buildListenersBundle(dir)
      const scriptPath = join(dir, "cleanup.mjs")
      writeFileSync(
        scriptPath,
        `
import { createConnection } from "node:net"
import { startUiActivatedListeners } from ${JSON.stringify(bundlePath)}
const meta = JSON.parse(process.argv[3])
let threw = ""
try {
  await startUiActivatedListeners([3, 4], { uiOnly: true }, async () => new Response("ok"))
} catch (err) {
  threw = err instanceof Error ? err.message : String(err)
}
const connectError = await new Promise((resolve) => {
  const sock = createConnection({ host: "127.0.0.1", port: meta[0].port })
  sock.once("connect", () => {
    sock.destroy()
    resolve("CONNECTED")
  })
  sock.once("error", (err) => {
    resolve(err.code ?? err.message)
  })
})
console.log(JSON.stringify({ threw, connectError, port: meta[0].port }))
`,
      )
      const spec = {
        fds: [
          { kind: "tcp", host: "127.0.0.1" },
          { kind: "file", path: regularFile },
        ],
        env: {},
        setPid: false,
      }
      const { stdout } = await execFileAsync("python3", ["-c", pythonLauncher, JSON.stringify(spec), scriptPath, bundlePath])
      const result: { threw: string; connectError: string; port: number } = JSON.parse(stdout.trim())
      assert.match(result.threw, /not a socket/)
      assert.strictEqual(result.connectError, "ECONNREFUSED")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("does not unlink an externally activated UDS UI socket on close", async () => {
    const dir = makeTempDir("scro-sa-ui-uds-")
    const sockPath = join(dir, "ui.sock")
    try {
      const bundlePath = await buildListenersBundle(dir)
      const scriptPath = join(dir, "ui-uds.mjs")
      writeFileSync(
        scriptPath,
        `
import { resolveSystemdActivatedFds, startUiActivatedListeners } from ${JSON.stringify(bundlePath)}
const activated = resolveSystemdActivatedFds(process.env, process.pid)
const ui = await startUiActivatedListeners(activated.uiFds, { uiOnly: true }, async () => new Response("ok"))
await ui.close()
console.log(JSON.stringify({ closed: true }))
`,
      )
      const spec = {
        fds: [{ kind: "unix", path: sockPath }],
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_FDS: "1", LISTEN_FDNAMES: "ui" },
      }
      const { stdout } = await execFileAsync("python3", ["-c", pythonLauncher, JSON.stringify(spec), scriptPath, bundlePath])
      assert.deepStrictEqual(JSON.parse(stdout.trim()), { closed: true })
      assert.strictEqual(existsSync(sockPath), true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("rejects a TCP socket passed as seam when expectedUnixPath is set and closes it", async () => {
    const dir = makeTempDir("scro-sa-seam-tcp-")
    const expectedUnixPath = join(dir, "seam.sock")
    try {
      const bundlePath = await buildListenersBundle(dir)
      const scriptPath = join(dir, "seam-tcp.mjs")
      writeFileSync(
        scriptPath,
        `
import { createConnection } from "node:net"
import { resolveSystemdActivatedFds, startSeamActivatedListener } from ${JSON.stringify(bundlePath)}
const meta = JSON.parse(process.argv[3])
const activated = resolveSystemdActivatedFds(process.env, process.pid, { requireSeam: true })
let threw = ""
try {
  await startSeamActivatedListener(
    activated.seamFd,
    async () => new Response("should-not-expose"),
    { expectedUnixPath: ${JSON.stringify(expectedUnixPath)} },
  )
} catch (err) {
  threw = err instanceof Error ? err.message : String(err)
}
const connectError = await new Promise((resolve) => {
  const sock = createConnection({ host: "127.0.0.1", port: meta[1].port })
  sock.once("connect", () => {
    sock.destroy()
    resolve("CONNECTED")
  })
  sock.once("error", (err) => {
    resolve(err.code ?? err.message)
  })
})
console.log(JSON.stringify({ threw, connectError }))
`,
      )
      const spec = {
        fds: [
          { kind: "tcp", host: "127.0.0.1" },
          { kind: "tcp", host: "127.0.0.1" },
        ],
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_FDS: "2", LISTEN_FDNAMES: "ui:seam" },
      }
      const { stdout } = await execFileAsync("python3", ["-c", pythonLauncher, JSON.stringify(spec), scriptPath, bundlePath])
      const result: { threw: string; connectError: string } = JSON.parse(stdout.trim())
      assert.match(result.threw, /must be a Unix domain socket, not a TCP socket/)
      assert.strictEqual(result.connectError, "ECONNREFUSED")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("rejects a miswired Unix seam fd whose path differs from expectedUnixPath and closes it", async () => {
    const dir = makeTempDir("scro-sa-seam-miswire-")
    const sockA = join(dir, "seam-a.sock")
    const sockB = join(dir, "seam-b.sock")
    try {
      const bundlePath = await buildListenersBundle(dir)
      const scriptPath = join(dir, "seam-miswire.mjs")
      writeFileSync(
        scriptPath,
        `
import { resolveSystemdActivatedFds, startSeamActivatedListener } from ${JSON.stringify(bundlePath)}
const activated = resolveSystemdActivatedFds(process.env, process.pid, { requireSeam: true })
const calls = []
let threw = ""
try {
  await startSeamActivatedListener(
    activated.seamFd,
    async (req) => {
      calls.push(req.method + " " + new URL(req.url).pathname)
      return new Response("should-not-accept")
    },
    { expectedUnixPath: ${JSON.stringify(sockB)} },
  )
} catch (err) {
  threw = err instanceof Error ? err.message : String(err)
}
console.log(JSON.stringify({ threw, calls }))
`,
      )
      const spec = {
        fds: [
          { kind: "tcp", host: "127.0.0.1" },
          { kind: "unix", path: sockA },
          { kind: "unix", path: sockB },
        ],
        env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_FDS: "3", LISTEN_FDNAMES: "ui:seam:ui" },
      }
      const { stdout } = await execFileAsync("python3", ["-c", pythonLauncher, JSON.stringify(spec), scriptPath, bundlePath])
      const result: { threw: string; calls: Array<string> } = JSON.parse(stdout.trim())
      assert.match(result.threw, /does not serve expected SCRO_GATE_SEAM_SOCKET/)
      assert.deepStrictEqual(result.calls, [])

      // Test that an incoming request arriving on miswired sockA while sockB is
      // being probed is held behind the verification barrier, answers 503, and
      // never invokes baseFetch.
      const barrierDir = makeTempDir("scro-sa-seam-barrier-")
      const barrierSockA = join(barrierDir, "seam-a.sock")
      const barrierSockB = join(barrierDir, "seam-b.sock")
      const barrierScriptPath = join(barrierDir, "seam-barrier.mjs")
      writeFileSync(
        barrierScriptPath,
        `
import { createServer, request as httpRequest } from "node:http"
import { resolveSystemdActivatedFds, startSeamActivatedListener } from ${JSON.stringify(bundlePath)}
const activated = resolveSystemdActivatedFds(process.env, process.pid, { requireSeam: true })
const calls = []
let sockAResponseStatus = null
let probeDoneResolve
const probeDone = new Promise((resolve) => {
  probeDoneResolve = resolve
})
let pendingReqSeenResolve
const pendingReqSeen = new Promise((resolve) => {
  pendingReqSeenResolve = resolve
})
const decoyB = createServer((req, res) => {
  const probeReq = httpRequest(
    { socketPath: ${JSON.stringify(barrierSockA)}, host: "localhost", path: "/api/health", method: "GET" },
    (probeRes) => {
      sockAResponseStatus = probeRes.statusCode ?? null
      probeRes.resume()
      probeRes.on("end", () => {
        probeDoneResolve()
      })
    },
  )
  probeReq.on("error", () => {
    probeDoneResolve()
  })
  // Fail the decoy probe with 404 deterministically only after sockA's HTTP
  // server actually receives the queued GET /api/health behind the barrier.
  void pendingReqSeen.then(() => {
    if (!res.writableEnded && !res.destroyed) {
      res.writeHead(404, { connection: "close" })
      res.end("wrong-socket")
    }
  })
  probeReq.end()
})
await new Promise((resolve) => decoyB.listen(${JSON.stringify(barrierSockB)}, resolve))
const { chmodSync } = await import("node:fs")
chmodSync(${JSON.stringify(barrierSockB)}, 0o600)
let threw = ""
try {
  await startSeamActivatedListener(
    activated.seamFd,
    async (req) => {
      calls.push(req.method + " " + new URL(req.url).pathname)
      return new Response("should-not-invoke")
    },
    {
      expectedUnixPath: ${JSON.stringify(barrierSockB)},
      onPendingRequest: () => {
        pendingReqSeenResolve()
      },
    },
  )
} catch (err) {
  threw = err instanceof Error ? err.message : String(err)
} finally {
  await probeDone
  decoyB.closeAllConnections()
  await new Promise((resolve) => decoyB.close(resolve))
}
console.log(JSON.stringify({ threw, calls, sockAResponseStatus }))
`,
      )
      try {
        const barrierSpec = {
          fds: [
            { kind: "tcp", host: "127.0.0.1" },
            { kind: "unix", path: barrierSockA },
          ],
          env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_FDS: "2", LISTEN_FDNAMES: "ui:seam" },
        }
        const barrierOut = await execFileAsync("python3", [
          "-c",
          pythonLauncher,
          JSON.stringify(barrierSpec),
          barrierScriptPath,
          bundlePath,
        ])
        const barrierRes: { threw: string; calls: Array<string>; sockAResponseStatus: number | null } = JSON.parse(
          barrierOut.stdout.trim(),
        )
        assert.match(barrierRes.threw, /does not serve expected SCRO_GATE_SEAM_SOCKET/)
        assert.deepStrictEqual(barrierRes.calls, [], "baseFetch must never run on a miswired fd")
        assert.strictEqual(barrierRes.sockAResponseStatus, 503)
      } finally {
        rmSync(barrierDir, { recursive: true, force: true })
      }

      // Positive control: sockA fd with expectedUnixPath === sockA succeeds without invoking baseFetch for the probe.
      const okSockDir = makeTempDir("scro-sa-seam-match-")
      const okSockA = join(okSockDir, "seam-a.sock")
      const okScriptPath = join(okSockDir, "seam-match.mjs")
      writeFileSync(
        okScriptPath,
        `
import { resolveSystemdActivatedFds, startSeamActivatedListener } from ${JSON.stringify(bundlePath)}
const activated = resolveSystemdActivatedFds(process.env, process.pid, { requireSeam: true })
const calls = []
const seam = await startSeamActivatedListener(
  activated.seamFd,
  async (req) => {
    calls.push(req.method + " " + new URL(req.url).pathname)
    return new Response("matched", { status: 200 })
  },
  { expectedUnixPath: ${JSON.stringify(okSockA)} },
)
await seam.close()
console.log(JSON.stringify({ ok: true, calls }))
`,
      )
      try {
        const okSpec = {
          fds: [
            { kind: "tcp", host: "127.0.0.1" },
            { kind: "unix", path: okSockA },
          ],
          env: { SCRO_SOCKET_ACTIVATED: "1", LISTEN_FDS: "2", LISTEN_FDNAMES: "ui:seam" },
        }
        const okOut = await execFileAsync("python3", [
          "-c",
          pythonLauncher,
          JSON.stringify(okSpec),
          okScriptPath,
          bundlePath,
        ])
        assert.deepStrictEqual(JSON.parse(okOut.stdout.trim()), { ok: true, calls: [] })
      } finally {
        rmSync(okSockDir, { recursive: true, force: true })
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
