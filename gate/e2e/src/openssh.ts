/** The system's OpenSSH: its `ssh` and an unprivileged `sshd` on loopback, which read nothing of the person's own SSH setup. */
import { spawn, spawnSync } from "node:child_process"
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { connect, createServer } from "node:net"
import { join } from "node:path"
import { waitFor } from "./processes"

const binaries = { ssh: "/usr/bin/ssh", sshd: "/usr/sbin/sshd", keygen: "/usr/bin/ssh-keygen" } as const
export const sshBinary = binaries.ssh

/** Whether this machine has OpenSSH. CI installs it, so there a missing binary fails instead. */
export const hasOpenSsh = (): boolean => {
  const missing = Object.values(binaries).filter((path) => !existsSync(path))
  if (missing.length > 0 && process.env["CI"] === "true") {
    throw new Error(`${missing.join(", ")} not found: install openssh-client and openssh-server in this job`)
  }
  return missing.length === 0
}

const freePort = () =>
  new Promise<number>((resolve, reject) => {
    const server = createServer()
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => {
      const address = server.address()
      const port = typeof address === "object" && address !== null ? address.port : 0
      server.close(() => resolve(port))
    })
  })

/** Whether an SSH server answers on `port`. */
const answers = (port: number) =>
  new Promise<true | undefined>((resolve) => {
    const socket = connect(port, "127.0.0.1")
    const finish = (value: true | undefined) => {
      socket.destroy()
      resolve(value)
    }
    socket.setTimeout(1_000, () => finish(undefined))
    socket.once("error", () => finish(undefined))
    socket.once("close", () => resolve(undefined))
    socket.once("data", (banner) => finish(banner.toString("latin1").startsWith("SSH-") ? true : undefined))
  })

export interface Sshd {
  readonly port: number
  readonly hostKeyFile: string
  /** The server's line of a `known_hosts` file. */
  readonly knownHost: string
  readonly log: () => string
  readonly stop: () => Promise<void>
}

/** An `sshd` that lets in this process's user with `authorizedKey` and no other way. Its files go in `dir`. */
export const startSshd = async (dir: string, authorizedKey: string): Promise<Sshd> => {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const hostKey = join(dir, "host_key")
  const made = spawnSync(binaries.keygen, ["-q", "-t", "ed25519", "-N", "", "-C", "e2e", "-f", hostKey], { encoding: "utf8" })
  if (made.status !== 0) throw new Error(`ssh-keygen: ${made.stderr}`)
  const authorizedKeys = join(dir, "authorized_keys")
  writeFileSync(authorizedKeys, `${authorizedKey}\n`, { mode: 0o600 })
  const port = await freePort()
  const config = join(dir, "sshd_config")
  writeFileSync(
    config,
    [
      `Port ${port}`,
      "ListenAddress 127.0.0.1",
      `HostKey ${hostKey}`,
      `AuthorizedKeysFile ${authorizedKeys}`,
      `PidFile ${join(dir, "sshd.pid")}`,
      "StrictModes no",
      "UsePAM no",
      "PasswordAuthentication no",
      "KbdInteractiveAuthentication no",
      "LogLevel VERBOSE",
      "",
    ].join("\n"),
    { mode: 0o600 },
  )
  const child = spawn(binaries.sshd, ["-D", "-e", "-f", config], { stdio: ["ignore", "ignore", "pipe"] })
  let log = ""
  child.stderr.setEncoding("utf8").on("data", (chunk: string) => (log += chunk))
  const exited = new Promise<void>((resolve) => child.once("exit", () => resolve()))
  const stop = async () => {
    if (child.exitCode === null) {
      child.kill("SIGTERM")
      const timer = setTimeout(() => {
        if (child.exitCode === null) child.kill("SIGKILL")
      }, 5_000)
      timer.unref()
      await exited
      clearTimeout(timer)
    }
    child.stderr.destroy()
  }
  try {
    await waitFor("sshd", 10_000, () => {
      if (child.exitCode !== null) throw new Error(`sshd ended early: ${log}`)
      return answers(port)
    })
  } catch (error) {
    await stop()
    throw error
  }
  const [type, blob] = readFileSync(`${hostKey}.pub`, "utf8").split(" ")
  return { port, hostKeyFile: `${hostKey}.pub`, knownHost: `[127.0.0.1]:${port} ${type} ${blob}`, log: () => log, stop }
}
