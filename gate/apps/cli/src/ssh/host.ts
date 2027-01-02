/**
 * The processes that hold an SSH agent: `scro ssh agent` for the machine, and
 * `scro run` for each session it opens.
 */
import { spawn } from "node:child_process"
import { access, constants, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises"
import { dirname, isAbsolute, join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { Option, Schema } from "effect"
import packageJson from "../../package.json" with { type: "json" }
import { writeAtomically } from "../intake/rewrite"
import { readSshAgentStatus, startSshAgent } from "./agent-server"
import { brokerEndpoint, callSshBroker, type SshIdentity, TargetsReply } from "./broker-client"
import { machineEndpoint, machineSocketPath, sessionSocketVariable } from "./paths"
import { renderSandboxSshConfig, sshIsInstalled } from "./setup"

const startMillis = 5_000
const startPollMillis = 50

const KnownKeys = Schema.fromJsonString(
  Schema.Struct({
    keys: Schema.Array(Schema.Struct({ id: Schema.String, fingerprint: Schema.String, deprecated_after: Schema.optionalKey(Schema.String) })),
  }),
)
export type KnownSshKey = (typeof KnownKeys.Type)["keys"][number]

const knownKeysPath = (home: string): string => join(home, ".config", "scro", "ssh", "keys.json")

/** Keeps the ids and fingerprints of the vault's SSH keys for `scro doctor`, which calls no network. */
const rememberKeys = async (home: string, keys: ReadonlyArray<SshIdentity>): Promise<void> => {
  const text = JSON.stringify({
    keys: keys.map((k) => ({
      id: k.credential_id,
      fingerprint: k.fingerprint_sha256,
      ...(k.deprecated_after === undefined ? {} : { deprecated_after: k.deprecated_after }),
    })),
  })
  if ((await readFile(knownKeysPath(home), "utf8").catch(() => undefined)) === text) return
  await writeAtomically(knownKeysPath(home), new TextEncoder().encode(text), 0o600, "ssh")
}

/** The vault's SSH keys as the machine's agent last saw them. */
export const knownSshKeys = async (home: string): Promise<ReadonlyArray<KnownSshKey>> => {
  const text = await readFile(knownKeysPath(home), "utf8").catch(() => "")
  return Option.match(Schema.decodeUnknownOption(KnownKeys)(text), { onNone: () => [], onSome: (known) => known.keys })
}

/** Runs the machine's SSH agent until `signal` aborts or another agent replaces it. */
export const serveMachineAgent = async (home: string, signal: AbortSignal): Promise<void> => {
  const agent = await startSshAgent({
    socketPath: machineSocketPath(home),
    endpoint: () => machineEndpoint(home),
    onIdentities: (keys) => void rememberKeys(home, keys).catch(() => undefined),
  })
  const stopped = new Promise<void>((resolve) => {
    if (signal.aborted) resolve()
    else signal.addEventListener("abort", () => resolve(), { once: true })
  })
  await Promise.race([agent.replaced, stopped])
  await agent.close()
}

/** Starts the machine's SSH agent unless one of this CLI's version answers. False when it did not start. */
export const ensureMachineAgent = async (home: string, self: ReadonlyArray<string>, env: Readonly<Record<string, string>>): Promise<boolean> => {
  const socketPath = machineSocketPath(home)
  const runs = async () => (await readSshAgentStatus(socketPath))?.version === packageJson.version
  if (await runs()) return true
  const [command, ...args] = self
  if (command === undefined) return false
  const child = spawn(command, [...args, "ssh", "agent"], { detached: true, stdio: "ignore", env: { ...env, HOME: home }, cwd: "/" })
  const failed = new Promise<boolean>((resolve) => {
    child.once("error", () => resolve(false))
    child.once("exit", () => resolve(false))
  })
  const started = (async () => {
    const end = Date.now() + startMillis
    while (Date.now() < end) {
      await sleep(startPollMillis)
      if (await runs()) return true
    }
    return false
  })()
  const ok = await Promise.race([failed, started])
  child.removeAllListeners()
  child.unref()
  return ok
}

export interface SessionSshAgent {
  /** The folder that holds the socket; a sandbox must show it. */
  readonly directory: string
  readonly env: Readonly<Record<string, string>>
  readonly close: () => Promise<void>
}

/**
 * An SSH agent for one `scro run` session, which uses the session's own
 * credentials and ends with it. `undefined` on a machine without `scro setup
 * ssh`, whose SSH stays as it was. The socket goes in `sandboxDirectory`, which
 * its owner removes, or else in a folder of its own.
 */
export const startSessionAgent = async (home: string, proxyUrl: string, sandboxDirectory?: string): Promise<SessionSshAgent | undefined> => {
  if (!(await sshIsInstalled(home))) return undefined
  // A socket path holds about 100 bytes, which the folder macOS names in TMPDIR can use up.
  const directory = sandboxDirectory ?? (await mkdtemp(join(await realpath("/tmp"), "scro-ssh-")))
  const removeDirectory = async () => {
    if (sandboxDirectory === undefined) await rm(directory, { recursive: true, force: true })
  }
  try {
    const agent = await startSshAgent({ socketPath: join(directory, "agent.sock"), endpoint: () => brokerEndpoint(home, proxyUrl) })
    return {
      directory,
      env: { SSH_AUTH_SOCK: agent.socketPath, [sessionSocketVariable]: agent.socketPath },
      close: async () => {
        await agent.close()
        await removeDirectory()
      },
    }
  } catch (error) {
    await removeDirectory()
    throw error
  }
}

const targetsMillis = 3_000

/** The key type an SSH public key blob starts with, or `undefined` for a blob that is none. */
const keyTypeOf = (publicKey: string): string | undefined => {
  const blob = Buffer.from(publicKey, "base64")
  if (blob.length < 4) return undefined
  const type = blob.subarray(4, 4 + blob.readUInt32BE(0)).toString("latin1")
  return /^[a-z0-9@.-]+$/.test(type) ? type : undefined
}

/**
 * The host keys of the SSH targets as `known_hosts` lines, so a sandbox without
 * the person's own file still recognizes them. Empty when the proxy process does
 * not answer in time: OpenSSH then asks about each server, as it does for a new one.
 */
const targetKnownHosts = async (home: string, proxyUrl: string): Promise<string> => {
  const endpoint = await brokerEndpoint(home, proxyUrl)
  if (typeof endpoint === "string") return ""
  const reply = await Promise.race([
    callSshBroker(endpoint, "GET", "/v1/targets", TargetsReply, { timeoutMillis: targetsMillis }),
    sleep(targetsMillis, undefined, { ref: false }),
  ])
  if (reply === undefined || reply._tag !== "Ok") return ""
  const lines = reply.value.targets.flatMap((target) => {
    if (!/^[A-Za-z0-9.:_-]+$/.test(target.dial_host)) return []
    const host = target.port === 22 ? target.dial_host : `[${target.dial_host}]:${target.port}`
    return target.host_keys.flatMap((key) => {
      const type = keyTypeOf(key.public_key_b64)
      return type === undefined ? [] : [`${host} ${type} ${key.public_key_b64}\n`]
    })
  })
  return lines.join("")
}

export interface SandboxSshFiles {
  readonly home: string
  /** The session's own proxy URL. */
  readonly proxyUrl: string
  /** The command that runs this CLI inside the sandbox. */
  readonly self: ReadonlyArray<string>
  /** The folder with the agent's socket, and where the sandbox sees it. */
  readonly directory: string
  readonly seenAt: string
  readonly configFile: string
  /** Where OpenSSH in the sandbox keeps the host keys it accepts. */
  readonly userKnownHosts: string
}

/** Writes the SSH config of a whole-agent sandbox, and the host keys it names. */
export const writeSandboxSsh = async (files: SandboxSshFiles): Promise<void> => {
  const knownHosts = "ssh_known_hosts"
  await writeFile(join(files.directory, knownHosts), await targetKnownHosts(files.home, files.proxyUrl), { mode: 0o600 })
  await mkdir(dirname(files.configFile), { recursive: true, mode: 0o700 })
  await writeFile(
    files.configFile,
    renderSandboxSshConfig({
      self: files.self,
      socketPath: join(files.seenAt, "agent.sock"),
      userKnownHosts: files.userKnownHosts,
      targetKnownHosts: join(files.seenAt, knownHosts),
    }),
    { mode: 0o600 },
  )
}

const sshTools = ["ssh", "scp", "sftp"] as const

const shellWord = (text: string): string => `'${text.replaceAll("'", "'\\''")}'`

const findTool = async (name: string, path: string): Promise<string | undefined> => {
  for (const folder of path.split(":").filter((f) => isAbsolute(f))) {
    const file = join(folder, name)
    if (await access(file, constants.X_OK).then(() => true, () => false)) return file
  }
  return undefined
}

export interface SshWrappers {
  /** `PATH` with the wrappers first. */
  readonly path: string
  /** The wrapper of each tool, by name. */
  readonly tools: ReadonlyMap<string, string>
}

/**
 * OpenSSH finds `~/.ssh/config` through the user database, not `HOME`, so a
 * macOS sandbox with a HOME of its own needs `ssh`, `scp` and `sftp` wrappers that
 * name the sandbox's config.
 */
export const writeSshWrappers = async (input: {
  readonly sandboxTempDir: string
  readonly sandboxHome: string
  readonly configFile: string
  readonly path: string
}): Promise<SshWrappers> => {
  const folder = join(input.sandboxTempDir, "bin")
  await mkdir(folder, { mode: 0o700 })
  const tools = new Map<string, string>()
  for (const name of sshTools) {
    const real = await findTool(name, input.path)
    if (real === undefined) continue
    const wrapper = join(folder, name)
    await writeFile(wrapper, `#!/bin/sh\nexec ${shellWord(real)} -F ${shellWord(input.configFile)} "$@"\n`, { mode: 0o700 })
    tools.set(name, wrapper)
  }
  // macOS's /etc/zprofile and /etc/profile put the system's folders first again in a login shell.
  const profile = `export PATH=${shellWord(folder)}:"$PATH"\n`
  for (const name of [".zprofile", ".profile"]) await writeFile(join(input.sandboxHome, name), profile, { mode: 0o600 })
  return { path: `${folder}:${input.path}`, tools }
}
