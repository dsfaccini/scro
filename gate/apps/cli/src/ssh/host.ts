/**
 * The processes that hold an SSH agent: `scro ssh agent` for the machine, and
 * `scro run` for each session it opens.
 */
import { spawn } from "node:child_process"
import { mkdtemp, readFile, realpath, rm } from "node:fs/promises"
import { join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { Option, Schema } from "effect"
import packageJson from "../../package.json" with { type: "json" }
import { writeAtomically } from "../intake/rewrite"
import { readSshAgentStatus, startSshAgent } from "./agent-server"
import { brokerEndpoint, type SshIdentity } from "./broker-client"
import { machineEndpoint, machineSocketPath, sessionSocketVariable } from "./paths"
import { sshIsInstalled } from "./setup"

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
 * ssh`, whose SSH stays as it was.
 */
export const startSessionAgent = async (home: string, proxyUrl: string): Promise<SessionSshAgent | undefined> => {
  if (!(await sshIsInstalled(home))) return undefined
  // A socket path holds about 100 bytes, which the folder macOS names in TMPDIR can use up.
  const directory = await mkdtemp(join(await realpath("/tmp"), "scro-ssh-"))
  const removeDirectory = () => rm(directory, { recursive: true, force: true })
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
