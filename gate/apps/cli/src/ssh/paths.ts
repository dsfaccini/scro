/** Where scro's SSH files live on a machine, and which proxy its SSH calls use. */
import { readFile } from "node:fs/promises"
import { join } from "node:path"
import { Effect } from "effect"
import { SESSION_SSH_SOCKET_ENV } from "../confinement/env-extract"
import { proxyUrlOf, readEnvFile } from "../keys/env-file"
import { envFilePath } from "../run"
import { type BrokerEndpoint, brokerEndpoint } from "./broker-client"

export const sessionSocketVariable = SESSION_SSH_SOCKET_ENV

export const sshConfigPath = (home: string): string => join(home, ".config", "scro", "ssh_config")
export const sshLifelineConfigPath = (home: string): string => join(home, ".config", "scro", "ssh_lifeline_config")
export const machineSocketPath = (home: string): string => join(home, ".config", "scro", "ssh", "agent.sock")

interface MachineEnv {
  readonly home: string
  readonly env: Readonly<Record<string, string>>
}

/** The SSH agent a command of this process uses: its session's, else the machine's. */
export const agentSocketOf = (machine: MachineEnv): string => {
  const session = machine.env[sessionSocketVariable]
  return session === undefined || session === "" ? machineSocketPath(machine.home) : session
}

/** The machine's own endpoint, from its env file alone: the machine's SSH agent outlives every shell. */
export const machineEndpoint = async (home: string): Promise<BrokerEndpoint | string> => {
  const text = await Effect.runPromise(readEnvFile(envFilePath(home)))
  return brokerEndpoint(home, text === undefined ? undefined : proxyUrlOf(text))
}

/** The endpoint of a command: the proxy its environment names, such as a session's, else the env file's. */
export const commandEndpoint = async (machine: MachineEnv): Promise<BrokerEndpoint | string> => {
  const named = [machine.env["HTTPS_PROXY"], machine.env["https_proxy"]].find((v) => v !== undefined && v !== "")
  if (named === undefined) return machineEndpoint(machine.home)
  const endpoint = await brokerEndpoint(machine.home, named)
  if (typeof endpoint !== "string") return endpoint
  // A macOS whole-agent sandbox has a HOME of its own, and its environment names the machine's CA file.
  const caFile = machine.env["NODE_EXTRA_CA_CERTS"]
  if (caFile?.endsWith("/.config/scro/ca.pem") !== true) return endpoint
  const caPem = await readFile(caFile, "utf8").catch(() => undefined)
  return caPem === undefined ? endpoint : { proxyUrl: named, caPem }
}
