/** Where scro's SSH files live on a machine, and which proxy its SSH calls use. */
import { join } from "node:path"
import { Effect } from "effect"
import { proxyUrlOf, readEnvFile } from "../keys/env-file"
import { envFilePath } from "../run"
import { type BrokerEndpoint, brokerEndpoint } from "./broker-client"

/** Names the SSH agent of a `scro run` session, which goes before the machine's own. */
export const sessionSocketVariable = "SCRO_SSH_AUTH_SOCK"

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
  return named === undefined ? machineEndpoint(machine.home) : brokerEndpoint(machine.home, named)
}
