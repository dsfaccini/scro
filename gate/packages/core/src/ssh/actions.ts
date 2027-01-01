/**
 * The actions of the SSH gate: a login whose signature the proxy process's SSH
 * broker makes. The proxy process signs only for a passkey assertion it
 * verified itself, once or through a grant, so no rule can `allow` a login.
 */
import type { ActionMeta } from "../policy"

export const sshGateId = "ssh"

export const sshHosts: ReadonlyArray<string> = ["ssh.scro.agent"]

/** The URL a login's signed intent and request record name. */
export const sshSignUrl = "https://ssh.scro.agent/v1/sign"

export const sshActionNames = ["ssh.connect", "ssh.connect_unknown_host", "ssh.forward_auth"] as const
export type SshActionName = (typeof sshActionNames)[number]

/** The rules take no condition besides `when.agent`. */
export type SshActionMeta = ActionMeta<never>

export const sshActions: Readonly<Record<SshActionName, SshActionMeta>> = {
  "ssh.connect": {
    description: "Log in to an enrolled SSH target",
    defaultMode: "ask",
    grantCap: { minutes: 8 * 60, uses: 200 },
    fixedCap: true,
    capReason: "A login gives a full SSH connection, so a grant covers one user on one server with one key.",
    locked: false,
    conditions: [],
  },
  "ssh.connect_unknown_host": {
    description: "Log in to a server that is not enrolled",
    defaultMode: "ask",
    grantCap: "none",
    locked: false,
    conditions: [],
  },
  "ssh.forward_auth": {
    description: "Log in through a forwarded SSH agent",
    defaultMode: "deny",
    grantCap: "none",
    locked: false,
    conditions: [],
  },
}

/** Actions an agent proposes to loosen alone, for the person's red confirmation. */
export const isSshHighImpact = (action: SshActionName): boolean => action !== "ssh.connect"
