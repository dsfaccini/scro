/** What the SSH gate tells an agent. The proxy process shows each message as `scro: …` in the SSH client's output. */
import type { DeniedRequest, DenyShape } from "@scro/core"
import { type SshCallAction, sshLoginTitle } from "@scro/core/ssh"

export const sshActionText = (action: SshCallAction): string => sshLoginTitle(action)

export const sshPolicyDenyMessage = (action: Pick<SshCallAction, "action" | "targetId" | "remoteUser">): string =>
  action.action === "ssh.forward_auth"
    ? "scro: denied this SSH login by policy: it came through a forwarded SSH agent. Connect to the server directly, or use ProxyJump (ssh -J) in place of agent forwarding."
    : action.action === "ssh.connect_unknown_host"
      ? "scro: denied this SSH login by policy: the server is not an SSH target. Ask the person to approve it with scro ssh target add."
      : `scro: denied this SSH login to ${action.targetId} as ${action.remoteUser} by policy. Ask the person, or propose a narrower rule with scro policy propose --gate ssh.`

export const sshDenyAnswer = (
  _request: DeniedRequest,
  deny: { readonly status: number; readonly message: string; readonly pendingApproval: boolean },
): DenyShape => ({
  decision: "deny",
  status: deny.status,
  content_type: "application/json",
  body: JSON.stringify({ error: deny.pendingApproval ? "scro_approval_pending" : "scro_denied", message: deny.message }),
})
