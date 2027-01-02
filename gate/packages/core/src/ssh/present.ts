/** The SSH gate's approval card, grant offer and unsigned context. */
import { Result } from "effect"
import type { GatePresenter, GrantPresentation } from "../gate-module"
import { agentIdLabel, grantOfferGroup, isCloudJobInstance } from "../grant"
import { canonicalJson } from "../intent"
import { boundText, type ContextLine, contextLine, type GrantOffer, renderBounds, type ViewItem } from "../render-model"
import { letsThroughWith, policyEndsWith } from "../stop-asking"
import { stricterApprover } from "./approver"
import { coveringSshGrants, type SshGrant, sshGrantCapFor, sshGrantReach, type SshGrantScope, sshGrantScopeFor, sshGrantWidth } from "./grant"
import type { SshGateTypes } from "./index"
import { type SshIntent, sshIntentCallAction, sshLoginTitle } from "./intent"
import { evaluateSsh, type SshPolicy, sshPolicyChangePresentation } from "./policy"

const grantView = (intent: object, scope: SshGrantScope): GrantPresentation => {
  const reach = sshGrantReach(scope)
  return {
    label: boundText(`${reach.charAt(0).toUpperCase()}${reach.slice(1)}`, renderBounds.label),
    tone: "warning",
    items: [
      { label: "Action", ref: "/action", style: "code" },
      { label: "Target id", ref: "/targetId", style: "code" },
      { label: "Remote user", ref: "/remoteUser", style: "code" },
      { label: "SSH key", ref: "/credentialId", style: "code" },
      ...(scope.groupId === undefined
        ? []
        : [{ label: isCloudJobInstance(scope.groupId) ? "Run" : "Session group", ref: "/groupId", style: "code" } satisfies ViewItem]),
      { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
      { label: "Minutes", ref: "/limit/minutes", style: "plain" },
      { label: "Uses", ref: "/limit/uses", style: "plain" },
    ],
  }
}

export const sshPresenter: GatePresenter<SshGateTypes> = {
  approval: (intent) => [
    {
      title: sshLoginTitle(intent.actions[0]),
      items: [
        ...intent.facts.map((f, i): ViewItem => ({ label: f.label, ref: `/facts/${i}/value`, style: f.code ? "code" : "plain" })),
        { label: agentIdLabel(intent), ref: "/agentId", style: "code" },
      ],
    },
  ],
  grant: (intent, _width, scope) => grantView(intent, scope),
  policyChange: sshPolicyChangePresentation,
  changes: {},
}

export const sshGrantOffer = (policy: SshPolicy, intent: SshIntent): GrantOffer | null => {
  const action = sshIntentCallAction(intent)
  const cap = sshGrantCapFor(policy, action.action)
  if (cap === "none") return null
  const scope = sshGrantScopeFor(policy, { agentId: intent.agentId, action, limit: cap })
  if (Result.isFailure(scope)) return null
  const { limit: _limit, ...withoutLimit } = scope.success
  const text = canonicalJson(withoutLimit)
  if (Result.isFailure(text)) return null
  const shown = grantView(intent, scope.success)
  const group = grantOfferGroup(intent.instanceId)
  return {
    action: action.action,
    cap,
    choices: [{ width: sshGrantWidth, label: shown.label, tone: shown.tone, scope: text.success, view: shown.items }],
    chosen: null,
    ...(group === undefined ? {} : { group }),
  }
}

export const sshNoGrantReason = (policy: SshPolicy, intent: SshIntent): string | undefined => {
  const { action } = intent.actions[0]
  return sshGrantCapFor(policy, action) === "none" ? "This approval covers one login." : undefined
}

/** What a login asks of its approver: the strictest of the policy, the SSH target and the proxy process's floor. */
export const sshIntentApprover = (policy: SshPolicy, intent: SshIntent) => {
  const { approverRequirement, approverFloor } = intent.actions[0]
  const asked = stricterApprover(policy.approverRequirement, approverRequirement)
  return approverFloor === undefined ? asked : stricterApprover(asked, approverFloor)
}

export const sshApprovalContext = (policy: SshPolicy, intent: SshIntent, offer: GrantOffer | null): ReadonlyArray<ContextLine> => {
  const a = intent.actions[0]
  const requirement = sshIntentApprover(policy, intent)
  const noGrant = offer === null ? sshNoGrantReason(policy, intent) : undefined
  return [
    ...(a.action === "ssh.forward_auth"
      ? [contextLine("Forwarded agent", "Another server asks for this login through the agent your machine forwarded to it. Approve only if you started it.", "danger")]
      : []),
    ...(a.targetId === "unknown"
      ? [contextLine("Unenrolled SSH host key", "Single login only. Verify the SHA256 fingerprint before you approve.", "danger")]
      : a.hostKeyFingerprint === ""
        ? [contextLine("Host key not proven", "This login used plain publickey, so nothing proves which server it reaches. Check PubkeyAuthentication in the client's SSH config if you expected proof.", "warning")]
        : []),
    ...(requirement === "any_passkey"
      ? []
      : a.phonePaired || requirement === "ios_required"
        ? [contextLine("Approve on your iPhone", "Only a phone passkey can approve this login: the scro app's, or the one that paired or set up your iPhone.", "info")]
        : [contextLine("No iPhone paired", "Any of your passkeys can approve this login until you pair the scro app.", "warning")]),
    ...(noGrant === undefined ? [] : [contextLine("No grant", noGrant, "info")]),
  ].slice(0, renderBounds.context)
}

/** The command the client's machine reports, beside the signed facts. */
export const sshPeerHintLine = (hint: string): ContextLine => contextLine("Unverified client command hint", hint, "warning")

/** Whether `grants` would let a login like this one through, so the person need not decide it. */
export const sshLetsThrough = (policy: SshPolicy, intent: SshIntent, grants: ReadonlyArray<SshGrant>, now: number): boolean => {
  const decision = evaluateSsh(policy, { agentId: intent.agentId, action: sshIntentCallAction(intent) })
  const request = { agentId: intent.agentId, instanceId: intent.instanceId, now }
  return letsThroughWith(decision.mode, () => coveringSshGrants(policy, decision, grants, request) !== undefined)
}

export const sshPolicyEnds = (policy: SshPolicy, intent: SshIntent, grant: SshGrant | null, now: number): "policy" | "forbidden" | null => {
  const decision = evaluateSsh(policy, { agentId: intent.agentId, action: sshIntentCallAction(intent) })
  const request = { agentId: intent.agentId, instanceId: intent.instanceId, now }
  return policyEndsWith(decision.mode, grant === null ? null : () => coveringSshGrants(policy, decision, [grant], request) !== undefined)
}
