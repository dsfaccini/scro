import {
  SshApproverRequirement,
  sshActionNames,
  sshActions,
  SshPeerHintVisibility,
  SshPolicy,
  type SshRule,
  sshRuleText,
} from "@scro/core/ssh"
import { Option, Schema } from "effect"
import type { ReactNode } from "react"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"
import { Card, Field } from "./ui"

export const sshRuleBuilder = makeRuleBuilderSchema({
  gate: "ssh",
  name: "SSH",
  actionNames: sshActionNames,
  meta: (action) => sshActions[action],
  // A rule cannot allow a login: each signature rests on an approval or a grant.
  modes: ["ask", "deny"],
  fields: [
    { key: "target", label: "SSH target", placeholder: "any server", grantKey: "targetId" },
    { key: "user", label: "Remote user", placeholder: "any user", grantKey: "remoteUser" },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const ssh: JsonPolicyGate<SshRule, SshPolicy> = {
  gate: "ssh",
  name: "SSH",
  policy: SshPolicy,
  ruleText: sshRuleText,
  ruleLoopholes: () => [],
  builder: sshRuleBuilder,
}

const approvers: ReadonlyArray<readonly [SshApproverRequirement, string]> = [
  ["any_passkey", "Any passkey"],
  ["ios_if_paired", "A phone passkey, once an iPhone is paired"],
  ["ios_required", "Only a phone passkey"],
]

const hints: ReadonlyArray<readonly [SshPeerHintVisibility, string]> = [
  ["hidden", "Nothing"],
  ["command_only", "The program's name"],
  ["redacted_argv", "The name and redacted arguments"],
]

const approverOf = Schema.decodeUnknownOption(SshApproverRequirement)
const hintOf = Schema.decodeUnknownOption(SshPeerHintVisibility)

/** Who may approve an SSH login, and what the approval shows of the command. Each change opens the policy review. */
export function SshLoginsCard({
  policy,
  busy,
  failure,
  review,
}: {
  readonly policy: SshPolicy
  readonly busy: boolean
  readonly failure: ReactNode
  readonly review: (next: SshPolicy) => void
}) {
  return (
    <Card
      title="Logins"
      about="A phone passkey is the scro app's, or the one that paired or set up your iPhone. The gate process enforces this setting; set a requirement you rely on in the SSH target (or SCRO_PROXY_SSH_APPROVER_FLOOR) so the proxy process enforces it too. The command is what the machine reports about itself: scro cannot verify it, so read it as a hint."
    >
      <div className="stack stack-sm">
        <Field label="Who may approve">
          {(control) => (
            <select
              {...control}
              value={policy.approverRequirement}
              disabled={busy}
              onChange={(event) => {
                const next = approverOf(event.target.value)
                if (Option.isSome(next)) review({ ...policy, approverRequirement: next.value })
              }}
            >
              {approvers.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Shown of the command">
          {(control) => (
            <select
              {...control}
              value={policy.peerHintVisibility}
              disabled={busy}
              onChange={(event) => {
                const next = hintOf(event.target.value)
                if (Option.isSome(next)) review({ ...policy, peerHintVisibility: next.value })
              }}
            >
              {hints.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          )}
        </Field>
        {failure}
      </div>
    </Card>
  )
}

/** The SSH gate's policy on the policy page. */
export function SshPolicyPanel(props: LazyGatePanelProps) {
  return (
    <JsonPolicyPanel
      of={ssh}
      {...props}
      beforeRules={({ policy, busy, review, failure }) => (
        <SshLoginsCard policy={policy} busy={busy} failure={failure} review={(next) => review(JSON.stringify(next, null, 2))} />
      )}
    />
  )
}
