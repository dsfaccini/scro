import { type ReactNode, useState } from "react"
import { WorkspacePolicy, workspacePolicyRules, type WorkspaceRule, workspaceRuleText } from "@scro/core/googleworkspace"
import { ruleLoopholesWith } from "../lib/policy-view"
import { InternalDomainsCard } from "./InternalDomainsCard"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const workspace: JsonPolicyGate<WorkspaceRule, WorkspacePolicy> = {
  gate: "googleworkspace",
  name: "Google Workspace",
  policy: WorkspacePolicy,
  ruleText: workspaceRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(workspacePolicyRules, rule),
}

/** The Google Workspace gate's policy on the policy page (C74), edited as its JSON plus its internal domains. */
export function GoogleWorkspacePolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  // Kept here, so a review the person cancels leaves what they typed.
  const [typed, setTyped] = useState("")
  return (
    <JsonPolicyPanel
      of={workspace}
      gatePick={gatePick}
      beforeRules={({ policy, suggestions, busy, review, failure }) => (
        <InternalDomainsCard
          policy={policy}
          suggested={suggestions}
          busy={busy}
          failure={failure}
          typed={typed}
          onTyped={setTyped}
          review={(next) => review(JSON.stringify(next, null, 2))}
        />
      )}
    />
  )
}
