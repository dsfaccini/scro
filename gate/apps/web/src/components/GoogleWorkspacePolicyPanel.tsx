import type { ReactNode } from "react"
import { WorkspacePolicy, type WorkspaceRule, workspaceRuleText } from "@scro/core/googleworkspace"
import { workspaceRuleLoopholes } from "../lib/policy-view"
import { InternalDomainsCard } from "./InternalDomainsCard"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const workspace: JsonPolicyGate<WorkspaceRule, WorkspacePolicy> = {
  gate: "googleworkspace",
  name: "Google Workspace",
  policy: WorkspacePolicy,
  ruleText: workspaceRuleText,
  ruleLoopholes: workspaceRuleLoopholes,
}

/** The Google Workspace gate's policy on the policy page (C74), edited as its JSON plus its internal domains. */
export function GoogleWorkspacePolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return (
    <JsonPolicyPanel
      of={workspace}
      gatePick={gatePick}
      afterRules={({ policy, suggestions, busy, review }) => (
        <InternalDomainsCard policy={policy} suggested={suggestions} busy={busy} review={(next) => review(JSON.stringify(next, null, 2))} />
      )}
    />
  )
}
