import { useState } from "react"
import { workspaceActionNames, workspaceActions, WorkspacePolicy, workspacePolicyRules, type WorkspaceRule, workspaceRuleText } from "@scro/core/googleworkspace"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { ruleLoopholesWith } from "../lib/policy-view"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { InternalDomainsCard } from "./InternalDomainsCard"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const builder = makeRuleBuilderSchema({
  gate: "googleworkspace",
  name: "Google Workspace",
  actionNames: workspaceActionNames,
  meta: (action) => workspaceActions[action],
  fields: [
    { key: "when.recipientDomain", label: "Recipient domain", placeholder: "e.g. example.com", dimensions: ["recipientDomain"] },
    { key: "when.recipient", label: "Recipient", placeholder: "e.g. user@example.com", dimensions: ["recipient"] },
    { key: "when.file", label: "File ID", placeholder: "any file", dimensions: ["file"] },
    { key: "when.attachments", label: "Attachments", placeholder: "none or some", choices: ["none", "some"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const workspace: JsonPolicyGate<WorkspaceRule, WorkspacePolicy> = {
  gate: "googleworkspace",
  name: "Google Workspace",
  policy: WorkspacePolicy,
  ruleText: workspaceRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(workspacePolicyRules, rule),
  builder,
}

/** The Google Workspace gate's policy on the policy page (C74), with schema-driven rule builder, JSON mode, and internal domains. */
export function GoogleWorkspacePolicyPanel(props: LazyGatePanelProps) {
  const [typed, setTyped] = useState("")
  return (
    <JsonPolicyPanel
      of={workspace}
      {...props}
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
