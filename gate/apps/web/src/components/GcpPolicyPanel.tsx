import { gcpActionNames, gcpActions, gcpPayloadVisibilityOf, GcpPolicy, gcpPolicyRules, type GcpRule, gcpRuleText } from "@scro/core/gcp"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { ruleLoopholesWith } from "../lib/policy-view"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"
import { PayloadVisibilityCard, type PayloadVisibilityOption } from "./PayloadVisibilityCard"

const builder = makeRuleBuilderSchema({
  gate: "gcp",
  name: "Google Cloud",
  actionNames: gcpActionNames,
  meta: (action) => gcpActions[action],
  fields: [
    { key: "project", label: "Project", placeholder: "e.g. my-project", dimensions: ["project"] },
    { key: "location", label: "Location / Region", placeholder: "e.g. us-central1", dimensions: ["location"] },
    { key: "resource", label: "Resource", placeholder: "e.g. gs://bucket/prefix*", dimensions: ["bucket", "endpoint", "resource"] },
    { key: "when.model", label: "Model", placeholder: "e.g. gemini-*", dimensions: ["model"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const gcp: JsonPolicyGate<GcpRule, GcpPolicy> = {
  gate: "gcp",
  name: "Google Cloud",
  policy: GcpPolicy,
  ruleText: gcpRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(gcpPolicyRules, rule),
  builder,
}

const gcpVisibilityOptions: ReadonlyArray<PayloadVisibilityOption> = [
  {
    value: "summary",
    label: "Summary",
    description: "Shows inference settings, tool names, latest prompt, and system prompt (up to 1,024 chars).",
  },
  {
    value: "redacted",
    label: "Redacted",
    description: "Default on Google Cloud. Shows counts and metadata only — zero prompt text, tool names, function names, or file URIs on approvals or in History.",
  },
  {
    value: "full",
    label: "Full",
    description: "Shows all conversation turns and tool schemas (up to 4,096 chars per field).",
  },
]

/** The Google Cloud gate's policy on the policy page (C74), with schema-driven rule builder, JSON mode, and payload visibility. */
export function GcpPolicyPanel(props: LazyGatePanelProps) {
  return (
    <JsonPolicyPanel
      of={gcp}
      {...props}
      afterRules={({ policy, busy, review }) => (
        <PayloadVisibilityCard
          active={gcpPayloadVisibilityOf(policy)}
          options={gcpVisibilityOptions}
          busy={busy}
          onSelect={(value) => {
            const nextPolicy: GcpPolicy = { ...policy, payloadVisibility: value }
            review(JSON.stringify(nextPolicy, null, 2))
          }}
        />
      )}
    />
  )
}
