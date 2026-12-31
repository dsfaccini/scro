import type { ReactNode } from "react"
import { gcpPayloadVisibilityOf, GcpPolicy, gcpPolicyRules, type GcpRule, gcpRuleText } from "@scro/core/gcp"
import { ruleLoopholesWith } from "../lib/policy-view"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"
import { PayloadVisibilityCard, type PayloadVisibilityOption } from "./PayloadVisibilityCard"

const gcp: JsonPolicyGate<GcpRule, GcpPolicy> = {
  gate: "gcp",
  name: "Google Cloud",
  policy: GcpPolicy,
  ruleText: gcpRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(gcpPolicyRules, rule),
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

/** The Google Cloud gate's policy on the policy page (C74), edited as its JSON plus person-only payload visibility. */
export function GcpPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return (
    <JsonPolicyPanel
      of={gcp}
      gatePick={gatePick}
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
