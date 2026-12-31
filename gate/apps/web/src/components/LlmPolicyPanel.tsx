import type { ReactNode } from "react"
import { llmPayloadVisibilityOf, LlmPolicy, llmPolicyRules, type LlmRule, llmRuleText } from "@scro/core/llm"
import { ruleLoopholesWith } from "../lib/policy-view"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"
import { PayloadVisibilityCard, type PayloadVisibilityOption } from "./PayloadVisibilityCard"

const llm: JsonPolicyGate<LlmRule, LlmPolicy> = {
  gate: "llm",
  name: "Direct LLM",
  policy: LlmPolicy,
  ruleText: llmRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(llmPolicyRules, rule),
}

const llmVisibilityOptions: ReadonlyArray<PayloadVisibilityOption> = [
  {
    value: "summary",
    label: "Summary",
    description: "Shows inference settings, tool names, latest prompt, and system prompt (up to 1,024 chars).",
  },
  {
    value: "redacted",
    label: "Redacted",
    description: "Default on Direct LLM. Shows counts and metadata only — zero prompt text, tool names, function names, or file URIs on approvals or in History.",
  },
  {
    value: "full",
    label: "Full",
    description: "Shows all conversation turns and tool schemas (up to 4,096 chars per field).",
  },
]

/** The opt-in shared direct LLM gate's policy panel, displaying signed rules (including `llm.invoke: allow`) and person-only payload visibility. */
export function LlmPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return (
    <JsonPolicyPanel
      of={llm}
      gatePick={gatePick}
      afterRules={({ policy, busy, review }) => (
        <PayloadVisibilityCard
          active={llmPayloadVisibilityOf(policy)}
          options={llmVisibilityOptions}
          busy={busy}
          onSelect={(value) => {
            const nextPolicy: LlmPolicy = { ...policy, payloadVisibility: value }
            review(JSON.stringify(nextPolicy, null, 2))
          }}
        />
      )}
    />
  )
}
