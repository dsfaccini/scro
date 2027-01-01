import { llmActionNames, llmActions, llmPayloadVisibilityOf, LlmPolicy, llmPolicyRules, type LlmRule, llmRuleText } from "@scro/core/llm"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { ruleLoopholesWith } from "../lib/policy-view"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"
import { PayloadVisibilityCard, type PayloadVisibilityOption } from "./PayloadVisibilityCard"

const builder = makeRuleBuilderSchema({
  gate: "llm",
  name: "Direct LLM",
  actionNames: llmActionNames,
  meta: (action) => llmActions[action],
  fields: [
    { key: "provider", label: "Provider", placeholder: "openai | anthropic | gemini | openrouter", choices: ["openai", "anthropic", "gemini", "openrouter"] },
    { key: "model", label: "Model pattern", placeholder: "e.g. gpt-5*", dimensions: ["model"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const llm: JsonPolicyGate<LlmRule, LlmPolicy> = {
  gate: "llm",
  name: "Direct LLM",
  policy: LlmPolicy,
  ruleText: llmRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(llmPolicyRules, rule),
  builder,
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

/** The opt-in shared direct LLM gate's policy panel, with schema-driven rule builder, JSON mode, and payload visibility. */
export function LlmPolicyPanel(props: LazyGatePanelProps) {
  return (
    <JsonPolicyPanel
      of={llm}
      {...props}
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
