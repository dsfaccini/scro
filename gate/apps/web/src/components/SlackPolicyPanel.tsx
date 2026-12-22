import type { ReactNode } from "react"
import { SlackPolicy, type SlackRule, slackRuleLoopholes, slackRuleText } from "@scro/core/slack"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const slack: JsonPolicyGate<SlackRule, SlackPolicy> = {
  gate: "slack",
  name: "Slack",
  policy: SlackPolicy,
  ruleText: slackRuleText,
  ruleLoopholes: slackRuleLoopholes,
}

/** The Slack gate's policy on the policy page (C74), edited as its JSON. */
export function SlackPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return <JsonPolicyPanel of={slack} gatePick={gatePick} />
}
