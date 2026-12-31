import type { ReactNode } from "react"
import { SsbrokerPolicy, ssbrokerPolicyRules, type SsbrokerRule, ssbrokerRuleText } from "@scro/core/ssbroker"
import { ruleLoopholesWith } from "../lib/policy-view"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const ssbroker: JsonPolicyGate<SsbrokerRule, SsbrokerPolicy> = {
  gate: "ssbroker",
  name: "Session Syncer broker",
  policy: SsbrokerPolicy,
  ruleText: ssbrokerRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(ssbrokerPolicyRules, rule),
}

/** The message broker gate's policy on the policy page, edited as its JSON. */
export function SsbrokerPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return <JsonPolicyPanel of={ssbroker} gatePick={gatePick} />
}
