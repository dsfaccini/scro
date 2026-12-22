import type { ReactNode } from "react"
import { AzurePolicy, type AzureRule, azureRuleText } from "@scro/core/azure"
import { azureRuleLoopholes } from "../lib/policy-view"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const azure: JsonPolicyGate<AzureRule, AzurePolicy> = {
  gate: "azure",
  name: "Azure",
  policy: AzurePolicy,
  ruleText: azureRuleText,
  ruleLoopholes: azureRuleLoopholes,
}

/** The Azure gate's policy on the policy page (C74), edited as its JSON. */
export function AzurePolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return <JsonPolicyPanel of={azure} gatePick={gatePick} />
}
