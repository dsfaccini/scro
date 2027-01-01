import { azureActionNames, azureActions, AzurePolicy, azurePolicyRules, type AzureRule, azureRuleText } from "@scro/core/azure"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { ruleLoopholesWith } from "../lib/policy-view"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const builder = makeRuleBuilderSchema({
  gate: "azure",
  name: "Azure",
  actionNames: azureActionNames,
  meta: (action) => azureActions[action],
  fields: [
    { key: "subscription", label: "Subscription", placeholder: "any subscription", dimensions: ["subscription"] },
    { key: "resourceGroup", label: "Resource group", placeholder: "any resource group", dimensions: ["resourceGroup"] },
    { key: "vault", label: "Key Vault", placeholder: "any vault", dimensions: ["vault"] },
    { key: "resource", label: "Resource", placeholder: "e.g. secrets/db", dimensions: ["resource"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const azure: JsonPolicyGate<AzureRule, AzurePolicy> = {
  gate: "azure",
  name: "Azure",
  policy: AzurePolicy,
  ruleText: azureRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(azurePolicyRules, rule),
  builder,
}

/** The Azure gate's policy on the policy page (C74), with schema-driven rule builder and JSON mode. */
export function AzurePolicyPanel(props: LazyGatePanelProps) {
  return <JsonPolicyPanel of={azure} {...props} />
}
