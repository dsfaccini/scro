import { polarActionNames, polarActions, PolarPolicy, type PolarRule, polarRuleLoopholes, polarRuleText } from "@scro/core/polar"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const builder = makeRuleBuilderSchema({
  gate: "polar",
  name: "Polar",
  actionNames: polarActionNames,
  meta: (action) => polarActions[action],
  fields: [
    { key: "customer", label: "Customer ID", placeholder: "any customer", dimensions: ["customer"] },
    { key: "product", label: "Product ID", placeholder: "any product", dimensions: ["product"] },
    { key: "benefit", label: "Benefit ID", placeholder: "any benefit", dimensions: ["benefit"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const polar: JsonPolicyGate<PolarRule, PolarPolicy> = {
  gate: "polar",
  name: "Polar",
  policy: PolarPolicy,
  ruleText: polarRuleText,
  ruleLoopholes: polarRuleLoopholes,
  builder,
}

/** The Polar gate's policy on the policy page (C74), with schema-driven rule builder and JSON mode. */
export function PolarPolicyPanel(props: LazyGatePanelProps) {
  return <JsonPolicyPanel of={polar} {...props} />
}
