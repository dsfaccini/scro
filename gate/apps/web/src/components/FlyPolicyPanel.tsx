import { flyActionNames, flyActions, FlyPolicy, flyPolicyRules, type FlyRule, flyRuleText } from "@scro/core/fly"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { ruleLoopholesWith } from "../lib/policy-view"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const builder = makeRuleBuilderSchema({
  gate: "fly",
  name: "Fly.io",
  actionNames: flyActionNames,
  meta: (action) => flyActions[action],
  fields: [
    { key: "org", label: "Org", placeholder: "any org", dimensions: ["org"] },
    { key: "app", label: "App", placeholder: "any app", dimensions: ["app"] },
    { key: "resource", label: "Resource", placeholder: "e.g. machine/*", dimensions: ["resource"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const fly: JsonPolicyGate<FlyRule, FlyPolicy> = {
  gate: "fly",
  name: "Fly.io",
  policy: FlyPolicy,
  ruleText: flyRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(flyPolicyRules, rule),
  builder,
}

/** The Fly gate's policy on the policy page (C74), with schema-driven rule builder and JSON mode. */
export function FlyPolicyPanel(props: LazyGatePanelProps) {
  return <JsonPolicyPanel of={fly} {...props} />
}
