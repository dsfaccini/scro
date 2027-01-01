import { railwayActionNames, railwayActions, RailwayPolicy, railwayPolicyRules, type RailwayRule, railwayRuleText } from "@scro/core/railway"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { ruleLoopholesWith } from "../lib/policy-view"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const builder = makeRuleBuilderSchema({
  gate: "railway",
  name: "Railway",
  actionNames: railwayActionNames,
  meta: (action) => railwayActions[action],
  fields: [
    { key: "workspace", label: "Workspace", placeholder: "any workspace", dimensions: ["workspace"] },
    { key: "project", label: "Project", placeholder: "any project", dimensions: ["project"] },
    { key: "environment", label: "Environment", placeholder: "any environment", dimensions: ["environment"] },
    { key: "service", label: "Service", placeholder: "any service", dimensions: ["service"] },
    { key: "resource", label: "Resource", placeholder: "e.g. deployment/*", dimensions: ["resource"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const railway: JsonPolicyGate<RailwayRule, RailwayPolicy> = {
  gate: "railway",
  name: "Railway",
  policy: RailwayPolicy,
  ruleText: railwayRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(railwayPolicyRules, rule),
  builder,
}

/** The Railway gate's policy on the policy page (C74), with schema-driven rule builder and JSON mode. */
export function RailwayPolicyPanel(props: LazyGatePanelProps) {
  return <JsonPolicyPanel of={railway} {...props} />
}
