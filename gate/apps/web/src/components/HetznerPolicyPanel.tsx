import {
  hetznerActionNames,
  hetznerActions,
  HetznerPolicy,
  hetznerPolicyRules,
  type HetznerRule,
  hetznerRuleText,
} from "@scro/core/hetzner"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { ruleLoopholesWith } from "../lib/policy-view"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const builder = makeRuleBuilderSchema({
  gate: "hetzner",
  name: "Hetzner Cloud",
  actionNames: hetznerActionNames,
  meta: (action) => hetznerActions[action],
  fields: [
    { key: "server", label: "Server name / prefix", placeholder: "e.g. prod-*", dimensions: ["server"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const hetzner: JsonPolicyGate<HetznerRule, HetznerPolicy> = {
  gate: "hetzner",
  name: "Hetzner Cloud",
  policy: HetznerPolicy,
  ruleText: hetznerRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(hetznerPolicyRules, rule),
  builder,
}

/** The Hetzner Cloud gate's policy on the policy page (C74), with schema-driven rule builder and JSON mode. */
export function HetznerPolicyPanel(props: LazyGatePanelProps) {
  return <JsonPolicyPanel of={hetzner} {...props} />
}
