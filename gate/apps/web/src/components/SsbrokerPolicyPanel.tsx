import { ssbrokerActionNames, ssbrokerActions, SsbrokerPolicy, ssbrokerPolicyRules, type SsbrokerRule, ssbrokerRuleText } from "@scro/core/ssbroker"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { ruleLoopholesWith } from "../lib/policy-view"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const builder = makeRuleBuilderSchema({
  gate: "ssbroker",
  name: "Session Syncer broker",
  actionNames: ssbrokerActionNames,
  meta: (action) => ssbrokerActions[action],
  fields: [
    { key: "broker", label: "Broker host", placeholder: "any broker", dimensions: ["broker"] },
    { key: "host", label: "Host", placeholder: "any host", dimensions: ["host"] },
    { key: "tier", label: "Tier", placeholder: "any tier", choices: ["controller", "worker_box", "vault", "ephemeral"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const ssbroker: JsonPolicyGate<SsbrokerRule, SsbrokerPolicy> = {
  gate: "ssbroker",
  name: "Session Syncer broker",
  policy: SsbrokerPolicy,
  ruleText: ssbrokerRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(ssbrokerPolicyRules, rule),
  builder,
}

/** The message broker gate's policy on the policy page, with schema-driven rule builder and JSON mode. */
export function SsbrokerPolicyPanel(props: LazyGatePanelProps) {
  return <JsonPolicyPanel of={ssbroker} {...props} />
}
