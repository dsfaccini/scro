import { useState } from "react"
import {
  cloudflareActionNames,
  cloudflareActions,
  CloudflarePolicy,
  cloudflarePolicyRules,
  type CloudflareRule,
  cloudflareRuleText,
} from "@scro/core/cloudflare"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { ruleLoopholesWith } from "../lib/policy-view"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"
import { newWorkerRules, WorkerRulesCard } from "./WorkerRulesCard"

const builder = makeRuleBuilderSchema({
  gate: "cloudflare",
  name: "Cloudflare",
  actionNames: cloudflareActionNames,
  meta: (action) => cloudflareActions[action],
  fields: [
    { key: "account", label: "Account", placeholder: "any account", dimensions: ["account"] },
    { key: "zone", label: "Zone", placeholder: "e.g. example.com", dimensions: ["zone"] },
    { key: "resource", label: "Worker / Resource", placeholder: "e.g. worker/my-worker", dimensions: ["worker", "resource"] },
    { key: "when.recordType", label: "DNS record type", placeholder: "e.g. A, CNAME, TXT" },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const cloudflare: JsonPolicyGate<CloudflareRule, CloudflarePolicy> = {
  gate: "cloudflare",
  name: "Cloudflare",
  policy: CloudflarePolicy,
  ruleText: cloudflareRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(cloudflarePolicyRules, rule),
  builder,
}

/** The Cloudflare gate's policy on the policy page (C74), with schema-driven rule builder, JSON mode, and multi-Worker rules. */
export function CloudflarePolicyPanel(props: LazyGatePanelProps) {
  const [picked, setPicked] = useState(newWorkerRules)
  return (
    <JsonPolicyPanel
      of={cloudflare}
      {...props}
      afterRules={({ policy, observed, busy, review }) => (
        <WorkerRulesCard policy={policy} observed={observed} busy={busy} picked={picked} onPicked={setPicked} review={(next) => review(JSON.stringify(next, null, 2))} />
      )}
    />
  )
}
