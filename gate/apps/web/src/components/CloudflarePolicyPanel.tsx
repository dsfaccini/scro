import { type ReactNode, useState } from "react"
import { CloudflarePolicy, cloudflarePolicyRules, type CloudflareRule, cloudflareRuleText } from "@scro/core/cloudflare"
import { ruleLoopholesWith } from "../lib/policy-view"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"
import { newWorkerRules, WorkerRulesCard } from "./WorkerRulesCard"

const cloudflare: JsonPolicyGate<CloudflareRule, CloudflarePolicy> = {
  gate: "cloudflare",
  name: "Cloudflare",
  policy: CloudflarePolicy,
  ruleText: cloudflareRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(cloudflarePolicyRules, rule),
}

/** The Cloudflare gate's policy on the policy page (C74), edited as its JSON plus rules for several Workers at once (`docs/design/cloudflare.md` §8.7). */
export function CloudflarePolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  // Kept here, so a review the person cancels leaves what they picked.
  const [picked, setPicked] = useState(newWorkerRules)
  return (
    <JsonPolicyPanel
      of={cloudflare}
      gatePick={gatePick}
      afterRules={({ policy, observed, busy, review }) => (
        <WorkerRulesCard policy={policy} observed={observed} busy={busy} picked={picked} onPicked={setPicked} review={(next) => review(JSON.stringify(next, null, 2))} />
      )}
    />
  )
}
