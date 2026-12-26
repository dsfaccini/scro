import type { ReactNode } from "react"
import { CloudflarePolicy, cloudflarePolicyRules, type CloudflareRule, cloudflareRuleText } from "@scro/core/cloudflare"
import { ruleLoopholesWith } from "../lib/policy-view"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const cloudflare: JsonPolicyGate<CloudflareRule, CloudflarePolicy> = {
  gate: "cloudflare",
  name: "Cloudflare",
  policy: CloudflarePolicy,
  ruleText: cloudflareRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(cloudflarePolicyRules, rule),
}

/** The Cloudflare gate's policy on the policy page (C74), edited as its JSON (`docs/design/cloudflare.md` §8.7). */
export function CloudflarePolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return <JsonPolicyPanel of={cloudflare} gatePick={gatePick} />
}
