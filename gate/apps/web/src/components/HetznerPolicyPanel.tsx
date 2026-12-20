import type { ReactNode } from "react"
import { HetznerPolicy, type HetznerRule, hetznerRuleText } from "@scro/core/hetzner"
import { hetznerRuleLoopholes } from "../lib/policy-view"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const hetzner: JsonPolicyGate<HetznerRule, HetznerPolicy> = {
  gate: "hetzner",
  name: "Hetzner Cloud",
  policy: HetznerPolicy,
  ruleText: hetznerRuleText,
  ruleLoopholes: hetznerRuleLoopholes,
}

/** The Hetzner Cloud gate's policy on the policy page. */
export function HetznerPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return <JsonPolicyPanel of={hetzner} gatePick={gatePick} />
}
