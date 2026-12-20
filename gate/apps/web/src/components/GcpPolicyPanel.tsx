import type { ReactNode } from "react"
import { GcpPolicy, type GcpRule, gcpRuleText } from "@scro/core/gcp"
import { gcpRuleLoopholes } from "../lib/policy-view"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const gcp: JsonPolicyGate<GcpRule, GcpPolicy> = { gate: "gcp", name: "Google Cloud", policy: GcpPolicy, ruleText: gcpRuleText, ruleLoopholes: gcpRuleLoopholes }

/** The Google Cloud gate's policy on the policy page (C74), edited as its JSON. */
export function GcpPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return <JsonPolicyPanel of={gcp} gatePick={gatePick} />
}
