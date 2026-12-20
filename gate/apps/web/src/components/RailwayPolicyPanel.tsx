import type { ReactNode } from "react"
import { RailwayPolicy, type RailwayRule, railwayRuleText } from "@scro/core/railway"
import { railwayRuleLoopholes } from "../lib/policy-view"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const railway: JsonPolicyGate<RailwayRule, RailwayPolicy> = {
  gate: "railway",
  name: "Railway",
  policy: RailwayPolicy,
  ruleText: railwayRuleText,
  ruleLoopholes: railwayRuleLoopholes,
}

/** The Railway gate's policy on the policy page (C74), edited as its JSON (`docs/design/railway.md` §8.7, C353). */
export function RailwayPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return <JsonPolicyPanel of={railway} gatePick={gatePick} />
}
