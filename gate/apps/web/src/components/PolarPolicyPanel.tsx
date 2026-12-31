import type { ReactNode } from "react"
import { PolarPolicy, type PolarRule, polarRuleLoopholes, polarRuleText } from "@scro/core/polar"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const polar: JsonPolicyGate<PolarRule, PolarPolicy> = {
  gate: "polar",
  name: "Polar",
  policy: PolarPolicy,
  ruleText: polarRuleText,
  ruleLoopholes: polarRuleLoopholes,
}

/** The Polar gate's policy on the policy page (C74), edited as its JSON. */
export function PolarPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return <JsonPolicyPanel of={polar} gatePick={gatePick} />
}
