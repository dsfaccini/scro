import type { ReactNode } from "react"
import { FlyPolicy, flyPolicyRules, type FlyRule, flyRuleText } from "@scro/core/fly"
import { ruleLoopholesWith } from "../lib/policy-view"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const fly: JsonPolicyGate<FlyRule, FlyPolicy> = {
  gate: "fly",
  name: "Fly.io",
  policy: FlyPolicy,
  ruleText: flyRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(flyPolicyRules, rule),
}

/** The Fly gate's policy on the policy page (C74), edited as its JSON (`docs/design/fly.md` §6.5, C353). */
export function FlyPolicyPanel({ gatePick }: { readonly gatePick?: ReactNode }) {
  return <JsonPolicyPanel of={fly} gatePick={gatePick} />
}
