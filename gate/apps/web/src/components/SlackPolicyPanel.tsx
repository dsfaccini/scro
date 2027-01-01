import { slackActionNames, slackActions, SlackPolicy, type SlackRule, slackRuleLoopholes, slackRuleText } from "@scro/core/slack"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const builder = makeRuleBuilderSchema({
  gate: "slack",
  name: "Slack",
  actionNames: slackActionNames,
  meta: (action) => slackActions[action],
  fields: [
    { key: "workspace", label: "Workspace", placeholder: "any workspace", dimensions: ["workspace"] },
    { key: "conversation", label: "Channel / Conversation", placeholder: "e.g. C01234567", dimensions: ["conversation"] },
    { key: "when.audience", label: "Audience", placeholder: "any audience", choices: ["external", "everyone", "public", "private", "group_dm", "dm"] },
    { key: "when.token", label: "Token kind", placeholder: "bot or user", choices: ["bot", "user"] },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const slack: JsonPolicyGate<SlackRule, SlackPolicy> = {
  gate: "slack",
  name: "Slack",
  policy: SlackPolicy,
  ruleText: slackRuleText,
  ruleLoopholes: slackRuleLoopholes,
  builder,
}

/** The Slack gate's policy on the policy page (C74), with schema-driven rule builder and JSON mode. */
export function SlackPolicyPanel(props: LazyGatePanelProps) {
  return <JsonPolicyPanel of={slack} {...props} />
}
