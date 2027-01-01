import {
  mcpActionNames,
  mcpActions,
  McpPolicy,
  mcpPolicyRules,
  type McpRule,
  mcpRuleText,
} from "@scro/core/mcp"
import type { LazyGatePanelProps } from "../lib/policy-panels"
import { ruleLoopholesWith } from "../lib/policy-view"
import { makeRuleBuilderSchema } from "../lib/rule-builder-schema"
import { type JsonPolicyGate, JsonPolicyPanel } from "./JsonPolicyPanel"

const builder = makeRuleBuilderSchema({
  gate: "mcp",
  name: "MCP",
  actionNames: mcpActionNames,
  meta: (action) => mcpActions[action],
  fields: [
    { key: "credential", label: "Credential", placeholder: "any server credential", dimensions: ["credential"] },
    { key: "tool", label: "Tool", placeholder: "e.g. search_*", dimensions: ["tool"] },
    { key: "uri", label: "Resource URI", placeholder: "e.g. docs://*", dimensions: ["uri"] },
    { key: "prompt", label: "Prompt", placeholder: "any prompt", dimensions: ["prompt"] },
    { key: "when.schemaSha256", label: "Schema SHA-256", placeholder: "64 lowercase hex chars" },
    { key: "when.agent", label: "Machine", placeholder: "any machine" },
  ],
})

const mcp: JsonPolicyGate<McpRule, McpPolicy> = {
  gate: "mcp",
  name: "MCP",
  policy: McpPolicy,
  ruleText: mcpRuleText,
  ruleLoopholes: (rule) => ruleLoopholesWith(mcpPolicyRules, rule),
  builder,
}

/** The MCP gate's policy on the policy page (C74), with schema-driven rule builder and JSON mode. */
export function McpPolicyPanel(props: LazyGatePanelProps) {
  return <JsonPolicyPanel of={mcp} {...props} />
}
