const names: ReadonlyMap<string, string> = new Map([
  ["github", "GitHub"],
  ["aws", "AWS"],
  ["gcp", "Google Cloud"],
  ["googleworkspace", "Google Workspace"],
  ["azure", "Azure"],
  ["cloudflare", "Cloudflare"],
  ["railway", "Railway"],
  ["fly", "Fly.io"],
  ["hetzner", "Hetzner Cloud"],
  ["slack", "Slack"],
  ["ssbroker", "Session Syncer broker"],
  ["polar", "Polar"],
  ["llm", "Direct LLM"],
  ["mcp", "MCP"],
  ["pg", "PostgreSQL"],
  ["route", "Route"],
])

/** A gate's name as the app shows it, and its id when the app knows no name for it. */
export const gateName = (id: string): string => names.get(id) ?? id
