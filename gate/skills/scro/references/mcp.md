# Work with MCP servers

- Connect remote Streamable HTTP / OAuth MCP servers through `scro gateway`
  (`scro setup gateway`, optionally with `--watch-mcp`) and adopt existing
  harness configs (Antigravity, Claude Code, Codex, Pax) with `scro mcp adopt`.
- `scro mcp adopt` rewrites remote HTTPS entries to the gateway's loopback URL,
  wraps local `stdio` entries with `scro mcp wrap --name SERVER -- CMD ...`,
  seals inline plaintext API keys as one-tap credential offers (printing only
  the 8-digit verification code; for `stdio` `env` blocks, sealing covers
  built-in preset variable names and prints `scro key add custom` guidance for
  unknown env keys, leaving that entry untouched), and leaves git-tracked repo
  config files untouched unless `--in-place` is passed. Run
  `scro mcp adopt --remove` to restore original URLs and commands while keeping
  sealed placeholders.
- When a tool call or resource read needs approval and the 50-second hold
  expires, scro returns a JSON-RPC `CallToolResult` with `isError: true` and a
  message naming `apr_…`. Run `scro approval wait apr_…` (or call MCP tool
  `wait_for_approval` with `id: "apr_…"`) and then retry the **exact same tool
  name and arguments** without mutating parameters.
- If a server's `inputSchema` changes after the person signed `Stop asking`,
  the `mcp` gate drops back to `ask` with a schema-drift finding until the
  person reviews and approves the updated tool schema.
