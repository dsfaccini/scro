- C-doctor-mcp-logins [onboarding] `scro doctor` judges a stored MCP login by its server's host: a bypass for a service scro gates, a doctor note for any other — a login outlives the server's config entry, and exit 2 must mean that something reaches a gated service around scro.

- Only an access or refresh token makes an entry a login. A harness can keep the OAuth client it registered after a logout.
- An entry that names no identifiable server host (missing, empty, malformed or variable URL) stays a bypass, since doctor cannot tell where its token goes. A loopback server is no finding.
- Doctor reads Claude Code's `mcpOAuth`, Codex's top-level map (`server_url`), opencode 1's `mcp-auth.json`, opencode 2's `credential` table in `opencode.db` with its write-ahead log, and Gemini CLI and Antigravity's `mcp-oauth-tokens-v2.json`. `gate/apps/cli/src/sqlite-rows.ts` reads the database without an SQLite library.
- Claude Code and Codex can keep logins in the macOS Keychain, whose item attributes name no server host. Doctor never asks for the item's secret, so it notes the item and names `/mcp` or `codex mcp list`.
- The logout commands of Claude Code, Codex and opencode refuse a server that is not in the config, and find its login by name and URL. Each fix therefore says to add a deleted server back first.
- Tests: `gate/apps/cli/src/doctor-mcp-stores.test.ts` and `gate/apps/cli/src/sqlite-rows.test.ts`.
