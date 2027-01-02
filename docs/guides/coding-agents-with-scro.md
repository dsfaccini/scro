# Run Codex CLI, Cursor, and other coding agents with scro

Start any coding harness through `scro run -- <command>` so the harness and
every subprocess it spawns hold placeholders instead of real API keys or
tokens. scro's proxy process attaches each real credential only to requests
that match its allowlist and, for gated services, pass the gate process. For
Claude Code specifically, including its browser login and setup token, see
[Keep API keys out of Claude Code](keep-api-keys-out-of-claude-code.md).

## Set up the machine once

1. **Deploy scro** if you have not already:
   [Deploy scro](../../gate/docs/deploy/README.md).
2. **Install the CLI and skill** as the OS user your agents run under:

   ```sh
   npm install -g @scro/cli     # or: uv tool install scro
   scro setup skill
   ```

   `scro setup skill` writes the agent skill to `~/.claude/skills/scro/` for
   Claude Code and `~/.agents/skills/scro/` for Codex, opencode, Gemini CLI,
   and pi. After a CLI upgrade past v0.13.3, `scro run` updates the copies nobody
   edited. For harnesses that do not read those paths, `scro skill` prints the skill text, and `scro skill REFERENCE`,
   such as `scro skill aws`, one of its references.
3. **Connect the machine.** By default, run from an admin terminal:

   ```sh
   sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com
   ```

   Without admin access, use the direct env-file fallback
   (`scro setup env --connect`, or add `--every-shell` to load the env file in
   every new shell). See the [machine checklist](../../gate/docs/agent-machine.md)
   for details, including logging `gh` out with `--no-revoke` and retiring old
   tokens.

## Launch each harness with `scro run`

| Harness | Command | Notes |
| --- | --- | --- |
| Codex CLI | `scro run -- codex` | Set `timeout_ms` at least `100000` for GitHub, Azure, Google Cloud, Google Workspace, single-ask Fly.io, Hetzner Cloud, Session Syncer broker, Polar, LLM, SSH, and generic gate calls (`60000` for Cloudflare, Slack, MCP, and pg; `120000` for Railway and Fly.io commands that can ask twice). |
| opencode | `scro run -- opencode` | Its shell tool waits 2 minutes unless a call sets less. |
| Gemini CLI | `scro run -- gemini` | Reads the skill from `~/.agents/skills/scro/`. |
| Any other CLI harness | `scro run -- <command>` | Loads and updates the env file before starting `<command>`. |
| Second machine token | `scro run --agent ID -- <command>` | Loads `~/.config/scro/env.<machine name>` for a separate token on the same OS user. |

A running harness keeps the environment it started with, so restart it under
`scro run` after connecting the machine or changing credentials. For editor
harnesses such as Cursor that launch shells or MCP servers outside your
terminal, load `~/.config/scro/env` where the shell starts (for example with
`scro setup env --connect --every-shell` in direct mode), wrap commands with
`scro run --`, and audit Cursor's MCP config with `scro doctor`.

## Narrow credentials and isolate runs

On enrolled forwarder machines, you can narrow a single run to specific
credential IDs (from `scro key list`) without minting a new machine token:

```sh
scro run --session --only github-k3n9x2ab,openai-7hq4m2wz --ttl 30m -- codex
scro run --isolated --no-credentials -- <command>
```

- `scro session init`, `fork`, `spawn`, `list`, and `end` manage local
  session groups in the token forwarder.
- To opt into kernel confinement for a command, check readiness with
  `scro forwarder confinement check` and run
  `scro run --confinement=sandbox -- <command>` (macOS Seatbelt with a
  dedicated loopback lease port, or Linux `bwrap` namespaces). Save the default
  mode with `scro forwarder confinement set sandbox` or revert with
  `scro forwarder confinement set none`.

## Connect MCP servers and check for bypasses

- Run `scro mcp adopt` in each project directory to route remote HTTPS/OAuth
  MCP servers through `scro gateway` (`scro setup gateway`) and wrap local
  `stdio` MCP servers with `scro mcp wrap --name SERVER -- CMD ...`.
- `scro doctor` checks environment variables, shell rc files, `.env` files, CLI
  credential files, git configs, and the MCP configs of Claude Code, Claude
  Desktop, Codex, Cursor, VS Code, Copilot CLI, opencode, Gemini CLI, Windsurf,
  Factory, pi, Zed, Cline, Roo Code, Amp, Continue, Goose, Antigravity, and
  Pax. It exits `2` when it finds a bypass and never prints a secret value.

## Handle timeouts and refusals

- **Codex default timeout:** Codex stops shell commands after 10 seconds unless
  `timeout_ms` is set. A shorter timeout kills a held command before your
  approval completes.
- **Approval wait:** When a command fails with an approval id (`apr_…`), run
  `scro approval wait apr_…`, then retry the exact same command once approved.
- **Vault locked:** After a restart or unlock-window end, run
  `scro vault wait` and resend. After a manual vault lock, stop and notify the
  person.
