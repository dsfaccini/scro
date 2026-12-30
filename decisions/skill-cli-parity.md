- C-skill-cli-parity [cli] `SKILL.md` names every CLI command that `--help` lists and every MCP tool, and `references/commands.md` documents each; a test in `bun run check` fails when one is missing — an agent that reads the skill must learn that a command exists, or it widens access to do what a narrower command does.

- `SKILL.md` lists them in "Every command and MCP tool". `gate/apps/cli/src/skill.test.ts` reads the command tree and the MCP toolkit, and compares both ways, so a removed command leaves the list too.
- Hidden aliases (`Command.unlisted`) need no entry. No other command is exempt.
- The test sees names, not meaning. `AGENTS.md`, "Docs that answer", asks the author of a CLI or MCP change to update the skill and `--help` in the same pull request.
