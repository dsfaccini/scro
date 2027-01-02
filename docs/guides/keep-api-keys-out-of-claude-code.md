# Keep API keys out of Claude Code

Keep the keys in scro's vault, on a server where Claude Code cannot read them,
and start Claude Code with `scro run -- claude`. Claude Code and every command
it runs then hold placeholders such as `OPENAI_API_KEY=scro-openai-7hq4m2wz`
instead of the API keys. scro's proxy process attaches the real key only to a
request the stored credential's allowlist allows and, for GitHub, AWS and the
other services with a gate, the gate allows too. The risky requests wait for
a passkey tap on your phone. [Why scro](../why-scro.md) says why a key on the
agent's machine can do too much, and
[How scro works](../../proxy/docs/how-it-works.md) follows one request end to
end.

## The steps

1. **Deploy scro.** Use a dedicated server (recommended — VM, tailnet,
   Google Cloud, Fly.io, or Railway) or single-machine laptop mode under a
   dedicated OS user and whole-agent confinement:
   [Deploy scro](../../gate/docs/deploy/README.md).
2. **Connect the machine Claude Code runs on** with the
   [machine checklist](../../gate/docs/agent-machine.md). It installs
   the scro CLI and the agent skill, which Claude Code reads from
   `~/.claude/skills/scro/`, and starts Claude Code with `scro run -- claude`.
3. **Move the keys the machine already holds into the vault**
   ([getting-started.md](../../gate/docs/getting-started.md), "Move a machine that already holds tokens").
   `scro key import` reads the machine's `.env` files, `~/.aws` profiles and
   npm, PyPI and crates.io tokens,
   and you seal the values you keep on the vault page. `scro doctor` then
   lists the bypasses left on the machine, such as real tokens and Claude
   Code's remote MCP servers for GitHub or AWS, never a value.
4. **For a key the machine lacks,** Claude Code runs `scro key request PRESET`,
   such as `scro key request openai`, and you paste the key on your phone.
   For a service scro has no preset for, it runs `scro key request custom`.

## Claude Code's own login

Claude Code signs in to Anthropic in three common ways. scro holds two of
them:

- **An Anthropic API key,** under the preset `anthropic`, read from
  `ANTHROPIC_API_KEY`.
- **A token from `claude setup-token`,** under the preset `claude-code`, read
  from `CLAUDE_CODE_OAUTH_TOKEN`. On your own computer, where you watch the
  agents, run `claude setup-token`, then store the token it prints with
  `scro key add claude-code --label LABEL --for MACHINE`. The
  preset reaches only the Messages API.
- **A browser login** with `/login`. The vault does not hold it yet.

Claude Code takes the first it finds in that order
([authentication](https://code.claude.com/docs/en/authentication)).
`scro run -- claude` sets the placeholder of each Anthropic credential on the
machine's token, so Claude Code uses the vaulted one: `claude -p` always takes
`ANTHROPIC_API_KEY`, and an interactive session asks once before it does.

When Claude Code uses the browser login, because neither placeholder is set
or you declined the key, the proxy process passes the login to
`api.anthropic.com` with Claude Code's own headers, even when the machine's
token holds a vaulted Anthropic key. Only where a credential
with a gate or ask rules names that host does the proxy process drop the
login; the request then needs a credential on the machine's token.

When an agent uses the browser login, give its machine's token no credential that names
`api.anthropic.com`, such as an `anthropic` or `claude-code` one. The proxy
process then cannot read that login or the agent's prompts: the agent's
requests to that host go through a blind tunnel, which the proxy process does
not decrypt, unless a credential with a gate or ask rules names the host.
Claude Code and every command it runs share one machine token, so this
also rules out a vaulted Anthropic key for the agent's own code.

## What stays on the machine

- **The forwarder secret** (with the default token forwarder), or **the machine token** (in direct env-file mode), in the env file. With the token forwarder, the machine token and its hardware-bound machine key stay under the forwarder's own OS user, and a copy of the env file's loopback secret works nowhere else. In direct mode, every agent of the same OS user can read the machine token; a copy works only through your proxy process, under the same policy and approvals, and you revoke it on the vault page.
- **Claude Code's browser login,** as above. Storing a setup token does not
  end the browser login: it still works without scro. Run `/logout` (or remove
  the local credentials file or Keychain entry) to clear the local browser
  login, then confirm the vaulted setup token still works.
- **An SSH key GitHub accepts.** git sends an SSH remote around the proxy
  process: use HTTPS remotes, and remove the key from GitHub
  ([agent-machine.md](../../gate/docs/agent-machine.md), step 10).
