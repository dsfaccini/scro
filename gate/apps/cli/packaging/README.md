# ${command}

${command} is a self-hosted credential broker for AI coding agents: they use
your keys without holding them, with hardware-bound tokens and passkey
approvals.
Its proxy process holds the credentials and attaches one only to a request
that its allowlist and the gate process allow. The gate process classifies
each request into actions and answers allow, deny, or asks the person to
approve with a passkey.

This package is the `${command}` CLI and MCP server for the machine. It
reaches the gate process only through the proxy process.

## Install

```sh
npm install -g ${npm}     # or: uv tool install ${pypi}
${command} setup skill             # the agent skill of this version, for the harnesses here
```

Or run it once with `npx ${npm}` or `uvx ${pypi}`.

`${command} setup skill` writes the skill to `~/.claude/skills/scro/` for Claude
Code, where `~/.claude` exists, and to `~/.agents/skills/scro/` for Codex,
opencode, Gemini CLI and pi, and prints each `SKILL.md` it wrote.

`${command} run` and `${command} doctor` need 0.2.0 or later, `${command} setup skill`
0.5.0 or later, and the noun-verb commands (`token request` — alias `mint-request`
on 0.2.0 to 0.7.0 — `policy …`, `approval …`, `vault …`, `branch …`, `key list`,
`key release`, `key import`) need 0.8.0 or later; `${command} --version`
prints yours.

To connect a machine, follow
https://scro.dev/docs/connect/agent-machine/.

Binaries ship for macOS 13 or later on arm64 and x64 (bundled with
`libscro_se.dylib` for Secure Enclave machine keys), and for Linux with
glibc 2.17 or later on x64 and arm64.

## Upgrade

```sh
${command} self upgrade [--check] [--dry-run] [--yes] [--version TAG] [--allow-downgrade]
```

`${command} self upgrade` detects uv-tool, npm-global, and standalone installs,
verifies checksums before extracting standalone archives, refreshes installed
agent skills and unmodified managed shims, warns when the release does not
support rollback, and never runs `sudo`. It refuses active confined sessions, the
root-owned token forwarder binary, non-compiled dev invocations, external
package managers (printing the manual command instead), and unrequested
downgrades.

You can also upgrade with your package manager directly:

```sh
npm install -g ${npm}@latest     # or: uv tool upgrade ${pypi}
```

After the upgrade, `${command} run` updates each copy of the skill that an older
version wrote and nobody edited. It leaves an edited copy and names it once;
`${command} setup skill` replaces it. When you upgrade to 0.13.3 or earlier, run
`${command} setup skill` yourself.

`${command} doctor` says when a skill differs from the CLI's, when a loopback
gateway service names a binary that moved, or when the local token forwarder
runs an older version. On a machine using the token forwarder, also update its
root-owned binary copy with `sudo ${command} setup forwarder --user NAME --upgrade`.

## Use

```sh
${command} whoami                                  # machine name, policy version, approval site
${command} policy check pr.merge acme/web#12       # dry run: exit 0 allow, 2 ask, 3 deny
${command} approval wait apr_x1y2z3                # wait for the person's decision
${command} policy propose edits.json --reason "…"  # nothing changes until the person signs
${command} session init --label worker-1 --ttl 1h  # start a narrowed local forwarder session
${command} skill                                   # the agent skill: what to do about each scro message
${command} skill aws                               # one of its references
${command} mcp                                     # the same operations as MCP tools over stdio
```
