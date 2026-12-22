# scro

scro is a self-hosted credential broker for AI coding agents: they use your
keys without holding them, with hardware-bound tokens and passkey approvals.
The proxy keeps each credential as ciphertext on a server where no agent holds
root, and attaches one only to a request the gate allows. Safe actions just
work, risky ones wait for a passkey tap on your phone, and every change that
widens access needs your passkey.

## Two-wall machine security

On macOS and Linux, the default setup is `sudo scro setup forwarder --enroll`
(one passkey tap via an 8-digit machine offer, zero pasted secrets; containers
and machines without admin fall back to `scro setup env --connect`):

1. **Wall 1 — OS user boundary (`_scro` on macOS, `scro` on Linux):** Agents
   see only placeholders and a loopback-only secret (`scrofw_…`). Reading the
   machine token (`scro_…`) requires breaking an OS-user privilege boundary.
2. **Wall 2 — Silicon binding (`Secure Enclave` on macOS, `TPM 2.0` on Linux):**
   Every TLS 1.3 `CONNECT` signs exported keying material (`Scro-Key-Proof`)
   with a non-exportable P-256 chip key. Even `root` or a stolen full-disk
   backup copying `scro_…` and `.key` off the machine fails with `407` — even
   with zero IP restrictions (`0.0.0.0/0`) for roaming laptops and L4 proxies.
   *(Hosts without a hardware chip keep Wall 1 with an OS-isolated `0600`
   forwarder key, badged clearly. Local `scro session` groups scope credentials
   and timed grants cleanly to an agent and its subagents.)*

![An agent's push to main waits for a passkey tap: the agent's terminal beside the approval page](gate/docs/screenshots/approval-desktop.png)

## Start here

1. **See it work.** [The demo](https://scro.dev/) plays
   an agent storing an OpenAI key, pushing to `main` and waiting for your tap,
   in your browser.
2. **Read [Getting started](gate/docs/getting-started.md).** You need a
   server for the vault and the gate, two DNS names, and a phone or computer
   that holds a passkey. The setup takes seven steps.
3. **Deploy.** [Deploy scro](gate/docs/deploy/README.md) picks a VM, a
   tailnet, Fly.io or Railway. On Fly.io one command deploys it:
   [`gate/deploy/fly/deploy.sh`](gate/docs/deploy/fly.md). On Railway:
   [![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/new/template/scro?utm_medium=integration&utm_source=button&utm_campaign=scro),
   or follow [`gate/docs/deploy/railway.md`](gate/docs/deploy/railway.md).
4. **Connect a machine.** Install the CLI on macOS or Linux:

   ```sh
   npm install -g @scro/cli
   ```

   or:

   ```sh
   uv tool install scro
   ```

   Then follow [Connect a machine](gate/docs/agent-machine.md).
5. **Approve from your phone.** Use the free browser/PWA on iOS, Android or
   desktop, or download the
   [scro iOS app on the App Store](https://apps.apple.com/app/id6845279929) for
   native push notifications and Face ID approvals.

Before you rely on scro, read
[What scro cannot protect](gate/README.md#what-scro-cannot-protect). scro sends
no telemetry today. The docs site: https://scro.dev/docs/.

## What happens when your agent pushes

1. Your agent runs `git push`. Its machine connects through the local token
   forwarder (under its own `_scro`/`scro` OS user, holding the machine token
   and a Secure Enclave or TPM 2.0 key — or an OS-isolated `0600` key on hosts
   without a hardware chip) or a direct machine token, plus a placeholder —
   never the GitHub token — and `HTTPS_PROXY` sends the push to the proxy
   process.
2. The proxy process checks the token, refuses while your vault is locked,
   and matches the push against the allow and deny rules of the GitHub
   credential.
3. It asks the gate. The GitHub gate allows a push to a feature branch, and
   holds a push to the default branch while it asks you.
4. Your phone shows the approval — in the browser/PWA or in the
   [iOS app](https://apps.apple.com/app/id6845279929). You approve with a
   passkey tap, or deny.
5. On allow, the proxy process attaches the token and sends the push to
   GitHub. On deny, `git` prints the reason, starting with `scro:`.

scro covers today:

- **GitHub**, through the GitHub gate, which decides each request by its
  action: a push, a merge, a repo delete.
- **AWS**, through the AWS gate, which decides each AWS call the same way.
- **Google Cloud**, through the gate `gcp`, for Vertex AI, Cloud Storage, IAM
  and Resource Manager. The Google root stays in the vault and every access
  token in the proxy process; the machine holds only a placeholder.
- **Cloudflare, Railway, Fly.io and Hetzner Cloud**, through the gates
  `cloudflare`, `railway`, `fly` and `hetzner`, which decide each API call by
  its action, such as a DNS record edit, a deploy or a volume delete.
- **MCP servers** (remote Streamable HTTP), through the gate `mcp`, which
  decides each JSON-RPC request by its action, such as calling a tool, reading
  a resource or fetching a prompt.
- **API-key presets** for model providers and other services, such as
  OpenAI, Anthropic and Tailscale. Direct LLM presets stay ungated by default;
  OpenAI, Anthropic, Gemini and OpenRouter credentials can opt into the shared
  `llm` gate (`docs/design/llm-gate.md`). Otherwise each preset's allow, ask and
  deny rules are the control. An ask rule, such as Tailscale's device delete,
  sends a matching request to the generic gate (`route`), which asks you about
  that one request. A key for any other API is a custom credential.

[How scro works](proxy/docs/how-it-works.md) follows one request end to end.

## The two processes

- [The gate process](gate/README.md), in `gate/`: policy, approvals and the
  `scro` CLI.
- [The proxy process](proxy/docs/how-it-works.md), in `proxy/`: the vault and
  the `CONNECT` proxy.

## License

Apache 2.0: [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Issues are welcome;
pull requests are not accepted: [`CONTRIBUTING.md`](CONTRIBUTING.md).
