# scro

scro is a self-hosted credential broker for AI coding agents: they use your
keys without holding them, with hardware-bound tokens and passkey approvals.
The proxy keeps each credential as ciphertext on a server where no agent holds
root, and attaches one only to a request the gate allows. Safe actions just
work, risky ones wait for a passkey tap on your phone, and every change that
widens access needs your passkey.

![An agent's push to main waits for a passkey tap: the agent's terminal beside the approval page](gate/docs/screenshots/approval-desktop.png)

## Start here

1. **See it work.** [The demo](https://scro.dev/) plays an agent storing an
   OpenAI key, pushing to `main` and waiting for your tap, in your browser.
2. **Pick a deployment model.**
   - **Dedicated server (recommended):** [Getting started](gate/docs/getting-started.md)
     sets up a separate server (or PaaS) for the vault and gate, two DNS names,
     and a phone or computer that holds a passkey. [Deploy scro](gate/docs/deploy/README.md)
     covers a VM, a tailnet, Google Cloud, Fly.io, and Railway. On Fly.io one
     command deploys it: [`gate/deploy/fly/deploy.sh`](gate/docs/deploy/fly.md).
     On Railway:
     [![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/new/template/scro?utm_medium=integration&utm_source=button&utm_campaign=scro),
     or follow [`gate/docs/deploy/railway.md`](gate/docs/deploy/railway.md).
   - **Single-machine laptop mode:** run the proxy and gate locally under a
     dedicated OS user (`_scro` on macOS, `scro` on Linux) with whole-agent
     confinement — no separate VM required. Follow
     [Laptop deployment](gate/docs/deploy/laptop.md).
3. **Connect a machine.** Install the CLI on macOS or Linux:

   ```sh
   npm install -g @scro/cli
   ```

   or:

   ```sh
   uv tool install scro
   ```

   Then run:

   ```sh
   sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com
   ```

   (one passkey tap via an 8-digit code, zero pasted secrets) or follow
   [Connect a machine](gate/docs/agent-machine.md) for the container/non-admin
   fallback (`scro setup env --connect`).

Before you rely on scro, read
[What scro cannot protect](gate/README.md#what-scro-cannot-protect) and the
[threat model](THREAT_MODEL.md). scro sends no telemetry today. The docs site:
https://scro.dev/docs/.

## Why scro?

AI coding agents do high-volume work away from the keyboard using the same
credentials you use. Narrowing a token's scopes or lifetime still leaves one
core gap: the GitHub token that pushes a feature branch can also merge into
`main`, and the cloud token that reads logs can also delete a volume.

At the same time, supply-chain compromises, dev-tool CVEs, and malicious agent
skills routinely sweep local credential files, environment variables, and
cloud keys. Even keyless OIDC workflows do not stop an authorized pipeline from
shipping whatever a compromised build asks it to run.

scro separates key custody from day-to-day execution:

- **Off-machine custody:** real secrets live encrypted on a separate server,
  never in an agent's environment or disk.
- **Deterministic API-aware brakes:** HTTP gates classify the concrete action
  (a feature push vs. a `main` merge, a read vs. a destructive write) and hold
  risky mutations for a passkey tap on your phone.
- **Open-source auditability:** the proxy, gates, approval flow, and formal
  models ship under Apache 2.0 so you can inspect every rule and refusal.

Read [Why scro](docs/why-scro.md) for the full walkthrough.

## What happens when your agent pushes

1. Your agent runs `git push`. Its machine connects through the local token
   forwarder (under its own `_scro`/`scro` OS user, holding the machine token
   and a Secure Enclave, TPM 2.0, or OS-isolated `0600` key) or a direct
   machine token, plus a placeholder — never the GitHub token — and
   `HTTPS_PROXY` sends the push to the proxy process.
2. The proxy process checks the token and its per-connection key proof (for
   enrolled tokens), refuses while your vault is locked, and matches the push
   against the allow and deny rules of the GitHub credential.
3. It asks the gate. The GitHub gate allows a push to a feature branch, and
   holds a push to the default branch while it asks you.
4. Your phone shows the approval. You approve with a passkey tap, or deny.
5. On allow, the proxy process attaches the token and sends the push to
   GitHub. On deny, `git` prints the reason, starting with `scro:`.

scro covers today:

- **GitHub** (`github`), deciding each REST, GraphQL, and git request by its
  action: a push, a merge, a repo delete.
- **AWS** (`aws`), deciding each IAM, STS, Bedrock, Secrets Manager, SSM, EC2,
  Service Quotas, and S3 call by its action.
- **Azure** (`azure`), for Resource Manager and Key Vault. The service
  principal stays in the vault and every access token in the proxy process;
  the machine holds only a placeholder.
- **Google Cloud** (`gcp`), for Vertex AI, Cloud Storage, IAM, Resource
  Manager, and Cloud Speech-to-Text. The Google root stays in the vault and
  every access token in the proxy process; the machine holds only a placeholder.
- **Google Workspace** (`googleworkspace`), for Gmail, Drive and Calendar.
  Reading and drafting go through; sending, sharing and inviting ask you, and
  the approval names who receives what
  ([guide](docs/guides/google-workspace.md)).
- **Cloudflare, Railway, Fly.io, and Hetzner Cloud** (`cloudflare`, `railway`,
  `fly`, `hetzner`), deciding each API call by its action, such as a DNS record
  edit, a deploy, or a volume delete.
- **Slack** (`slack`), deciding each Web API call by its method and, for a
  message, by who would see it: posting asks, and reading what a bot's
  conversations hold does not.
- **Session Syncer's message broker** (`ssbroker`), for the admin API of a
  broker you host: reads go through, and enrolling or revoking a broker machine,
  publishing the machine directory and deleting a pending device ask you.
  Store its admin token with
  `scro key add ss-broker --host broker-admin.example.com --label LABEL --for AGENT`.
- **Polar** (`polar`), deciding each API call by its action and, for a
  subscription, by what its body changes: a refund, a charge or a plan change
  asks, and the approval shows what it changes, for whom, and the amount
  of a refund or a charge
  ([guide](docs/guides/polar.md)).
- **MCP servers** (`mcp`), for remote Streamable HTTP servers, deciding each
  JSON-RPC request by its action, such as calling a tool, reading a resource,
  or fetching a prompt.
- **Named PostgreSQL operations** (`pg`, default off:
  `SCRO_PROXY_PG_BROKER=on`), exposing enrolled views and `SECURITY DEFINER`
  functions on `pg.scro.agent` with no database credentials on agent machines.
- **SSH logins** (`ssh`), with private keys that stay in the vault: a login
  asks you, unless a time and a number of uses you picked on an earlier approval
  cover it, and scro signs it for that one server
  ([design](docs/design/ssh-keys.md)).
- **API-key presets** for model providers and other services, such as OpenAI,
  Anthropic, and Tailscale. Direct LLM presets stay ungated by default; OpenAI,
  Anthropic, Gemini, and OpenRouter credentials can opt into the shared `llm`
  gate ([design](docs/design/llm-gate.md)). Otherwise each preset's allow, ask,
  and deny rules are the control; an ask rule routes matching requests to the
  generic gate (`route`). A key for any other API is a custom credential.

[How scro works](proxy/docs/how-it-works.md) follows one request end to end.

## Security measures

- **Two-wall machine identity:** the token forwarder isolates the machine token
  under `_scro`/`scro` (Wall 1) and signs every TLS 1.3 `CONNECT` with a P-256
  key in Secure Enclave, TPM 2.0, or an OS-isolated `0600` store (Wall 2;
  proof of possession, not vendor attestation). Local `scro session` groups
  attenuate credentials and TTLs monotonically.
- **Encrypted vault & unlock windows:** secrets stay encrypted at rest under a
  random vault key wrapped by your passkey's WebAuthn PRF output. The proxy
  holds the vault key in memory only during a timed window you open.
- **Request-level gates & read-through lookups:** gates inspect HTTP requests
  (not command lines), read live upstream state before asking, verify a
  `request_hash` and re-check state before attaching secrets, block minting
  responses via the mint guard, and scrub responses as a backstop.
- **Out-of-band passkeys & admission fence:** WebAuthn runs only on the vault
  origin, never the UI origin. Passkey adds and removals carry a 24-hour
  security delay. Known-device confirmation pairs, in host-kit deployments, with
  host-owned `scro-ingress-fence` and per-role `0600` admission keys.
- **Tamper-resistant policy, upgrades & recovery:** policy changes and grants
  require passkey signatures from an unlocking passkey. `audit.jsonl` is
  hash-chained and verified with `scro-proxy audit verify`; `state_seq` and
  audit record counts alert on rollback; upgrades check pending records and
  refuse unsafe rollbacks across schema versions.
- **Opt-in detection & confinement:** breach canaries
  (`SCRO_PROXY_BREACH_CANARIES=on`, default `off`), per-command kernel
  confinement (`--confinement=sandbox`, default `none`), and whole-agent
  confinement (`--confinement=whole-agent`) for
  [laptop deployments](gate/docs/deploy/laptop.md) are available when you want
  extra alerting, local sandboxing, or single-machine hosting.

See [Security measures](docs/security/README.md), the
[threat model](THREAT_MODEL.md), and
[What scro cannot protect](gate/README.md#what-scro-cannot-protect).

## The two processes

- [The gate process](gate/README.md), in `gate/`: policy, approvals, and the
  `scro` CLI.
- [The proxy process](proxy/docs/how-it-works.md), in `proxy/`: the vault and
  the `CONNECT` proxy.

## License

Apache 2.0: [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Issues are welcome;
pull requests are not accepted: [`CONTRIBUTING.md`](CONTRIBUTING.md).
