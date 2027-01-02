# Your coding agent can do anything your token can

Your coding agent needs your GitHub token to push its branch. The token gh
logged in with can also push to main, publish a release and rewrite your
workflows, so the agent can too. Whether it ever would is a different
question, and the token doesn't care about the answer.

## The token is the permission

Most fixes narrow the token: fewer repos, fewer scopes, a shorter life. That
helps, and one problem stays: the permission that pushes a feature branch is
the same permission that merges into main. A token can't hold one without the
other.

scro tells them apart by request.

## Keys on one server, placeholders everywhere else

The real keys live on a server your agent can't log into, encrypted with a
key only your passkey opens. The agent's machine gets placeholders, like
`GH_TOKEN=scro-github-k3n9x2ab`, and its requests go out through scro's
proxy. git, gh, the AWS CLI and Wrangler work as before.

For each request, scro's gate decides:

- **A push to a feature branch** goes straight through.
- **A merge** waits up to 90 seconds while your phone asks you. Tap your
  passkey and it lands; ignore it and it doesn't.
- **A call that would mint the agent a new token** fails, every time.

That's how it works for GitHub. AWS, Azure, Google Cloud, Google Workspace,
Cloudflare, Railway, Fly.io, Hetzner Cloud, Slack, Session Syncer's message
broker, Polar, MCP servers (`mcp`), named PostgreSQL (`pg`), SSH (`ssh`),
opt-in LLM controls (`llm`), and ask-rule routes on custom or API-key presets
(`route`) get gates of their own.

## Two walls on the agent's machine

Keeping real keys on the scro server still leaves one question: what stops an
agent — or an attacker who copies your disk — from taking the machine token
that authenticates to the proxy?

On macOS and Linux, the default install
(`sudo scro setup forwarder --enroll --user NAME --vault https://vault.example.com`)
enrolls with one passkey tap via an 8-digit offer — no token pasted in a
terminal — and puts two walls in the way (`scro setup env --connect` remains
the fallback for containers and machines without admin):

- **Wall 1 — OS user boundary (`_scro` on macOS, `scro` on Linux):** Agents
  hold only placeholders (`scro-*`) and a loopback-only secret (`scrofw_…`).
  The machine token (`scro_…`) lives under a dedicated OS user, so reading it
  requires privilege escalation.
- **Wall 2 — Silicon binding (Secure Enclave on macOS, TPM 2.0 on Linux):**
  Every TLS 1.3 `CONNECT` requires a fresh signature over exported keying
  material (`Scro-Key-Proof`) from a non-exportable P-256 key in the machine's
  hardware chip. Even if someone gets `root` or copies `scro_…` and `.key`
  from a disk backup, every off-machine call fails (`407`) — even with no IP
  restrictions (`0.0.0.0/0`) on roaming laptops or behind Fly/Railway L4
  proxies. On hosts without a hardware chip, Wall 1 still holds with an
  OS-isolated `0600` forwarder key, badged clearly.

## It looks before it asks

An approval that says "PUT /bucket/policy" teaches you to tap yes. So for
some actions scro reads the current state first. When an agent sends a new
bucket policy, scro reads the bucket's policy before it asks, and the approval
flags that the new one names `*`: anyone could read that bucket.

You approve what the request would do, not the shape of the URL.

## Set the rules for what keeps asking

Your policy can let agents push feature branches and still ask for your
passkey before they merge into main. Some approvals offer a timed grant.
While the grant lasts and has uses left, matching requests that would
otherwise need your approval go through.

To allow matching work from now on, choose the **from now on** option
(**Stop asking**) when offered and sign the policy change with your passkey.
An agent can also propose a GitHub policy change, such as letting agents
create labels in one repository. The review page shows what the change would
allow. It takes effect only if you sign it.

## What it doesn't cover

- While the vault is unlocked, whoever controls the scro server can read the
  keys. Keep unlock windows short.
- Silicon binding stops off-machine replay and same-user token theft, not
  requests your policy already allows from that live box while the vault is
  unlocked.
- SSH goes around it: use HTTPS remotes, and make sure GitHub accepts no SSH
  key from the agent's machine. `scro doctor` lists the GitHub SSH remotes and
  real tokens it finds there.
- By default it runs on its own server, not on the agent's machine. For
  single-machine hosting under a dedicated OS user and whole-agent confinement,
  see [Laptop deployment](../gate/docs/deploy/laptop.md).
- It never copies a key into the services you deploy. A deployed service
  either sends its requests through scro, with a machine token and a
  placeholder of its own, or gets an API key of its own, never the one your
  agents use. Through scro, its requests stop while the vault is locked.

## Try it

The demo runs in your browser, no signup: an agent ships a release while
scro holds its keys. At one point it tries to remove the required reviewer on
production. Go see what happens :)

- Demo: https://scro.dev
- Self-host on a VM, Fly.io or Railway: https://scro.dev/docs/deploy/
- Code, Apache 2.0: https://github.com/dsfaccini/scro
