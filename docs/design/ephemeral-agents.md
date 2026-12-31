# Ephemeral agents

**Status: decided 2026-12-09 (section 9, C541); to be built after launch,
nothing built yet.** Written for the product owner: the model, each gap with its
options and a recommendation, and the guides to write first. Terms are in `../../GLOSSARY.md`;
section 10 proposes new ones. Paths are repo-relative. Read at `origin/main`
`fe1e2f1a` on 2026-12-09. "Unverified" marks a claim that was not checked.
Every size is an estimate, not a measurement. Provider compatibility depends on the sandbox network and identity settings.

## Summary

scro was built for agents that live on one long-lived machine: the
person mints one machine token per OS user with a passkey tap, the token
binds to the machine's address at its first use, and it lives for weeks. An
ephemeral agent runs in a **sandbox**: a microVM, a cloud sandbox, a
container or a CI job that a program creates for one task and destroys
minutes or hours later, often fifty at a time. Every step of today's join
assumes a person at the machine, and each one breaks there (section 2).

Recommendation:

1. **Sandbox tokens.** The program of the person's that creates the
   sandboxes, the **orchestrator**, holds an **issuing token**: a machine
   token whose signed record carries a **sandbox allowance**. Within it the
   orchestrator mints a **sandbox token** per sandbox, with no tap: in proxy
   memory only, short-lived, a subset of the issuing token's credentials,
   ended at teardown. The tap happens once, when the person mints the issuing
   token (section 4.1).
2. **CI jobs on hosted runners keep C116's path.** They have no orchestrator
   of the person's, so they sign in by OIDC once that is built, and use C194's
   interim path until then.
3. **One machine name per fleet.** A sandbox token carries its issuing token's
   machine name, so the gate's caps and notices bound the fleet as one agent. A
   **sandbox name** rides beside it as a hint, like the agent addr
   (sections 4.6, 4.7).
4. **The public proxy listener for cloud sandboxes,** and the host's network
   for local containers. A deployment in the tailnet model reaches cloud
   sandboxes only if they join the tailnet (section 4.2).
5. **Where each sandbox token works from** is the allowance's choice: its
   first use where a sandbox keeps one address, any address where egress
   rotates, as on E2B (section 4.3).
6. **No secret in an image.** The sandbox gets its token from the
   orchestrator at start: one setup line when the agent runs in the sandbox, a
   map of variables when the orchestrator runs each command there. scro's CA
   joins the system bundle, since several providers rewrite the CA variables
   (section 4.4).
7. **OIDC where the platform gives one,** later: GitLab CI, Fly Machines,
   Kubernetes (section 4.1, option D). Not Modal, which documents no audience
   control (section 4.1).
8. **Guides:** one page for the model, then one per platform, in the shape of
   pydantic-ai's sandbox pages: Docker, E2B, Modal, Fly Machines, Daytona,
   Kubernetes first (section 6).

Out of scope: cloud coding agents a vendor hosts and configures, such as
Codex cloud or Claude Code on the web.

## 1. Who and what

- **The orchestrator** is a program the person runs on a machine of theirs:
  an agent harness such as pydantic-ai's, a job runner, a self-hosted CI
  runner that starts containers. It creates sandboxes through a provider's
  API and destroys them. It is a machine, usually an agent factory, so
  no passkey lives there (C153).
- **The sandbox** runs the agent's commands: `gh`, `git push`, `curl`, an SDK
  call. In pydantic-ai's harness the model loop runs in the orchestrator and
  its shell and file tools run in the sandbox
  ([pydantic-ai `e2b-sandbox.md`](https://github.com/pydantic/pydantic-ai/blob/main/docs/harness/e2b-sandbox.md),
  "Quick start"). The sandbox runs code the agent wrote, so treat everything
  in it as readable by the agent.
- **How many, how long.** From one sandbox per agent run to dozens at once;
  from minutes to a day.
- **A CI job on a hosted runner** has the same shape, but GitHub or GitLab
  creates it, not a program of the person's. Nothing can hand it a token at
  create, so option C does not reach it: C116 plans OIDC sign-in for
  Actions, and C194 documents the interim stored token.
- **What the person wants.** The sandboxes use the vault's credentials under
  the same policy as any agent, with no tap per sandbox and no real
  credential in any sandbox, image or provider dashboard.

## 2. How a machine joins today, and where a sandbox breaks

| Step (`gate/docs/agent-machine.md`) | Today | In a sandbox |
|---|---|---|
| 4. Mint a machine token | The person taps once per token on the vault page; `token.mint` needs a passkey that unlocks (C275) | A tap per sandbox, fifty times an hour, for sandboxes nobody watches |
| 6. Connect with the setup line | The person pastes it at a hidden prompt (C497) | Nobody is at the sandbox; it must come from the orchestrator |
| Source CIDRs | The token binds to its first use's address (C159); a server keeps its address | Each sandbox has a new address; a token shared by sandboxes binds to the first and refuses the rest, so it must name a range (C194) |
| Reach the proxy listener | Port 8080 open to the machines' addresses, or the machine joins the tailnet | Cloud sandboxes come from a provider's address pool; joining a tailnet needs a device and a key or identity per sandbox |
| The proxy CA and the env file | Written once under `~/.config/scro/` | Written at every start, or baked into an image, which must hold no token |
| What runs out | A token lives up to 30 days (C46); its expiry alerts warn the person (C179) | A sandbox dies in minutes; its token outlives it unless something ends it |
| Machine name | One per OS user, such as `box1-claude` | One per sandbox would split the gate's per-agent state across fifty ids |

Today's workable path is the one `gate/docs/github-actions.md` documents for
GitHub-hosted runners: one token shared by every run, its source CIDRs a
range, stored where the orchestrator reads it (C194). Section 4.1 judges it as
option A.

## 3. The model

```
person's phone ──tap once──▶ vault page: mint issuing token (sandbox allowance)
                                  │
orchestrator (machine) ───────────┘ holds the issuing token
   │  POST https://<agent host>/v1/sandbox-tokens   (through the proxy listener)
   │  ◀── sandbox token: setup line, or variables and the CA
   ├──create and start sandbox 1, token passed in ──▶ sandbox 1 ──HTTPS_PROXY──▶ proxy listener
   ├──create and start sandbox N ...              ──▶ sandbox N ──HTTPS_PROXY──▶ proxy listener
   └──destroy sandbox, then DELETE /v1/sandbox-tokens/{id}
```

- The person taps once, at the issuing token's mint, and signs the sandbox
  allowance with it.
- The proxy process mints each sandbox token for the issuing token's call,
  checks it against the allowance, and keeps it in memory only.
- Every sandbox token speaks to the gate as the issuing token's machine name. The
  gate decides each request as it does today.
- Where a platform gives the sandbox a verified identity (an OIDC token), a
  cloud job can later replace the issuing token for that platform
  (section 4.1, option D).

## 4. The gaps

### 4.1 A token per sandbox without a tap

**A. One shared token, scoped by source CIDRs.** Works today. One machine
token for every sandbox; its source CIDRs name where the sandboxes come from:
the provider's published ranges, the tailnet's `100.64.0.0/10`, or
`0.0.0.0/0` and `::/0` with the mint form's red warning. The orchestrator
passes it into each sandbox.

- Gives up: a secret that lives up to 30 days sits in every sandbox, where the
  agent can read it, and in the orchestrator's config and the provider's
  create calls. A copy works from the whole range until it expires. No one
  sandbox's access can end without ending all of them.
- Gains: nothing to build. This is today's GitHub Actions path (C194).

**B. A tap per sandbox.** `scro token request` per sandbox. Works today, and
fails the use: nobody taps fifty times an hour for sandboxes that live
minutes.

**C. An issuing token mints sandbox tokens (recommended).** The person mints
the orchestrator's token with a **sandbox allowance**, a new signed member of
the token record:

| Member | Rule |
|---|---|
| `max_live` | sandbox tokens alive at once, 1 to 500; default 50 |
| `max_ttl_s` | a sandbox token's longest lifetime, at most 24 h and at most what is left of the issuing token's; default 1 h |
| `source` | where each sandbox token works from: `first_use` (the default), a CIDR list, or any address (section 4.3) |

- **Signed once.** The allowance is set at `token.mint` and `token.replace`,
  which already need a passkey that unlocks (C275). It widens access, so an
  approves-only passkey cannot sign it. The record MAC and the `token.mint`
  challenge cover it (`proxy/docs/formats.md`).
- **The mint.** `POST /v1/sandbox-tokens` on the agent host, served by the
  proxy process itself as the intake is (C25), authenticated by the issuing
  token's `CONNECT`. Body: `name`, `ttl_s`, `credentials` (a subset of the
  issuing token's; default all). Answer: the token id, the sandbox token, its
  expiry, its setup line, and its variables and the CA (section 4.4).
  Refused: while locked (`503`), from a sandbox token (no sandbox token mints
  another), past `max_live` or `max_ttl_s`, with a credential the issuing
  token lacks. Today the agent host answers `403` to any path but
  `/v1/agent/` and `/v1/intake/` (`proxy/docs/ARCHITECTURE.md`, "Agent
  identity"); this adds a third.
- **The sandbox token.** `scro_…` in the machine token format, with an id
  prefix that marks it. Its machine name is the issuing token's (section 4.6).
  Its credentials are the minted subset, intersected at each request with the
  issuing token's current ones, so narrowing the issuing token narrows its
  sandbox tokens. Its expiry is at most the issuing token's. It works only
  while the issuing token's record verifies, so only while the vault is
  unlocked, as every token does. A first-use bind sets its source in memory
  and writes no `token.bind`.
- **What ends it.** Its expiry; `DELETE /v1/sandbox-tokens/{id}` from its
  issuing token or from itself, with no tap, since that narrows; the issuing
  token's revoke, replace or expiry; a proxy restart, which empties memory.
  A lock does not end it: it stops working while locked, as every token
  does, and works again at the next unlock, so a window's end pauses a
  sandbox rather than killing it. `GET /v1/sandbox-tokens` lists the issuing
  token's live ones, so an orchestrator finds those a crash left.
- **After a restart** the proxy process has forgotten every sandbox token. One
  presented then gets `407` "sandbox token unknown: sandbox tokens end when
  scro restarts", told apart by its id prefix. That partly supersedes C179's
  rule that every failure but expiry reads alike; the prefix is the caller's
  own, so it tells a guesser nothing about a stored token. The running
  sandbox cannot get a new token; the orchestrator restarts its task.
- **What a sandbox token may call** on the agent host: the agent API and
  `GET /v1/token`, which answers its own credentials (C480);
  `scro run --only` narrows one command. It is refused `scro key request`,
  `scro key release`, `scro key delete` and `scro key import` (C138), which
  change a stored token or credential: those belong to the issuing token.
- **Audit.** Each mint appends `token.sandbox_mint` to the vault audit log:
  the issuing token's id, the sandbox token's id and name, its lifetime and
  credentials. At fifty an hour that is about 1,200 records a day (an
  estimate), so the vault page's default access-change view leaves them out
  and shows them on request, as proxy D127 does with `fetch.get`. An end goes
  to the request log only, as a narrowing.
- **The invariant.** `proxy/AGENTS.md` says every admin mutation needs a fresh
  assertion, and `proxy/docs/ARCHITECTURE.md` counts a mint as an access
  change. A sandbox mint is authentication under a signed allowance, as an
  ephemeral token is under a cloud job (`docs/design/jwt-trust.md`). The same four bounds keep it so: its authority is a subset of the
  signed allowance; every mint is audited; ending the issuing token ends it;
  it never reaches `state.json`. `proxy/PRODUCT.md` "Machine token" (it
  "authorizes allowlisted calls only", and a copy "does not authenticate from
  another host") needs an amendment and a decision in `decisions/` for the issuing
  token's new
  power and for sandbox tokens that work from any address.
- Gives up: the issuing token is a standing secret; whoever takes it mints up
  to `max_live` sandbox tokens until the person revokes it. Bound to the
  orchestrator's address, a copy is worth nothing elsewhere; on a scro on Fly
  or Railway, where every token names `0.0.0.0/0` (section 4.3), a copy works
  from anywhere.
- Gains: no tap per sandbox; each sandbox holds a secret that lives one task
  and ends with it.

**D. A cloud job per platform.** Where the platform gives code in the
sandbox a signed identity token, the sandbox trades it at an exchange for a
short-lived token, and no scro secret is stored anywhere. C116 plans this for
GitHub Actions (`gate/docs/design/github-actions.md` §3) and prefers OIDC
"wherever it reaches parity with an alternative". Each issuer needs its own
claim schema. The cloud job, its exchange and the proxy process's JWKS
fetch are built (`docs/design/jwt-trust.md`).

Code in the sandbox can read such a token on GitHub Actions, GitLab CI
(`id_tokens`, issuer `https://gitlab.com`), Fly Machines (`/.fly/api`, issuer
`https://oidc.fly.io/<org>`), Modal (opt-in `MODAL_IDENTITY_TOKEN`) and a
Kubernetes pod with a projected service account token. E2B and Vercel mint
one too but add it themselves, as a header on HTTPS requests their egress
proxy intercepts; E2B on port 443 only, so likely never to a `CONNECT` on
8080 (an inference, untested). Daytona, Cloudflare, Codespaces and the rest
give none. Modal documents no audience control (its example's `aud` is
`oidc.modal.com`), so a service a Modal sandbox shows its token to could
replay it at scro; its example token lives 48 h.

- Gives up: covers only platforms that issue one, each its own build; a token
  whose `aud` cannot name the deployment needs a check of its own.
- Gains: no stored secret at all.

**E. Stateless derived tokens.** The orchestrator derives a sandbox token
offline, as a MAC over caveats under its own secret. Rejected: the proxy
process stores only the secret's SHA-256 (`proxy/docs/ARCHITECTURE.md`,
"Machine tokens"), so it cannot check a MAC under the secret; keying it by
what the store holds lets whoever reads `state.json` mint tokens; and ending
one at teardown needs state anyway.

**Recommendation:** C now, for every platform where a program of the
person's creates the sandbox. D per platform afterwards, in C116's order:
GitHub Actions first, then GitLab CI, Fly Machines and Kubernetes; not Modal,
which documents no audience control. A
documented as the interim path until C ships, as C194 did for Actions. A
sandbox token and an ephemeral token from a GitHub Actions cloud job stay two
terms: the planned job claims ride on the ephemeral token, and its grants will
hold for one run once per-run grants are built (`gate/docs/design/github-actions.md`
§3.5); a sandbox token carries neither.

### 4.2 Reaching the proxy listener

| Option | Fits | Costs |
|---|---|---|
| The public proxy listener, port 8080 | Cloud sandboxes: most reach the internet by default (section 5) | Port 8080 open to the provider's whole pool; `vm.md`'s advice to limit 8080 to machines cannot cover it. The listener speaks TLS with the proxy CA, so the token never crosses in clear |
| The tailnet | A sandbox with a TUN device, as a full VM has | Each sandbox joins: with an ephemeral auth key, a second secret, or with [Tailscale workload identity federation](https://tailscale.com/docs/features/workload-identity-federation) and an OIDC token where the platform gives one. An ephemeral node leaves 30 to 60 minutes after its last activity ([ephemeral nodes](https://tailscale.com/kb/1111/ephemeral-nodes)). Without `/dev/net/tun`, `tailscaled` reaches the tailnet only as a SOCKS5 or HTTP proxy that "other processes in the container can connect through" ([userspace networking](https://tailscale.com/kb/1112/userspace-networking)); an `HTTPS_PROXY` client cannot chain it to the proxy listener, so the sandbox would need a local forwarder |
| The host's network | Local containers and bubblewrap on the orchestrator's machine | The proxy listener sees the host's address, so every sandbox shares it |

**Recommendation:** the public model for cloud sandboxes, and the host's
network for local containers. The tailnet model is no switch to flip for
them: it publishes 8080 on the tailnet address only, and `host/tailnet-guard`
drops connections that arrive on any other interface
(`gate/docs/deploy/README.md`). A tailnet deployment reaches cloud sandboxes
only when each joins the tailnet, so the guides name that cost.

Rejected: Fly Machines on Fly's private network beside a scro on Fly. `fly.md`
runs scro in an organization of its own with no agent token ("The custodian
is Fly"), its private peers reach the vault and fetch listeners, and the
setup line names the public proxy host. Fly Machines sandboxes run in another
organization and use the public listener.

### 4.3 Source CIDRs

Few clouds give a sandbox an address scro can pin. E2B says its egress
"leaves from ephemeral public IPs on E2B's cloud, and those IPs rotate over
time"; Fly that Machine egress addresses "are unstable and may change"; E2B,
Daytona, Sprites and GitLab.com publish no ranges. Whether one sandbox's
connections keep one address for its life is unverified on each.

| `source` | Fits | Costs |
|---|---|---|
| `first_use`: the address of each sandbox token's first use, `/32` or an IPv6 `/64` (C159) | Local containers, a Kubernetes cluster's NAT, Modal Proxies, a Fly app with `fly ips allocate-egress` | Where egress rotates, the next connection gets `407` "not valid from this address" |
| A CIDR list | Static egress the person owns: Modal Proxies' addresses, a Fly app's egress addresses, an E2B BYOP proxy | The person keeps the list current |
| Any address, `0.0.0.0/0` and `::/0` | Clouds whose egress rotates: E2B, Daytona, Vercel, Cloudflare | A copy works from anywhere until the token ends, at most `max_ttl_s` |

- **Recommendation:** `first_use` by default, and each platform's guide says
  which to pick there, checked with a real run of many connections. On a
  rotating cloud a sandbox token's short life and its end at teardown carry
  the protection the address cannot.
- **It binds nothing** on a scro on Fly or Railway, whose proxy listener sees
  the platform's address for every client (`gate/docs/deploy/fly.md`, "What
  Fly changes"; `gate/docs/deploy/railway.md`), so every token there names
  `0.0.0.0/0`, the issuing token too.
- **The issuing token** binds to the orchestrator's address as any server's
  does.

### 4.4 The proxy CA and the env in a sandbox

- **The image holds no token.** An image or template is shared and its layers
  are readable; a token in it lives as long as the image.
- **The proxy CA is public** and may be baked in. It alone is not enough:
  Node, Python's requests and others read their own roots, so the setup lines'
  variables still name the CA files (C200, C202). A rotate changes the proxy
  CA (C140), and a baked CA then fails every sandbox until the image is
  rebuilt.
- **Providers rewrite the CA settings.** E2B writes its own CA into the system
  bundle at every start and resume; Render overwrites `SSL_CERT_FILE`,
  `REQUESTS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS` at boot unless the create
  call passes them; Vercel points them at the system bundle; Docker copies
  the host's proxy settings into each container. So scro's CA joins the
  system bundle, and replaces nothing.
- **Create-time variables do not reach every process.** E2B's `envs` do not
  reach a template's start command, Vercel runs no image `ENTRYPOINT`, a
  Sprites 1 create takes no variables, and Cloudflare's SDK 1.0 `exec()`
  inherits none. Where they do not, the orchestrator passes them with each
  exec call.

Two shapes, by where the agent runs:

- **The agent runs in the sandbox,** such as Claude Code started there. The
  image holds the scro CLI. The orchestrator starts the agent with an exec
  call that carries one variable, `SCRO_SETUP_LINE`, the sandbox token's setup
  line, and runs
  `scro setup env --connect --stdin <<<"$SCRO_SETUP_LINE" && scro run -- claude`.
  `--connect` checks the CA against the line's hash and writes the env file
  (C497). Nothing about the CA is baked, so a rotate costs nothing.
- **The orchestrator runs each command in the sandbox** through the
  provider's exec call, as pydantic-ai's harness does. No process there loads
  an env file, so the variables must reach each command. The mint answer
  gives them as a map, `HTTPS_PROXY` with the sandbox token, the CA variables
  naming the system bundle, `NODE_USE_ENV_PROXY`, `NO_PROXY` and the
  placeholders, and gives the CA as PEM. The orchestrator adds the CA to the
  system bundle with one root command before the first command, and passes
  the map at create, or with each exec call where create-time variables do
  not reach it.
- **The CLI on the orchestrator:** `scro sandbox mint --name NAME
  [--ttl 1h] [--json]` prints the setup line, or the JSON with the map and the
  CA; `scro sandbox end ID`; `scro sandbox list`, in C505's noun-verb form. An
  orchestrator in any language can call the route instead, through its own
  `HTTPS_PROXY`.

### 4.5 Lifetime and cleanup

- A sandbox token lives 1 h unless the mint asks less or, within the
  allowance, more. No renewal: a longer run asks for a longer token at
  create.
- The orchestrator ends it after it destroys the sandbox. The sandbox may end
  its own, such as from an exit trap. One that neither ends lives until its
  expiry, from wherever its `source` lets it.
- A restart ends every sandbox token (section 4.1 C). A lock pauses them.
- An ended sandbox token's pending approvals stay: a sibling with the same
  machine name may send the same request and use them. They expire after their
  hour as any does.
- The vault page lists an issuing token's live sandbox tokens under its row,
  with **End all**.

### 4.6 The machine name of a sandbox

| Option | Effect |
|---|---|
| **The issuing token's machine name, with a sandbox name as a hint (recommended)** | The gate's per-agent state (approvals, grants, joins, notice coalescing, caps, blocks) covers the fleet as one agent, with no gate change. The sandbox name, such as the provider's sandbox id, rides the seam beside the agent addr, shows on the approval, in History and on the vault page, and decides nothing |
| `<issuing machine name>.<name>`, one id per sandbox | Each sandbox would get its own 5 held and 15 pending asks, its own notices and its own grants; every per-agent mechanism would need to learn the family, or fifty sandboxes bury the phone |
| An id the orchestrator picks freely | It could pose as any agent; rejected |

- The sandbox name is 1 to 64 of `a-z0-9._-`, chosen by the orchestrator, so
  it is a hint like the agent addr, never a policy input. Carrying it is a
  seam change (`proxy/docs/seam.md`; the proxy PM owns it). Until it ships,
  the agent addr tells sandboxes apart where their addresses differ.
- **What one machine name shares,** and the person accepts with it: a grant given
  on one sandbox's request covers every sibling's; any sibling can list and
  withdraw another's approvals, since withdraw is scoped by machine name; a block
  of every run stops all of them. `jwt-trust.md` §3 adds an optional verified
  `instance_id` alongside `agent_id`: the instances of a cloud job list and
  withdraw only their own approvals, and a block of one run stops one
  instance while leaving siblings and fleet grants intact. Siblings stay one
  fleet for policy, as agents under one OS user are today.

### 4.7 The phone when fifty sandboxes ask

With one machine name per fleet, today's gate already bounds it:

- **At most two approval notifications a minute** for the fleet: approval
  notices coalesce per agent (`gate/apps/web/src/server/notify/approval-notices.ts`).
- **Equal asks join** into one approval (C226), but an approval lets one
  request through: the first retry consumes it, and the other sandboxes ask
  again (`consumeApproved` in `gate/apps/web/src/server/authorize/flow.ts`).
  A yes with a width (`docs/design/approval-scopes.md`) is what answers the
  fleet in one tap: its grant covers the fleet's later requests of that kind.
- **Caps:** the fleet holds at most 5 asks and keeps 15 pending
  (`heldApprovalsPerAgent`, `pendingApprovalsCap` in
  `gate/apps/web/src/server/authorize/flow.ts`); the next ask is refused at
  once with the cap message, which the agent skill handles.
- **One tap stops it:** blocking the machine name stops every sandbox, and ending
  the issuing token ends every sandbox token.

What it adds: the sandbox name on each approval, and on a joined approval how
many sandboxes wait on it. The guides say to give a fleet rules and grants so
that asks stay rare: fifty sandboxes that each ask something different are a
policy to write, not fifty taps.

## 5. Targets

pydantic-ai's sandbox pages
(https://github.com/pydantic/pydantic-ai/tree/main/docs/harness), plus the
platforms agents use that it lacks. See the [sandbox network and identity requirements](../research/sandbox-providers.md).

| Target | Reaches TCP 8080 by default | Under the provider's allowlist | Egress address | Identity token in the sandbox |
|---|---|---|---|---|
| E2B | Yes | List the proxy's IP: domains match only on 80 and 443 | Rotating, no ranges; BYOP routes it through a SOCKS5 proxy of yours | Injected by E2B on 443 only |
| Daytona | v2, and v0 Tier 3 and 4; not v0 Tier 1 and 2, which reach only a fixed list | CIDR or domain | None published | None |
| Modal | Yes, to public addresses | An `ip` route, by IP literal | Static with Modal Proxies (Team, Enterprise) | Opt-in; no audience control documented |
| Render | Yes | Hostnames, HTTPS only: 8080 unverified | Unverified for sandboxes | None |
| Sprites | Yes; open connections drop at each idle pause | Domains, no ports (Sprites 1) | None published | None |
| boxd | Yes | Hostnames, IPs, CIDRs | One per cluster, shared across tenants | None (its JWT manages machines: never send it) |
| Kubernetes (agent-sandbox) | Yes, to public addresses | IP and port | The cluster's NAT | A projected service account token, if the template adds one |
| OpenSandbox | Yes, until a policy is passed; Fast Sandbox only 53, 80, 443 | Ports only on IP rules | The host's or the cluster's | None |
| BoxLite | Off in pydantic-ai's harness | List the proxy's IP: hostnames match only on 80 and 443 | The host's | None |
| Smol | Off by default | Hosts and CIDRs, any port | The host's | None |
| bubblewrap | Off; `network=True` shares the host's network | n/a | The host's | n/a |
| Docker (local) | Yes, through the bridge | n/a | The host's | n/a |
| Cloudflare Sandbox | SDK 1.0: off (`enableInternet` defaults to `false`); 0.x: yes | 0.x with internet off: 80, 443, DNS | None published | None |
| Vercel Sandbox | Yes (`allow-all`) | `subnets.allow` with the proxy's address | Static only with Secure Compute (Enterprise) | Only on `forwardURL` requests |
| Fly Machines | Yes | Port rules, no destinations | Unstable; static with `fly ips allocate-egress` | Yes, `aud` chosen |
| GitHub Actions | Yes | n/a | 8,350 ranges; GitHub advises against allowlisting them | Yes (C116) |
| GitLab CI | Yes | n/a | None static | Yes, `aud` chosen |
| Codespaces | Yes | n/a | Dynamic | None |

What it shows:

- **Reach is no blocker** on most: port 8080 is open by default. Where an
  allowlist is on, list the proxy's IP on E2B, Modal and BoxLite, whose
  hostname rules match only 80 and 443. Daytona v0's lower tiers and
  Cloudflare's SDK 1.0 with internet off cannot reach a scro VM at all.
- **8080 passes uninspected by default.** The providers' own TLS
  interception covers 80 and 443; OpenSandbox can add ports to it, and
  smolvm's interceptor sees every flow (both opt-in).
- **Most providers inject credentials themselves:** E2B, Daytona, Modal,
  Vercel, Cloudflare, boxd, OpenSandbox, BoxLite, smolvm and Sprites attach a
  key on egress so the sandbox never holds it, and Render plans to. scro's
  place beside them: one vault and one policy across every provider and the
  person's own machines, a passkey tap for what asks, and one audit log.
  Mixing both attaches a real key outside scro (section 7).

## 6. Guides to write first

Each guide follows pydantic-ai's sandbox pages: a diagram, install, quick
start, prepare the sandbox, clean up, limits. Each shows the shapes of
section 4.4 the platform allows, which `source` to pick (section 4.3), and a
pydantic-ai harness example: the variables at create or per exec, the CA in
the prepare step, the sandbox token's end beside `destroy`. Each is run
against the real provider before it ships.

| Order | Page | Why first |
|---|---|---|
| 1 | `gate/docs/sandboxes.md`, Agents in sandboxes: the model, the orchestrator, sandbox tokens, the two shapes, option A as interim | Every guide links to it |
| 2 | Docker (local containers) | The base of every image-based guide; runs on any machine; the host's address binds |
| 3 | E2B | Open egress, rotating addresses: the case of any address |
| 4 | Modal | Static egress with Proxies: the case of a CIDR list; no OIDC: it documents no audience control |
| 5 | Fly Machines | Static egress with `fly ips allocate-egress`; OIDC later |
| 6 | Daytona | Tier 3 and up or v2 only, which the guide says first |
| 7 | Kubernetes (agent-sandbox) | Teams; the cluster's NAT binds |

Later, on demand: Vercel Sandbox and Cloudflare Sandbox (their CA variables,
start commands and egress defaults need care), Render, Sprites, boxd,
OpenSandbox, BoxLite, Smol and bubblewrap. GitHub Actions has its page;
GitLab CI gets one beside it with the same interim path. Codespaces is a
person's own machine, so `gate/docs/agent-machine.md` covers it.

## 7. What this does not protect

- **The agent in the sandbox holds its sandbox token.** It can use it for
  anything the token's credentials and the policy allow until it ends, as any
  agent can with its own token.
- **Siblings are one agent.** A grant given on one sandbox's request covers
  them all, and one can withdraw another's approvals (section 4.6).
- **The orchestrator holds the issuing token.** Taking it mints up to
  `max_live` sandbox tokens, each working from wherever its `source` lets it;
  on a scro on Fly or Railway the issuing token itself works from anywhere.
- **Provider dashboards and logs** may show what the orchestrator passed at
  create or per exec. A sandbox token there lives one task; an option A token
  lives weeks.
- **A provider's own credential injection,** such as E2B's network rules,
  Modal's header replacements or Cloudflare's outbound Workers, attaches a
  real key outside scro. Configure none for a service scro gates.
- **A provider's identity token** trusted directly by a service, such as an
  AWS role that trusts Fly's or GitLab's issuer, never reaches scro, as C116
  says of GitHub's (`gate/docs/design/github-actions.md` §3.8).
- **Whoever controls the scro VM** during a window reads every credential, as
  before (`proxy/PRODUCT.md`, "Custodian").

## 8. Build

Phases, in order. Sizes are estimates.

| Phase | What | Size |
|---|---|---|
| 0 | Option A documented as the interim path in the model page (section 6) | 1 day |
| 1 | Proxy: the sandbox allowance on the token record and in the `token.mint` challenge, the mint form's section, the routes, the memory-only tokens behind the token lookup, `token.sandbox_mint` and its audit filter, the refusals; CLI: `scro sandbox`; e2e | 1.5 to 2 weeks |
| 2 | Seam: the sandbox name on the authorize call; gate: shown on approvals and History, and the count on a joined approval | 3 to 5 days |
| 3 | Guides per platform, each run against the real provider | 1 to 2 days each |
| 4 | Unified inbound `jwt_trust` (OIDC/WIF + Anthropic's WAG) and two-tier `(fleet_id, instance_id)` + untrusted `display_hint` attribution: designed and built in `jwt-trust.md`, merging C116 Phase 2 and C541 Phase 4 while keeping `agent_id` as `fleet_id` | built |

Phase 1 changes `proxy/`, so each deploy of it restarts the proxy process and
locks the vault.

Each phase updates the context it touches:

- `GLOSSARY.md`: the terms of section 10, and "machine token", which
  "authorizes allowlisted calls only".
- `proxy/PRODUCT.md` "Machine token", amended for the issuing token and
  sandbox tokens from any address, and a decision in `decisions/` that says so.
- `proxy/AGENTS.md` "Security invariants": the sandbox token rule.
- `proxy/docs/ARCHITECTURE.md`: "Machine tokens", "Agent identity" (the
  new route) and "Audit" (`token.sandbox_mint`).
- `proxy/docs/formats.md`: the allowance under the record MAC and in the
  `token.mint` challenge (phase 1); `proxy/docs/seam.md`: the sandbox name
  (phase 2).
- `gate/docs/agent-machine.md`, `proxy/docs/deploy.md` "Running agents
  unattended", and `gate/docs/deploy/README.md` and `tailnet.md` on cloud
  sandboxes and the tailnet model.
- The agent skill (`gate/skills/scro/references/proxy-messages.md`): the restart refusal.
- `docs/design/telemetry.md` §2: a counter for sandbox token mints.

## 9. The product owner's decisions (2026-12-09)

All five approved as recommended, to be built after launch:

1. **Sandbox tokens (4.1 C)** for sandboxes a program of the person's
   creates; OIDC per platform later (4.1 D); hosted CI on C116's path; option
   A documented as interim (4.1 A)? **Yes.**
2. **One machine name per fleet** with the sandbox name as a hint, accepting that
   siblings share grants and withdraws (4.6)? **Yes.**
3. **The sandbox allowance's defaults and caps:** 50 live, 1 h default, 24 h
   cap; `source` first use by default, any address or a CIDR list per
   platform as its guide says (4.1 C, 4.3)? **Yes.**
4. **A lock pauses sandbox tokens; only a restart, the end call, the issuing
   token's end or expiry ends them** (4.1 C)? **Yes.**
5. **The guides** of section 6, and their order? **Yes.**

## 10. Proposed terms

| Term | Meaning |
|---|---|
| sandbox | A machine that a program creates for one task and destroys after it, minutes to a day later, such as a cloud sandbox, a microVM, a container or a CI job. A Railway sandbox, which the Railway gate's `sandbox.*` actions create, is one kind. |
| orchestrator | A program of the person's that creates sandboxes and holds their issuing token, on a machine of its own. |
| issuing token | A machine token whose record carries a sandbox allowance, so it may mint sandbox tokens. |
| sandbox allowance | The signed member of an issuing token that limits its sandbox tokens: how many live at once, their longest lifetime, and where they work from. |
| sandbox token | A machine token the proxy process mints with no passkey tap for an issuing token, within its sandbox allowance: in proxy memory only, ended by its expiry, its end call, its issuing token's end or a restart. Not a job token, which C116 plans for CI jobs. |
| sandbox name | The name an orchestrator gives a sandbox token, such as the provider's sandbox id: a hint shown beside the machine name, never a policy input. |
