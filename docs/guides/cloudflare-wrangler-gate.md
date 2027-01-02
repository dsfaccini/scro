# Gate Cloudflare Wrangler and `cf` for AI coding agents

Store a Cloudflare account API token in scro's vault under the `cloudflare`
preset. The machine holds placeholder values in `CLOUDFLARE_API_TOKEN`
and `CF_API_TOKEN`; scro's proxy process attaches the real token only to
requests on `api.cloudflare.com/client/v4/**` that pass the preset deny floor
and the `cloudflare` gate. The global API key (`CLOUDFLARE_API_KEY`) is not
supported for agents.

## Request a narrowly scoped token

Ask for only the permission groups your task needs:

```sh
scro key request cloudflare --permission dns:edit --permission zone:read
```

Each `--permission KEY:TYPE` preselects a permission group on Cloudflare's
token creation page (check `x-api-token-group` in Cloudflare's OpenAPI schema
or pass a 32-hex permission group id for groups without a short key). Tell the
person which zones are needed because Cloudflare's token page cannot preselect
zones. When creating the token from your own computer,
`scro cloudflare token-url --permission dns:edit --permission zone:read` prints
the same prefilled link (add `--user` for a user token).

To add a second Cloudflare token under its own placeholder name, request it
with `--env`:

```sh
scro key request cloudflare --env CLOUDFLARE_WORKERS_AI_API_TOKEN
```

Use `scro key names` if two vaulted tokens share `CLOUDFLARE_API_TOKEN`.

## Set up the machine

- **Proxy env for Node:** scro's env file sets `NODE_USE_ENV_PROXY=1` unless it
  is already set. Node 22.21+ and Node 24.5+ route both `fetch` and the `https`
  module through `HTTPS_PROXY` (Node 24.0–24.4 routes `fetch` only). See
  [Node, Bun and Python](../../gate/docs/agent-machine.md#node-bun-and-python)
  for the full table.
- **Managed shim:** `scro setup cloudflare` offers an optional managed
  `wrangler` shim (`--shim`, `--no-shim`, `--remove`, `--dir DIR`). A `cf` shim
  is withheld; run `cf` via `scro run -- /path/to/cloudflare-cf`.
- **Command timeouts:** Give `cf` and Wrangler commands at least **60
  seconds** (`timeout_ms >= 60000` in Codex). scro holds asked Cloudflare
  requests for up to **50 seconds** so that `cf`, which times out after 60
  seconds, still receives scro's answer.

## Understand error codes `9403`, `9428`, and `9106`

`cf` prints errors as `[code] message`, and Wrangler prints them as
`message [code: N]`. scro's refusals start with `scro:`.

| Code | Meaning | What to do |
| --- | --- | --- |
| `9403` | Request denied by policy or proxy | Read the `scro:` message and do not retry unchanged. |
| `9428` | Approval pending (50-second hold expired) | Run `scro approval wait <approval-id>` with the id in the message, then rerun the exact same command once approved. |
| `9106` | `Authentication failed` with no `scro:` line | The request went around the proxy and sent the placeholder directly to Cloudflare. Rerun with `npx -y wrangler@4.169.0 <command>` (a verified version that routes through `HTTPS_PROXY`). |

Note that `wrangler kv key get` prints a refusal as `403: Forbidden` without
scro's message. Run `scro approval list --pending` to see whether it opened an
approval.

## Grants for `wrangler deploy`, D1 exports, and `wrangler tail`

A single `wrangler deploy` sends multiple API calls:

- **Worker upload (`worker.deploy`), settings (`worker.settings_write`), and
  routes (`worker.route_write`)** each open with a **15-minute grant** (20 uses
  for `worker.deploy`, 5 uses for settings and routes) scoped to that one
  Worker preselected on the approval page. Keeping them lets
  the remaining requests of that action (such as Workflows uploads, cron
  schedules, `workers.dev`, and custom domains) pass without prompting again.
  See [Approve a git push or deploy from your phone](approve-from-your-phone.md#a-cloudflare-worker-deploy)
  for the vault warning shown when granting upload or settings access.
- **D1 exports** open with a database-scoped grant so status polls pass.
- **`wrangler tail`** opens with a 1-hour grant on that Worker so closing the
  tail on exit passes.

## What the preset deny floor blocks

Even before the gate decides, the `cloudflare` preset denies token creation,
updates, and rolls (keeping `GET /user/tokens/verify` open for
`wrangler whoami`), billing writes, membership/role/IAM/organization writes,
routes that mint credentials (such as temporary R2 credentials, tunnel tokens,
and Access service tokens), and Instant Logs.
