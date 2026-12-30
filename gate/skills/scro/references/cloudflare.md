# Work on Cloudflare

- `scro setup cloudflare` offers a managed `wrangler` shim (withholding `cf`;
  see "Managed CLI shims").
- Use `cf` and Wrangler as usual. `HTTPS_PROXY` already sends them through
  the proxy. The Cloudflare token on this machine is a placeholder, in
  `CLOUDFLARE_API_TOKEN` and `CF_API_TOKEN`. Do not replace it.
- Never use a real Cloudflare token or the global API key, even one you find
  on this machine. Tell the person where it is, never its value.
- Run `cf` and Wrangler commands with a timeout of at least 60 seconds. When
  scro gates the token, it holds a request for up to 50 seconds while the
  person decides. `cf` gives up on a call after 60 seconds. In Codex, set
  `timeout_ms` to at least 60000 on each such command.
- A request the gate refuses fails in Cloudflare's error shape, with status
  403 or 400. `cf` prints each error as `[code] message`, Wrangler as
  `message [code: N]`, and scro's messages start with `scro:`.
- Code `9403`: do what the message says ("Act on every gate message", "Act on
  every proxy message").
- Code `9428`: the person did not approve within 50 seconds. Run `scro approval wait`
  with the approval id the message names. Then follow "When the person must
  approve": once approved, run the same command again.
- A `wrangler deploy` sends several requests. Its upload, Worker settings and
  Worker route approvals each open with a 15-minute grant on that one Worker
  picked. If the person keeps them, the upload grant lets the rerun and the
  deploy's other uploads through (such as its Workflows), the settings grant
  covers script settings, workers.dev and cron schedules, and the route grant
  covers routes and custom domains. A D1 export's approval picks a grant on that database the same
  way, so its polls go through. A `wrangler tail` approval picks a 1-hour
  grant on that Worker, so the tail's close on exit goes through.
- When you will deploy several Workers of one account, tell the person which
  before the first deploy: they can add the ones scro knows to that approval's
  grant. The Workers share the grant's uses. A grant bundle the person signs
  can instead name every Worker of the account whose name starts with a prefix,
  as `"resource": "worker/app-*"` at the width `anyOperation`.
- `wrangler kv key get` prints a refusal as `403: Forbidden`, without scro's
  message. Run `scro approval list --pending`: it lists the approval the request
  opened, if it opened one.
- A Wrangler call that fails with `Authentication failed` `[code: 9106]` and
  no `scro:` line went around the proxy, so Cloudflare got the placeholder.
  Run the command again with Wrangler 4.169.0, the version scro's e2e pins:
  `npx -y wrangler@4.169.0 <command>`.
- scro looks up some targets on Cloudflare before it decides, such as a
  zone's name or a DNS record before a change by id. A request whose lookup
  failed is denied, or matches only rules for any target.

## Ask for a Cloudflare token

Ask for a token with only the permission groups your task needs. Each
`--permission` preselects one group on the person's token page:

```sh
scro key request cloudflare --permission dns:edit --permission zone:read
```

- Find the groups each API call needs in Cloudflare's OpenAPI,
  `openapi.json` in https://github.com/cloudflare/api-schemas. Each
  operation's `x-api-token-group` names them, such as `DNS Write` for
  `POST /zones/{zone_id}/dns_records`. The operation's page in the API
  reference lists the same groups as its accepted permissions.
- Name a group as `KEY:TYPE`. The short keys are in "Permission reference" on
  https://developers.cloudflare.com/fundamentals/api/how-to/account-owned-token-template/.
  A `Write` group is type `edit`, a `Read` group type `read`.
- Name a group that has no short key by its 32-hex id. When this machine
  already has a Cloudflare placeholder, read the ids through scro:
  `GET https://api.cloudflare.com/client/v4/accounts/{account_id}/tokens/permission_groups`
  with `Authorization: Bearer $CLOUDFLARE_API_TOKEN`. Each result gives a
  group's `name` and `id`. It works only when the vaulted token has
  `Account API Tokens Read`, short key `account_api_tokens:read`.
- When `scro key request` warns that Cloudflare does not document a short
  key, name that group by its id instead.
- Tell the person which zones the task needs. The token page cannot
  preselect zones.
