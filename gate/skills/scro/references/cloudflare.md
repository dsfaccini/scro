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
- When you will delete several Workers of one account, tell the person which.
  If another delete already waits, or the person signed for a Worker before,
  they can add it to the first delete's grant. No grant or bundle deletes by
  prefix: each Worker is named. The grant allows at most 5 deletes unless the
  policy sets another cap; the next one asks again.
- When you will change or delete several DNS records of one zone, or several
  security settings or rulesets of one, tell the person before the first
  request. Its approval offers a grant on every record of that type, every
  security setting under the zone's `/settings`, or every ruleset of the zone.
  A record whose first label has a `-` or starts with `_`, such as `pr-12`,
  also gets one on the records that share its prefix, `pr-`. Unless the policy
  sets other caps, a DNS grant allows 1 hour and 20 uses, one on settings or
  rulesets 15 minutes and 5 uses. A write that renames a
  record or changes its type always needs its own approval. In a bundle
  these are the widths `recordPrefix` (`"resource": "record/pr-*"`) and
  `anyInZone` (`"resource"` is `"record/*"`, `"setting/*"` or `"ruleset*"`).
  Each names `account`, `zoneId` and `zone`, and on DNS records `recordType`.
- `wrangler kv key get` prints a refusal as `403: Forbidden`, without scro's
  message. Run `scro approval list --pending`: it lists the approval the request
  opened, if it opened one.
- A Wrangler call that fails with `Authentication failed` `[code: 9106]` and
  no `scro:` line went around the proxy, so Cloudflare got the placeholder.
  Run the command again with Wrangler 4.169.0 (a verified version that routes
  through `HTTPS_PROXY`): `npx -y wrangler@4.169.0 <command>`.
- scro looks up some targets on Cloudflare before it decides, such as a
  zone's name or a DNS record before a change by id. A request whose lookup
  failed is denied, or matches only rules for any target.

## Upload an R2 object over 64 MiB

`wrangler r2 object put` goes through scro up to 64 MiB. For a larger object,
use R2's S3 host with the placeholders in `R2_ACCESS_KEY_ID` and
`R2_SECRET_ACCESS_KEY`. When they are not set, run
`scro key request cloudflare-r2`. The setup lines also set `R2_ACCOUNT_ID` and
`AWS_REQUEST_CHECKSUM_CALCULATION=when_required`. Keep the second: without it
the clients frame the body in a way scro refuses.

With the AWS CLI v2, write this to a file such as `r2.config`:

```ini
[default]
s3 =
  max_concurrent_requests = 1
  multipart_chunksize = 64MB
  payload_signing_enabled = true
  addressing_style = path
```

Then upload with it:

```sh
AWS_CONFIG_FILE=r2.config \
  AWS_ACCESS_KEY_ID="$R2_ACCESS_KEY_ID" AWS_SECRET_ACCESS_KEY="$R2_SECRET_ACCESS_KEY" \
  aws s3 cp big.iso s3://BUCKET/big.iso --no-overwrite --region auto \
  --endpoint-url "https://$R2_ACCOUNT_ID.r2.cloudflarestorage.com"
```

- Send the parts one at a time (`max_concurrent_requests = 1`). Each part
  asks until the person signs a grant, and scro holds at most five requests
  of a machine, so parallel parts fail.
- The start, the first part and the completion each ask the person. The first
  part's approval opens with a one-hour grant for that upload's other parts,
  up to 1,000.
- scro never replaces an object here. When the key holds one, `aws s3 cp`
  exits 0 without an `upload:` line, and a multipart upload finds out only at
  its completion, then asks to abort. Read the output: with no `upload:` line,
  nothing was stored. Pick another key.
- With boto3, call `create_multipart_upload`, `upload_part` and
  `complete_multipart_upload` yourself, one part at a time: `upload_file`
  cannot send `If-None-Match`. Pass `IfNoneMatch="*"` to
  `complete_multipart_upload` and `put_object`, and
  `Config(s3={"payload_signing_enabled": True, "addressing_style": "path"})` to
  the client. A key that holds an object fails with `PreconditionFailed`.
- To drop an upload you started, abort it by its upload id.
- This host takes no read, list, copy or object delete. Read and delete with
  `wrangler r2 object get` and `wrangler r2 object delete`. List with
  `GET https://api.cloudflare.com/client/v4/accounts/{account_id}/r2/buckets/{bucket}/objects`.
- `ScroApprovalPending`: the person did not approve within 50 seconds. Run
  `scro approval wait` with the approval id, then send the request again.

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
- Tell the person to allow each vault egress IP, IPv4 and IPv6, under Client
  IP Address Filtering. The vault page shows them on the request
  (`keys.md`, "Have the person limit the key by IP address"). For
  `cloudflare-r2` the R2 token page has the same filter.
- Check a new token with the call your task needs, and an R2 key with an S3
  upload. A user token passes `/user/tokens/verify` even when its filter lacks
  the address scro calls from: that endpoint ignores the filter.
