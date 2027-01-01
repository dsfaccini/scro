# Proxy messages

`SKILL.md`, "Act on every proxy message", holds the rows for a locked vault and a
blocked machine. Every other proxy message has its row here.
An older proxy process says capability token where these rows say machine token.

| The message says | Do this |
|---|---|
| `exchange a new JWT`, in any message but `machine token missing, unknown or expired` | This machine signed in with a JWT, and its ephemeral token ended or its sign-in was refused. Follow only this row, even when another row's words match too: no wait, unlock or renewal brings the token back. Sign in again as this machine did before, such as by running its sign-in step, with a newly issued JWT. By hand: send `POST https://scro.agent/v1/oidc/exchange` through the proxy with the proxy password `oidc:JWT`, then put the answer's `agent_id` and `token` in `HTTPS_PROXY`. Never print the JWT or the token. Then send the same request again. While the vault is locked the exchange answers `vault_locked`: tell the person, and try again every 5 minutes with a newly issued JWT. When the message says the person locked the vault and a person is in this session, stop work through scro and tell them instead. When the message says to wait a minute or to try again shortly, wait a minute before you sign in again. When you cannot get a JWT, or the exchange refuses two newly issued ones in a row for a reason other than a lock or a restart, tell the person the message and stop signing in. |
| `machine token expired at …` | This machine's token expired at the time it names. Tell the person: they renew it on the vault page, and nothing changes here. This is not the vault lock: unlocking alone does not fix it. |
| `machine token expired or revoked` | This machine's token no longer works. Tell the person: they renew it on the vault page, and nothing changes here; a revoked one they replace with a new setup line (via `scro setup env --connect`, or `sudo scro setup forwarder --user NAME` when this machine uses the token forwarder). |
| `machine token missing, unknown or expired` | When this machine signed in with a JWT, as a CI job may, its token has ended: do what the `exchange a new JWT` row says and skip the rest of this row. Otherwise the proxy line names the wrong machine name, or its token is malformed, unknown or holds the wrong secret. Check the line first, and never print the token or forwarder secret: `p=${HTTPS_PROXY#*://}; echo "${p%%[:+]*}"; case ${p#*:} in scro_*) echo scro_;; scrofw_*) echo scrofw_;; esac` prints its username without a session label, then `scro_` or `scrofw_` when the password starts with one. When it prints `scrofw_`, the token forwarder holds the machine token: tell the person to run `sudo scro setup forwarder --user NAME` again with the setup line. Otherwise the username must be the machine name this machine was set up with and `scro_` must print; tell the person which is wrong, never the secret. When both are right, tell the person: they renew the token on the vault page, or replace a revoked one with a new setup line. |
| `machine token requires its enrolled machine key` | This machine token is bound to a hardware or forwarder machine key and cannot be used directly as a bearer token. Run commands through this machine's token forwarder (`http://…@localhost:…`), or tell the person to re-enroll with `sudo scro setup forwarder --enroll --user NAME --vault URL` (or `--proxy HOST:PORT --ca-sha256 SHA256` on `:8080`-only hosts). |
| `machine token not valid from this address` | This machine's token is bound to another address, often after the machine's address changed. Tell the person: on the vault page, the token's **Edit source CIDRs** binds it again at its next use. |
| `machine token waits for its first use` | The token binds to this machine at its first use, which needs the vault unlocked. Tell the person to unlock it. |
| `too many blind-tunnel CONNECT attempts` | Wait for the `Retry-After` delay (or a few seconds), then send the request again. Reuse connections when calling many URLs on one host; named credentialed hosts, `scro.agent`, and `pg.scro.agent` are unaffected. |
| `no credential allows … a deny rule matches` | The proxy does not send this route, such as a deploy key. When the message names what to use instead, use it; otherwise hand the step to the person, who can allow the route in Edit rules. |
| `no credential allows … no allow rule matches`, `no rule allows a WebSocket` | No vaulted token reaches this route. If a credential this machine uses should cover it, propose the rule with `scro key rules propose CREDENTIAL_ID --allow "METHODS host/path"` (add `--host HOST` to widen a custom credential to a new host) and give the person the link; otherwise tell the person what you need it for. |
| `several Railway credentials match` | Put the placeholder of the Railway token to use in the variable of its kind (`references/railway.md`): a project token's in `RAILWAY_TOKEN`, a workspace or account token's in `RAILWAY_API_TOKEN` with `RAILWAY_TOKEN` unset. scro finds a project token's placeholder only where the CLI sends `RAILWAY_TOKEN`. A command that sends no token, such as `railway add --database`, gets the Railway token named `RAILWAY_TOKEN`, else `RAILWAY_API_TOKEN`: when neither name is held, or a token holds the other kind's name, run `scro key names CREDENTIAL_ID --env RAILWAY_TOKEN` for a project token, or `--env RAILWAY_API_TOKEN` for a workspace or account token. |
| `several credentials match`, `no injection for this host`, `no gate process configured`, `credential unavailable`, `could not be attached` | The proxy is set up wrong. Tell the person the message. |
| `scro is updating to …` | Run `scro vault wait`, then resend. |
| `the proxy process is restarting` | Nothing went upstream. Run `scro vault wait`, then resend. A request that asked the person joins its approval. |
| `the gate process did not answer` | scro may be restarting. Run `scro vault wait`, which exits 0 once scro answers again; on exit 2, run it again. Then send the same request again; if it fails the same way again, tell the person. A request that asked the person joins its approval. |
| `changed while this request waited`, `the window closed while this request waited`, `the request body stopped arriving` | Send the same request again once; if it fails the same way again, tell the person. |
| `the upstream request failed` | GitHub did not answer. Retry once after a minute; if it fails again, tell the person. |
| `GitHub refused the vaulted token` | The vaulted fine-grained GitHub token lacks the permission the message names (or repository access). Do not retry. Tell the person which credential id and permission to add at the link the message names (`https://github.com/settings/personal-access-tokens`), and retry only once they confirm. |
| `request body over the proxy process's limit` | Send a smaller body, such as fewer files per request. |
| `holds as many request bodies as it may at once` | Other large requests, such as pushes, are in flight. Send the same request again in a minute. A push that fails with `RPC failed; HTTP 503` and no `scro:` line is the same: push again in a minute, and if it fails again, tell the person. |
| `query authentication`, `aws-chunked`, `takes no request Content-Encoding`, `takes no query string`, `does not declare`, `no single canonical form`, `reserves for access point aliases`, `take no Range` | The proxy cannot sign the AWS request in this form. Change the request as the message says, such as the AWS SDK setting it names, then send it again. |
| `AWS wire protocol` | The proxy does not support this AWS wire protocol, header, or path (such as Smithy RPC v2 CBOR, `smithy-protocol`, or `x-amz-target` off a JSON host). Resend using the service's standard protocol without CBOR headers: on `/` for query, EC2, and JSON hosts, or keeping the REST operation path for REST-JSON and REST-XML hosts (such as S3 and Bedrock). |
| `Accept header is not valid RFC 9110 media-range syntax`, `Content-Type header must be a single valid RFC 9110 media type` | The AWS request's `Accept` header is malformed (every entry must match `type/subtype` with optional valid parameters, without comments), or its `Content-Type` header off S3 is empty, malformed, or a comma-separated list. Fix the header syntax and send the request again. |
| `set AWS_ACCESS_KEY_ID to a unique placeholder` | Use the placeholder of an AWS credential allowed to make the request (`references/aws.md`). `scro key list` names the credential's placeholder variables. |
| `the response carried a new credential`, `the response was partial` | The proxy withheld an AWS answer it cannot check for a new credential. Do not retry. Hand the step to the person. |
| `takes only a scro placeholder as the bearer token` | The Google client sent a credential other than the placeholder. Run `scro setup gcloud`, then send the request again. |
| `not in scro's Google Cloud host table` | scro does not attach Google Cloud credentials to that `*.googleapis.com` host. Do not retry; hand the step to the person. |
| `does not name … Edit rules` | The vaulted credential does not include that host, location or Key Vault yet. Ask the person to add it on the vault page as the message says, then send the request again. |
| `answers only the refresh of a scro placeholder` | The Google client refreshed a credential other than the placeholder. Run `scro setup gcloud` for Google Cloud or `scro setup google-workspace` for Gmail, Drive and Calendar, then send the request again. |
| `takes only the placeholder of a Google Workspace credential` | Send the value of `GOOGLE_WORKSPACE_CLI_TOKEN` or `GOG_ACCESS_TOKEN` as the bearer token, not a `gcp` placeholder. When neither is set, run `scro key request google-workspace`. |
| `attaches only on /gmail/v1/` | scro covers Gmail, Drive v3 and Calendar v3 alone. Hand another Google API's step to the person. |
| `take no batch request` | Send each call of the batch on its own. |
| `older Google token URL` | Set the client's token URL to `https://oauth2.googleapis.com/token`. |
| `passes Drive API v3 only` | Send the request to `/drive/v3/`. |
| `a resumable Gmail upload` | Send the message with `uploadType=multipart`. |
| `upload a large Drive file with uploadType=resumable` | Upload the file to Drive in smaller chunks. In a message, link the file instead of attaching it. |
| `cannot read this message the way every recipient would` | Build the message again as the message says, such as with one `To` header that holds every address, then send it. |
| `this Azure host takes only a scro placeholder as the bearer token` | Run `scro setup azure`, then send the request again. |
| `Google refused the stored sign-in of credential` | Do not retry. Tell the person: they sign in again on their computer with the `scro key replace` command the message names. |
| `refreshes a Google credential that is not a scro placeholder` | A client on this machine uses a real Google credential. Run `scro doctor` and tell the person where the credential is, never its value. |
| `carries a credential or an upload session in its query` | Send the request without `access_token`, `key`, `oauth_token` or `upload_id` in its URL. The proxy attaches the credential. |
| `reads only REST on Google APIs` | Switch the client to its REST transport, then send the request again. |
| `take no request Content-Encoding` | Send the Google or Azure request body unencoded. |
| `no system parameter but $alt` | Send each system parameter by its plain name, once, such as `alt` or `userProject`. |
| `customer-supplied encryption key` | The proxy never forwards that key. Hand the step to the person. |
| `Google refused the stored Google root` | The stored Google credential no longer works. Do not retry. Tell the person: they rotate it in place with `scro key replace CREDENTIAL_ID --stdin < FILE` (or store a new one with `scro key add gcp`). |
| `could not get a Google access token` | Retry once after a minute; if it fails again, tell the person. |
| `does not fit this host` | The proxy is set up wrong. Tell the person the message. |
| `header the proxy process does not forward to Cloudflare` | Send the Cloudflare request without that header. When `cf` or Wrangler sent the header itself, tell the person the message and the command. |
| `takes a request Content-Encoding through the proxy process only on an R2 object upload` | Send the Cloudflare request body unencoded. |
| `an R2 S3 host takes only a credential` | Ask for the R2 key pair: `scro key request cloudflare-r2`. |
| `does not match the SHA-256 the request declares` | The file changed while it uploaded, or the digest is wrong. Send the part again with the SHA-256 of its bytes. |
| `goes to R2 only with a Content-Length and its SHA-256` | Upload in parts of at most 64 MiB, or set `payload_signing_enabled` (`references/cloudflare.md`). |
| `R2 access key header` | The proxy never forwards R2's S3 keys. Hand the step to the person. |
| `carries no WebSocket` | scro does not carry this WebSocket. Use the service's HTTP API, or hand the step to the person. |
| `not a WebSocket handshake` | Fix what the message names in your client, or use another WebSocket client. |
| `send the key in the` | Send the placeholder in the header the message names, not in the URL or a subprotocol. |
| `the provider's WebSocket answer` | Tell the person the message. |
| `WebSockets open` | Close a WebSocket you no longer need, then open this one again. |
| `already carries … WebSockets` | Close a WebSocket you no longer need, or wait a minute, then open this one again. |
| `asks for a client secret`, `asks for a call in`, `asks for a call with` | scro checks one field of this body. Change the request as the message says, then send it again. |
| `asks for a phone call over SIP`, `cannot tell from SIP` | scro places no phone call. When the task is a phone call, hand it to the person; send `transport.type` `"webrtc"` only for a browser call. |
| `rules changed … WebSocket opened`, `no byte either way`, `sent a WebSocket frame` | Open the WebSocket again when you need it. |
| `Polar may have done it` | Read what the message names. Send the request again only when Polar did not do it. |

A WebSocket through scro can close with a reason that starts with `scro:`.
Act on it by its row, here or in `SKILL.md`. When the reason says to open the WebSocket
again, do what it says first, then open it again. The messages you sent
before the close may have reached the provider. Python's sync `websockets`
client reaches an `https://` proxy only with
`proxy_ssl=ssl.create_default_context()`, and the SDK sync clients built on
it never do: use the asyncio client.

When a request fails with `407`, `Proxy Authentication Required` or
`CONNECT tunnel failed, response 407` and no `scro:` line, either the local
token forwarder or the proxy refused this machine's secret, and your client
did not print the reason. Run `scro whoami`: it prints the `scro:` message.
If it says `forwarder secret missing or unknown`, the local token forwarder
rejected the forwarder secret in `HTTPS_PROXY` (for example after
`--new-secret`): run the command again through `scro run -- <command>`. If it
still fails (including inside an attenuated forwarder session or sandbox), tell
the person to restart the agent, and if a restarted agent still gets this error,
tell the person to run `sudo scro setup forwarder --user NAME --new-secret`.
Otherwise act on that message's row, here or in `SKILL.md`.
When the request that failed was a JWT sign-in, check instead that its proxy
password is `oidc:` and a JWT: the step that gets the JWT may have printed none.

scro may be restarting if CONNECT returns 503 or the proxy gives no answer
(`Connection reset`, `Empty reply` or `EOF`).
If `HTTPS_PROXY` points at `http://…@localhost:…` and the connection to
`localhost` is refused or hangs, the local token forwarder may be down: tell
the person to check the forwarder service. Otherwise run `scro vault wait`, then send the
same request again. After any outage, run `scro approval list --pending` and
follow each approval's next step.

A Node request that fails with `ERR_PROXY_TUNNEL` to a private address was
sent to the proxy, which refuses private addresses. Add that address to
`NO_PROXY` for that one command: `NO_PROXY="$NO_PROXY,10.1.2.3" node app.js`.
