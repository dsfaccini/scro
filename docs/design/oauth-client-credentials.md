# OAuth client-credentials exchange

**Status: design, for the product owner's review. Nothing built.**
Terms are in `../../GLOSSARY.md`; §8 proposes new ones. "Unverified" marks a
claim not checked; §9 lists them.

**In short:** a new injection scheme, `oauth_client`. The credential's secret
is an OAuth client's id and secret. The proxy process exchanges them at the
provider's token endpoint for an access token, keeps the token in memory until
it is due, and attaches it as `Bearer`. Neither the token nor the client secret
reaches the machine. It is `google_oauth` (C327) for a client-credentials
grant. The first preset is `tailscale-oauth`, so a Tailscale OAuth client
whose scopes and tags the person chose can sit in the vault in place of an API
access token with every permission of its user.

## 1. The problem

The `tailscale` preset (C212) takes an API access token, which "has full
permission to the Tailscale API" (https://tailscale.com/kb/1101/api). Its deny
rules narrow routes, never request bodies: `POST /api/v2/tailnet/-/keys`, open
on a credential whose deny rule the person dropped, mints a reusable key for
any tag the token's user owns.

Tailscale scopes API access through trust credentials. An OAuth client's id and
secret are exchanged at the token endpoint for an access token, and scopes such
as `policy_file` and `auth_keys` exist only on those tokens
(https://tailscale.com/docs/reference/trust-credentials):

- The endpoint is `https://api.tailscale.com/api/v2/oauth/token`, called with
  `client_id` and `client_secret` as form parameters (the curl example in
  https://tailscale.com/kb/1215/oauth-clients).
- "An API access token expires after one hour" (same page).
- "Requests to the OAuth token endpoint can include `scope` and `tags` request
  parameters", and "the OAuth client must have permission to grant the
  requested scopes and tags" (same page). So the proxy process can ask for a
  narrower token than the client allows.
- The answer is `{"access_token": "tskey-…", "token_type": "Bearer",
  "expires_in": 3600, "scope": "…"}` (same page).
- "You can use an OAuth secret directly" as `tailscale up --auth-key` for a
  client with `auth_keys` (same page). The client secret is a credential in its
  own right, not only an input to the exchange.

No scheme does this today. `proxy/internal/store/records.go` holds `bearer`,
`token`, `basic`, `header`, `sigv4` and `google_oauth`; only `google_oauth`
exchanges a stored secret, and only Google's roots at Google's token URI.

The box-lockdown smoke test needs `policy_file` (which also needs
`devices:posture_attributes` and `devices:core:read`), `auth_keys` for
`tag:agent`, and `devices:core` for its cleanup's device delete.

## 2. The precedent: `google_oauth`

`docs/design/google-cloud.md` §2 and C327 settled the shape:

- The secret is the root the provider issued; the proxy process opens it only
  to exchange it.
- The proxy process sends the grant itself, outside the allowlist and the
  gate, to a URL fixed in code, "never to one the file names, so a planted
  `token_uri` cannot carry the root to another host" (§2.1).
- One token per credential and credential stamp, fetched on first use and
  again five minutes before it expires, one exchange at a time, in memory
  only, dropped when the vault's window closes (`gcp.Exchanger`,
  `Proxy.DropGoogleTokens`, C338). A refused or failed exchange gives the
  request `502` and is not retried for 30 s (§2.2).
- The scrub takes the token and the root's secret members (§2.2).
- The machine holds a placeholder. For clients that refresh on their
  own, the proxy process answers the token endpoint with a placeholder token
  (§2.3, the token endpoint answer).

Everything below follows it, and names where it differs.

## 3. Proposal

### 3.1 The OAuth client

The credential's secret is JSON, at most 4 KiB:

```json
{"client_id": "k123…", "client_secret": "tskey-client-k123…"}
```

`credential.put` and each `credential.put_many` item open it and check: both
members present, non-empty printable strings, no other member. The secret
holds nothing else: the token URL and the narrowing live outside it (§3.2), so
the vault page can show them in the tap.

### 3.2 The credential record change

- **A new scheme value**, `oauth_client`, with no injection `name`. As with
  `sigv4` and `google_oauth`, a new value changes no record's canonical form.
- **The token URL comes from a table in code**, keyed by the injection host,
  as the Google host table fixes Google's: `api.tailscale.com` →
  `https://api.tailscale.com/api/v2/oauth/token`. An `oauth_client` injection
  on a host the table lacks is refused at `credential.put`. A new provider is
  a code change (Q1).
- **A new credential member, `oauth_request`**, the narrowing sent with each
  exchange: `{"scope": ["auth_keys", "policy_file"], "tags": ["tag:agent"]}`.
  Each list is sorted and unique; a scope matches `^[a-z_:]{1,64}$` and a tag
  `^tag:[a-z0-9-]{1,63}$` (Tailscale's tag rule, unverified). Empty or absent
  asks for the client's whole grant. It is absent from `state.json` when
  empty, so every record stored before keeps its record MAC; a new vector in
  `proxy/docs/testdata/vectors.json` pins one with it. `credential.set_rules`
  (C205) takes it too, so the person narrows a stored client with one tap; a
  wider request is named in red with the second confirmation, as a removed
  deny rule is (Q2).
- `docs/formats.md`, "Record MAC", lists `oauth_request` among the members
  that are absent when empty.

### 3.3 The exchange

- `POST` to the table's URL, `Content-Type:
  application/x-www-form-urlencoded`, body `grant_type=client_credentials`,
  `client_id`, `client_secret`, and `scope` and `tags`, each space-separated,
  when `oauth_request` names them. Whether Tailscale takes `grant_type` is
  unverified; its example sends only the id and secret.
- The answer must be `200` with a JSON object whose `token_type` is `Bearer`
  (any case), `access_token` a printable string of at most 4096 bytes and
  `expires_in` a positive integer, at most 64 KiB in all. Anything else is a
  failed exchange.
- `400` or `401` is a refused client: every request on the credential gets
  `502` with `scro: Tailscale refused the stored OAuth client`, and the person
  stores a new one. Any other failure gets `502` with `scro: could not get an
  access token`. Neither is retried for 30 s.
- Caching, the window, the 30 s back-off and the drop at the window's close
  are `gcp.Exchanger`'s. The build moves its cache into a package both
  schemes use, with a grant function per scheme: Google's JWT-bearer and
  refresh-token grants, and this client-credentials grant.
- The exchange never logs the request, the answer, the token or the client
  secret. Its audit trail is the agent request's own record.

### 3.4 Attaching and scrubbing

- `oauth_client` attaches `Authorization: Bearer {access token}` on its host,
  in place of whatever the agent sent, as `bearer` does.
- The scrub takes `Bearer {token}`, the token, and the client secret.
- A read-through fetch takes no `oauth_client` credential, as it takes no
  `google_oauth` one (`internal/fetch`), until a gate needs it.

### 3.5 The token endpoint

The preset denies `/api/v2/oauth/**`, as `tailscale` does: the agent never
exchanges anything itself, and the proxy process's own exchange is outside
the allowlist. So a client that holds a placeholder and calls the API with it
as a bearer token works, and a client that runs its own exchange gets the
deny rule's refusal.

A token endpoint answer, as Google's §2.3, would serve the second kind: the
proxy process answers a client-credentials grant whose `client_secret` is a
placeholder of the machine token with a placeholder access token. It is
left out of the first build (Q4).

### 3.6 The preset `tailscale-oauth`

| Member | Value |
|---|---|
| `Name`, `Title` | `tailscale-oauth`, "Tailscale OAuth client" |
| host | `api.tailscale.com` |
| allow | `* /api/v2/**` |
| deny | `/api/v2/oauth/**`; the rest is Q3 |
| inject | `oauth_client` |
| `Env` | `TS_API_KEY`, as `tailscale`, since a bearer client reads it |
| gate | none (Q5) |

Two credentials on `api.tailscale.com`, an access token and an OAuth client,
can sit on one machine token: the placeholder the request carries picks
one (C93).

### 3.7 The vault page and the CLI

- The credential form for `tailscale-oauth` takes the client id and the
  client secret in two fields, and the scopes and tags as lines. The tap
  shows the token URL from the table, the scopes and the tags; the seal
  covers only the JSON of §3.1.
- `scro add-key tailscale-oauth --for AGENT [--scope S]… [--tag T]…` reads
  the client id and the secret at hidden prompts and sends the scopes and
  tags in the offer, which the vault page shows.
- `scro doctor` already names `TS_API_KEY` when it holds a real token. It
  should also name `TS_OAUTH_CLIENT_SECRET` and a `tskey-client-` value in
  any variable (unverified: the names Tailscale's tools read).
- The key page is the trust credentials page of the admin console
  (`https://login.tailscale.com/admin/settings/trust-credentials`,
  unverified).

## 4. What stays out

- **Federated workload identities.** Tailscale also takes OIDC tokens in
  place of a client secret. That fits only once scro issues OIDC tokens
  Tailscale trusts.
- **`tailscale up --auth-key=<client secret>`.** tailscaled runs the exchange
  itself, off the proxy process. A box that joins the tailnet takes an auth
  key minted through the API instead (Q3).
- **Other providers.** Azure's client-credentials grant
  (`docs/design/azure-cli.md` §2) needs a tenant in the token URL and a scope
  per audience, on a token host that is not the API host. The table of §3.2
  takes a row per provider, so it fits later, with its own checks.

## 5. Security

- The client secret reaches only the table's token URL, over TLS verified
  against the system roots, from the proxy process. A planted URL cannot
  exist: none is stored.
- The access token and the client secret never cross the agent host or the
  fetch listener, and never enter a log.
- Narrowing is Tailscale's to enforce: a token asked for with `scope` and
  `tags` carries only those. A deny rule still holds on top of it.
- A client with `oauth_keys`, `api_access_tokens` or `all` mints credentials
  that work without scro. The vault page warns when the person stores a
  client whose request names one of those scopes, or names none (the whole
  grant).

## 6. Telemetry

`credentials_by_preset` counts `tailscale-oauth` from the preset list
(`docs/design/telemetry.md` §2). No new counter: a failed exchange already
shows as a refused request.

## 7. Build plan (estimate)

| Part | Where | Size, estimated |
|---|---|---|
| Scheme, `oauth_request`, checks, vector | `internal/store`, `internal/admin` | 200 lines with tests |
| Shared exchanger, client-credentials grant, token URL table | `internal/gcp` split into a shared package | 300 lines with tests |
| Attach, scrub, refusals | `internal/proxy` | 150 lines with tests |
| Preset, setup lines vector | `internal/presets` | 60 lines |
| Vault page form and tap | `internal/admin/assets` | 150 lines |
| `scro add-key tailscale-oauth`, doctor | `gate/apps/cli` | 150 lines with tests |
| Docs: formats, seam (none), ARCHITECTURE, GLOSSARY | | |

Proxy and vault page first; the CLI after. The upgrade restarts the proxy
process.

## 8. Glossary, proposed

| Term | Meaning |
|---|---|
| OAuth client | A credential whose secret is an OAuth client's id and secret, attached with `oauth_client`: the proxy process exchanges it for an access token and attaches the token. |
| client-credentials exchange | The proxy process's own `client_credentials` grant at the token URL of the OAuth client table, outside the allowlist and the gate. |
| OAuth client table | The proxy process's fixed map from an API host to its token URL. |

## 9. Questions for the product owner

- **Q1. Where the token URL lives.** (a) A table in code, keyed by the API
  host: no stored URL can carry the secret elsewhere, and each provider is a
  code change. (b) A `token_url` in the record, checked to name a host the
  credential already attaches on: any provider without a release, and a
  stored value to check. Recommended: (a), as Google's fixed URI.
- **Q2. Narrowing per credential.** Store `scope` and `tags` in the record,
  shown in the tap and changed with Edit rules, or always ask for the client's
  whole grant and narrow only in Tailscale's console? Recommended: the record,
  so one client can back credentials of different reach.
- **Q3. The preset's deny rules.** The smoke test needs three routes
  `tailscale` denies: `POST /tailnet/*/keys` (an auth key for `tag:agent`),
  `POST /tailnet/*/acl` (the policy file) and `DELETE /device/*`. Allow them in
  `tailscale-oauth` and let the client's scopes bound them, or keep
  `tailscale`'s rules and make each credential drop what it needs with Edit
  rules? An auth key reaches the machine and joins a device as the tag
  until it expires. `POST /tailnet/*/keys` also creates OAuth clients, which
  only a client with `oauth_keys` may do. Recommended: allow the three and
  rely on scopes, with the vault page's warning of §5.
- **Q4. The token endpoint answer.** Answer a client-credentials grant that
  carries a placeholder, so tools that run their own exchange work, or serve
  bearer clients only? Recommended: bearer clients only first; which tools
  need the answer is unverified.
- **Q5. A gate.** A client with `policy_file` rewrites who reaches the scro
  VM, with no tap. Store such a client before a Tailscale gate exists, as
  `tailscale` stores an access token today (C212), or wait for one?
  Recommended: no gate in the first build, and the policy file writes ask
  once a gate exists.

## 10. Unverified

- Whether Tailscale's token endpoint takes `grant_type=client_credentials`
  and client authentication in the form only, or HTTP basic too.
- Tailscale's tag pattern, and the names its tools read a client secret from.
- The admin console's trust credentials page address.
- Which tools run their own exchange through `HTTPS_PROXY` (Q4).
