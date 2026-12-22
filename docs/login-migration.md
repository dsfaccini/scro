# Migrating logins: design

Status: design for the product owner, backlog item 5 (`docs/backlog.md`).
Claude Code's part is decided and built (§5, "Decided for Claude Code"); the
rest is not. Facts were checked on 2026-11-25 against the sources linked in
§3, and Claude Code's again on 2026-12-10. §7 lists what is unverified.

## 1. The problem

`scro import` moves two credential sources into the vault, `.env` files and
`~/.aws` profiles, and lists gh's login as left behind (`proxy/docs/intake.md`
§2, C452). Agent CLIs
that sign in with a subscription keep an OAuth login on the machine
instead: Claude Code, OpenAI Codex and Grok Build. gcloud keeps user and
service account credentials in `~/.config/gcloud`. Any process on the
machine can read them, the agent among them.

An OAuth login is two tokens. The refresh token is long-lived and stays with
the client. The access token is short-lived and goes to the API as a bearer.
The client trades the refresh token at the provider's token endpoint for a new
access token, and often a new refresh token. Both come back in the response
body.

Every preset today attaches one fixed secret in a header. A login breaks that
in three places:

- The secret that matters, the refresh token, travels in a request body. The
  proxy process parses an agent's request body bound for a provider only to
  answer Google's token refresh, to make the mail preview or an MCP call's
  trimmed preview, and to read the fields checked by the lifetime cap, the SIP
  call check or the E2B sandbox-create check (GLOSSARY, "proxy process").
- The token endpoint answers with new credentials in its body. If that body
  reaches the agent, the agent holds a derived credential that works without
  the proxy process until it expires. On AWS the mint guard exists to stop
  exactly that (`proxy/docs/design/aws-proxy.md` §8). Today the proxy process
  only scrubs its own secret from an answer, or withholds a whole IAM, STS or
  SSM answer; it rewrites nothing else.
- When the refresh token rotates, the vault must store each new one. Today a
  stored credential changes only through `credential.put` or
  `credential.put_many`, each signed by a passkey assertion
  (`proxy/docs/formats.md`, "Actions and challenges"). The record MAC covers
  `ciphertext_sha256` (`formats.md`, "Record MAC"), and the in-memory state
  changes only at start-up and by admin writes (`proxy/docs/ARCHITECTURE.md`,
  "Vault"). A rotation would be the first vault write on a request path, with
  no assertion.

Proposed terms, to join `GLOSSARY.md` once the product owner picks an option:

- **login credential**: a credential whose secret is a refresh token or a
  service account key. The proxy process gets access tokens from it itself.
- **refresh write**: the proxy process sealing and storing a rotated refresh
  token, with no assertion.
- **refresh stand-in**: the proxy process answering a CLI's own refresh
  request itself, with placeholders, without forwarding it.

## 2. What exists today

- **API key presets**: `anthropic` (`x-api-key` on `api.anthropic.com`,
  `/v1/**`), `openai` (bearer on `api.openai.com`), `xai` (bearer on
  `api.x.ai` and `us.api.x.ai`) and `gemini` (`proxy/internal/presets/llm.go`,
  ARCHITECTURE "LLM presets"). Each takes an API key. `claude-code` (bearer
  on `api.anthropic.com`) takes the token `claude setup-token` makes (C558).
  `gcp` holds a Google root, which the proxy process exchanges for access
  tokens itself (C327). No other preset takes a login that refreshes. The LLM
  presets carry no gate (D144, C4).
- **Token endpoints**: `anthropic` denies `/v1/oauth/**` on `api.anthropic.com`
  (D145). Claude Code's token endpoint is on `platform.claude.com` (§3.1),
  which no preset names, so a Claude Code refresh goes through a blind tunnel
  today.
- **Placeholder pick**: when several credentials without a gate match a
  request, the proxy attaches the one whose placeholder the request carries
  where that credential's injection would put its secret (C93). So two presets
  on one host with different injections can share a token.
- **Intake rewrites**: the intake rewrites each sealed value in its file with
  a placeholder (`intake.md` §3). A login whose store the CLI does not edit,
  such as gh's, is a left-behind source with the step that clears it
  (C452). Left-behind sources are listed and never deleted (C54).
- **The AWS source is the profile model**: one entry per key, named
  `[profile] key`, plus a setting entry for the region (`intake.md` §2,
  `gate/apps/cli/src/intake/sources/aws.ts`).
- **PRODUCT.md conflicts with the mint guard**. `proxy/PRODUCT.md`, "CLIs":
  "`gcloud` comes after AWS. The refresh token in `~/.config/gcloud` moves to
  the proxy. An access token in `CLOUDSDK_AUTH_ACCESS_TOKEN` is an accepted
  leak until it expires." The mint guard, written later for AWS, takes the
  opposite rule: a session token never reaches the agent. §6 Q3 asks which
  rule holds.
- **Deferred**: rotation through provider OAuth (proxy D136,
  `proxy/docs/design/unattended.md`).

## 3. Facts per CLI

"Observed" means read on one Linux dev box running Claude Code 2.1.322, Codex
0.170.0, Grok Build 1.0.92 and Google Cloud SDK 592.0.0. Only file keys and
non-secret fields were read, never a token value.

### 3.1 Claude Code

| | |
|---|---|
| Subscription login | Pro, Max, Ultra, Team or Enterprise, through the browser ([authentication](https://code.claude.com/docs/en/authentication)). |
| Storage | Linux: `~/.claude/.credentials.json`, mode `0600`, or under `CLAUDE_CONFIG_DIR`. macOS: the Keychain, falling back to the same file when the Keychain refuses the write, as in an SSH session (same page). Observed: the file's `claudeAiOauth` holds `accessToken` (`sk-ant-oat01-…`), `refreshToken` (`sk-ant-ort01-…`), `expiresAt`, `refreshTokenExpiresAt` and `scopes`. The same file holds MCP server logins under `mcpOAuth`. |
| Scopes | Observed: `user:inference`, `user:profile`, `user:sessions:claude_code`, `user:mcp_servers`, `user:file_upload`, `user:plugins`. |
| Token endpoint | `platform.claude.com`: "OAuth token exchange, refresh, and revocation also go to this host for claude.ai accounts" ([network config](https://code.claude.com/docs/en/network-config)). Observed in the 2.1.322 binary: `TOKEN_URL` `https://platform.claude.com/v1/oauth/token`, client id `9d1c250a-e61b-44d9-88ed-5944d1962f5e`. |
| Refresh | Observed in the binary: a JSON `POST` of `grant_type` `refresh_token`, `refresh_token`, `client_id` and `scope`. It keeps the answer's `refresh_token` when there is one, else the old one. The client handles both cases, so whether the server rotates is unverified. "Using Claude Code doesn't extend the login": a login has a fixed end date (authentication page). |
| Bearer sent to | `api.anthropic.com`, under `/v1/**` and `/api/**` (observed paths include `/api/oauth/profile`, `/api/claude_cli_profile`, `/v1/code/sessions`, `/v1/mcp_servers`), and `mcp-proxy.anthropic.com` for claude.ai connectors (network config). Requests carry `anthropic-beta: oauth-2025-04-20` (binary constant). |
| Long-lived token | `claude setup-token` makes "a one-year OAuth token". It "does not save the token anywhere". Claude Code reads it from `CLAUDE_CODE_OAUTH_TOKEN`, and "It can only make model requests" (authentication page). It ranks above the `/login` login in the authentication order. |
| Proxy and CA | Honors `HTTPS_PROXY` and `NODE_EXTRA_CA_CERTS` (network config). Observed with 2.1.336: an `https://` proxy URL with the machine name and machine token as user and password works. |
| Through scro | Observed with 2.1.336, a dummy token per login and a fake `api.anthropic.com` (`TestAnthropicLogins` in `proxy/e2e/anthropic_test.go`, `SCRO_E2E_CLAUDE`): a `-p` run sends inference as `POST /v1/messages?beta=true`, and each login rides in one header only: the API key in `x-api-key`, a setup token or a browser login as `Authorization: Bearer`. With `ANTHROPIC_API_KEY` set beside a browser login, `-p` sends the key. It accepts a `CLAUDE_CODE_OAUTH_TOKEN` of any shape. It also calls `/api/**` routes, such as `/api/claude_cli/bootstrap` and `/api/event_logging/v2/batch`, and a browser login calls `/api/oauth/profile` and `/v1/mcp_servers`. With a vaulted key or setup token the proxy process refuses the `/api/**` calls, no allow rule matching, and the run still answers. With `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` unset it reached no host but `api.anthropic.com`. |

### 3.2 OpenAI Codex

Source read at `openai/codex@06f334aa`, mainly
[`codex-rs/login/src/auth/manager.rs`](https://github.com/openai/codex/blob/06f334aa4b053023c5b4199dde0ba9c004d64820/codex-rs/login/src/auth/manager.rs).

| | |
|---|---|
| Subscription login | "Sign in with ChatGPT for subscription access" ([auth](https://learn.chatgpt.com/docs/auth)). |
| Storage | `cli_auth_credentials_store`: `file` (the default, [`config/defaults.toml`](https://github.com/openai/codex/blob/06f334aa4b053023c5b4199dde0ba9c004d64820/codex-rs/config/defaults.toml)) stores `auth.json` under `CODEX_HOME`, default `~/.codex`. `keyring` uses the OS credential store, `auto` prefers it, and `ephemeral` keeps credentials in memory (auth page). Observed: `auth_mode` `chatgpt`, `OPENAI_API_KEY`, `tokens.{id_token, access_token, refresh_token, account_id, oauth_provenance}`, `last_refresh`. |
| Token endpoint | `https://auth.openai.com/oauth/token`, or `{issuer}/oauth/token` from `oauth_provenance`. Client id `app_EMoamEEZ73f0CkXaXp7hrann` (`manager.rs`, also observed). |
| Refresh | A JSON refresh grant (`request_chatgpt_token_refresh`). It runs when the access token's JWT `exp` is within 5 minutes. If the access token is not a JWT it can read, it runs when `last_refresh` is older than 8 days. It also runs on a 401 (`proactive_refresh_reason`, `UnauthorizedRecovery`). |
| Rotation | Refresh tokens are single use: the error `refresh_token_reused` reads "your refresh token was already used". Codex stores the new refresh token the answer carries (`manager.rs`). |
| Token shapes | `id_token` must parse as a JWT, or `auth.json` fails to load (`deserialize_id_token`, [`token_data.rs`](https://github.com/openai/codex/blob/06f334aa4b053023c5b4199dde0ba9c004d64820/codex-rs/login/src/token_data.rs)). Codex reads the plan and account id from it. |
| Bearer sent to | `https://chatgpt.com/backend-api/codex`, with a `ChatGPT-Account-ID` header ([`model-provider-info/src/lib.rs`](https://github.com/openai/codex/blob/06f334aa4b053023c5b4199dde0ba9c004d64820/codex-rs/model-provider-info/src/lib.rs)). It also sends Cloudflare cookies and a `__oailb` routing cookie there ([`chatgpt_cloudflare_cookies.rs`](https://github.com/openai/codex/blob/06f334aa4b053023c5b4199dde0ba9c004d64820/codex-rs/http-client/src/chatgpt_cloudflare_cookies.rs)). The built-in OpenAI provider sets `supports_websockets: true`. |
| Logout | `codex logout` revokes the refresh token at `auth.openai.com/oauth/revoke`, best effort ([`revoke.rs`](https://github.com/openai/codex/blob/06f334aa4b053023c5b4199dde0ba9c004d64820/codex-rs/login/src/auth/revoke.rs), `cli/src/login.rs` `logout_with_revoke`). |
| Long-lived token | Codex access tokens: in ChatGPT Enterprise workspaces an admin grants permission, and "permitted members can create Codex access tokens", taken by `codex login --with-access-token` or `CODEX_ACCESS_TOKEN` (auth page). None found for Plus or Pro. |
| API key | `codex login --with-api-key`: "Codex uses standard API pricing" (auth page). |
| Proxy and CA | `CODEX_CA_CERTIFICATE`, falling back to `SSL_CERT_FILE` (auth page). |

### 3.3 Grok Build

xAI ships a coding CLI named Grok Build. The command is `grok`, its source is
[`xai-org/grok-build`](https://github.com/xai-org/grok-build), and its docs
are at [docs.x.ai/build](https://docs.x.ai/build/overview). It signs in
through OAuth. Source read at `xai-org/grok-build@2bdd1d6a`.

| | |
|---|---|
| Login | `grok login`, default "SpaceXAI OAuth at `auth.x.ai`", or `--device-auth` ([`02-authentication.md`](https://github.com/xai-org/grok-build/blob/2bdd1d6a6369de0e8c68132ea4539e9abd9e14a8/crates/codegen/xai-grok-pager/docs/user-guide/02-authentication.md)). |
| Storage | `~/.grok/auth.json`, mode `0600`, under `GROK_HOME`. The docs name no keychain. Observed: one entry keyed `https://auth.x.ai::<client id>` with `key` (the access token), `refresh_token`, `expires_at`, `auth_mode` `oidc`, `principal_type`, `principal_id`. The access token was observed to last 6 h, from `create_time` to `expires_at`. |
| Token endpoint | `https://auth.x.ai/oauth2/token`, from [the discovery document](https://auth.x.ai/.well-known/openid-configuration), which also names a revocation endpoint. |
| Refresh | A form `POST` of `grant_type` `refresh_token`, `refresh_token`, `client_id`, plus `principal_type` and `principal_id` (`refresh_tokens_once` in [`oidc/protocol.rs`](https://github.com/xai-org/grok-build/blob/2bdd1d6a6369de0e8c68132ea4539e9abd9e14a8/crates/codegen/xai-grok-login/src/oidc/protocol.rs)). |
| Rotation | Inferred, not documented: the client treats a refresh token as consumed. "A sibling may have rotated the refresh token, so disk can hold a fresher one than we tried" ([`refresh/oidc_refresher.rs`](https://github.com/xai-org/grok-build/blob/2bdd1d6a6369de0e8c68132ea4539e9abd9e14a8/crates/codegen/xai-grok-login/src/refresh/oidc_refresher.rs)). |
| Bearer sent to | `cli-chat-proxy.grok.com`, with `X-XAI-Token-Auth: xai-grok-cli`, which "the cli-chat-proxy auth middleware" requires ([`agent/proxy_headers.rs`](https://github.com/xai-org/grok-build/blob/2bdd1d6a6369de0e8c68132ea4539e9abd9e14a8/crates/codegen/xai-grok-shell/src/agent/proxy_headers.rs)). `code.grok.com` serves "Remote session sync, sharing, WebSocket relay" ([enterprise](https://docs.x.ai/build/enterprise)). |
| Hook | `auth_provider_command` or `GROK_AUTH_PROVIDER_COMMAND` runs a binary whose stdout is the token, bare or as `{"access_token", "refresh_token", "expires_in"}`. In this mode "Grok refreshes by re-running your binary, not with an OAuth refresh grant" (authentication doc). |
| API key | `XAI_API_KEY` goes to `api.x.ai`, the "direct API-key path" (enterprise page). A stored session takes precedence over it (authentication doc). |
| Proxy and CA | "The CLI honors standard proxy environment variables" and loads roots "from the OS trust store" (enterprise page). |

### 3.4 gcloud

| | |
|---|---|
| Storage | `~/.config/gcloud`, or `CLOUDSDK_CONFIG` ([authorizing](https://docs.cloud.google.com/sdk/docs/authorizing)). Observed in SDK 592.0.0: `credentials.db`, a SQLite table `credentials(account_id TEXT PRIMARY KEY, value BLOB)` with one credential per account, user or service account (`googlecloudsdk/core/credentials/creds.py`). Also `access_tokens.db` (cached access tokens), `configurations/config_<name>` with `[core] account` and `project`, `active_config`, and `legacy_credentials/<account>/` (`googlecloudsdk/core/config.py`). |
| ADC | `gcloud auth application-default login` writes `$HOME/.config/gcloud/application_default_credentials.json`. `GOOGLE_APPLICATION_CREDENTIALS` comes first in the search order ([ADC](https://docs.cloud.google.com/docs/authentication/application-default-credentials)). |
| Refresh | `POST https://oauth2.googleapis.com/token`, `grant_type=refresh_token`. The answer carries no new refresh token. "Refresh tokens are valid until the user revokes access or the refresh token expires", and too many refresh tokens per client and user make "older refresh tokens … stop working" ([native app OAuth](https://developers.google.com/identity/protocols/oauth2/native-app)). User access tokens last one hour by default (authorizing page). gcloud's own client id and secret ship in the SDK (`auth/client_id`, `auth/client_secret` in `googlecloudsdk/core/properties/sections/auth.py`). |
| Service account | A JWT signed with the key, `grant_type` `urn:ietf:params:oauth:grant-type:jwt-bearer`, at the same endpoint. No refresh token: "your application generates another JWT, signs it, and requests another access token" ([service account OAuth](https://developers.google.com/identity/protocols/oauth2/service-account)). "Service account keys don't expire unless revoked manually", and Google says to use them only "if your workload runs in an isolated external environment" (authorizing page). |
| Hooks | `CLOUDSDK_AUTH_ACCESS_TOKEN` makes gcloud send that token (`googlecloudsdk/core/credentials/store.py`). `auth/access_token_file` does the same from a file, and the active account's "credentials … will be ignored". `auth/disable_credentials` sends none, "useful when behind a proxy that adds authentication to requests". `auth/token_host` moves gcloud's token endpoint (`properties/sections/auth.py`). |
| Client libraries | google-auth's `Credentials.from_authorized_user_info` sets `token_uri=_GOOGLE_OAUTH2_TOKEN_ENDPOINT,  # always overrides`, so an ADC user login always refreshes at `oauth2.googleapis.com` ([`google/oauth2/credentials.py`](https://github.com/googleapis/google-auth-library-python/blob/2ea24b03436765fa3cf279ce148482ff6332136b/google/oauth2/credentials.py)). |
| Bearer sent to | One host per Google API, such as `compute.googleapis.com` or `storage.googleapis.com`. A user login carries the `cloud-platform` scope (unverified on this box). |

### 3.5 Provider terms

- **Anthropic** ([legal and compliance](https://code.claude.com/docs/en/legal-and-compliance)):
  "Anthropic does not permit third-party developers to offer Claude.ai login
  into their own applications, or to route requests through Free, Pro, Max,
  or Ultra plan credentials on behalf of their users. Moreover, developers may
  not collect, store, or intermediate Claude.ai credentials or session tokens
  — sign-in to a Claude account must complete through Anthropic's own flow."
  Also: "Nor does it prevent an end user from signing in to the unmodified
  Claude Code binary with their own Claude subscription". Anthropic's own
  GitHub Action tells users to store `CLAUDE_CODE_OAUTH_TOKEN` from
  `claude setup-token` as a repository secret
  ([`claude-code-action` `docs/setup.md`](https://github.com/anthropics/claude-code-action/blob/4411a9e9b0283becf4b924f7bce360fd7756c78c/docs/setup.md)).
- **OpenAI** ([Terms of Use](https://openai.com/policies/row-terms-of-use/),
  effective 2026-01-01): "You may not share your account credentials or make
  your account available to anyone else". No rule about proxies was found on
  that page. Codex's auth page documents copying `auth.json` to a headless
  machine, and says to "Treat `~/.codex/auth.json` like a password".
- **xAI**: [x.ai/legal/terms-of-service](https://x.ai/legal/terms-of-service)
  refused the fetch (403). A search result quotes the same sentence as
  OpenAI's. Unverified.
- **Google**: not checked for a proxy rule.

## 4. Options

Each option says what reaches the machine, what it costs to build, and
what it costs the person to set up.

**A. Leave subscription logins outside scro, and say so.** The docs say an
agent CLI's subscription login stays on the machine. `scro import` lists
each login store as a left-behind source: Claude's `.credentials.json` or
Keychain item, Codex's `auth.json`, Grok's `auth.json`, and gcloud's
`credentials.db` and ADC file.

- Exposes: the refresh token on disk, which the agent can read. Claude's
  interactive login reaches claude.ai connectors and remote sessions, not only
  inference (§3.1 scopes).
- Build: docs, plus four left-behind paths in the CLI.
- Setup: none.

**B. API keys through today's presets.**

- Claude Code with `ANTHROPIC_API_KEY` uses `anthropic`.
- Codex with `codex login --with-api-key` uses `openai`.
- Grok with `XAI_API_KEY` uses `xai`.
- gcloud has no API key path.

- Exposes: nothing new.
- Build: none. A run per CLI through the proxy process must confirm each one
  works: Codex's WebSocket transport, which the `openai` preset carries on
  `/v1/responses` (`proxy/docs/design/websocket.md` §9), and Claude Code's
  `/api/**` calls with a key.
- Setup: an API key per provider, billed per token instead of from the
  subscription.

**C. Long-lived subscription tokens as plain credentials.** The proxy holds a
long-lived subscription token like an API key, and nothing refreshes.

- Claude Code: `claude setup-token`. A new gateless preset, `claude-code`
  (name open), injects `bearer` on `api.anthropic.com`. It allows the model
  routes Claude Code calls with that token, at least `/v1/messages`, and
  denies as `anthropic` does, plus `/api/oauth/**`. Its placeholder name is
  `CLAUDE_CODE_OAUTH_TOKEN`, and its placeholder is shaped like the token,
  `sk-ant-oat01-scro-…`. It shares the host with `anthropic`, and C93 picks by
  placeholder: `Authorization` for this one, `x-api-key` for `anthropic`.
- Codex (Enterprise only): a preset injecting `bearer` on `chatgpt.com`,
  `/backend-api/codex/**`, with `chatgpt-account-id` added to the provider
  headers.
- Grok: no such token found.

- Exposes: nothing derived. The token is the credential, a one-year bearer in
  the vault.
- Build: a preset each, and the `.env` import's mapping for the new names.
- Setup: run `claude setup-token` on a machine no agent uses, paste the token
  into the vault page's credential form, and renew it yearly.

**D. Proxy-side refresh: the proxy follows the login.**

- The vault holds a login credential. Its preset fixes the token endpoint and
  the grant's form, so no stored value can send the refresh token to another
  host. The sealed secret carries what varies per login: the refresh token,
  plus gcloud's client id and secret, or Grok's principal type and id.
- On a request that picks this credential, a new injection attaches an access
  token the proxy process holds in memory. The proxy gets a new one when it
  has none, or when the one it holds ends within 5 minutes, with one refresh
  in flight per credential.
- A service account key gets the same treatment: the proxy signs the JWT
  itself.
- The access token never touches disk. It is dropped with the vault key at
  lock. The scrub covers both tokens. A dead login (`invalid_grant`) gets a
  refusal telling the person to sign in again and store the new login.
- The machine holds a placeholder that the CLI picks up through its own
  hook, so the CLI never refreshes:
  - Grok: `GROK_AUTH_PROVIDER_COMMAND` names a `scro` subcommand that prints
    the placeholder as `{"access_token": …, "expires_in": …}`.
  - gcloud: `CLOUDSDK_AUTH_ACCESS_TOKEN` as a placeholder name.

- Exposes: nothing derived.
- Build: the injection, a refresh client per preset, the in-memory cache and
  the refusal. A preset whose refresh tokens rotate also needs the refresh
  write (§4.1).
- Setup: store the login, and use one setup line.

**E. Refresh stand-in, with D.** Some CLIs refresh on their own anyway: Codex
after 8 days or on a 401, and client libraries reading an ADC file. For them
the proxy process answers the CLI's own refresh itself.

- A `POST` whose body's `refresh_token` is a login credential's placeholder
  gets an answer from the proxy process, never forwarded. The answer gives the
  placeholder as `access_token` and `refresh_token`, `token_type` `Bearer`,
  and the remaining life of the access token the proxy holds. Codex also gets
  the `id_token` of the last refresh.
- Where the CLI lets its token URL be set, the stand-in lives on the agent
  host, like the intake routes. Codex has `CODEX_REFRESH_TOKEN_URL_OVERRIDE`,
  which is undocumented. Elsewhere it lives on the provider's token host,
  which becomes a credentialed host: for ADC, `oauth2.googleapis.com/token`.
  Any other request there, such as a new sign-in on the machine, matches
  no allow rule and gets `403`.

- Exposes: nothing derived.
- Build: option E parses one request body for one member on its token route,
  answers locally on that host, and needs one answer shape per CLI. Today only
  Google's token refresh, the mail preview, an MCP call's trimmed preview, the
  lifetime cap, the SIP call check, and the E2B
  sandbox-create check (checking `iam`, `network.rules`, and
  `network.egressProxy` across both versioned sandbox-create routes) parse a
  request body on a provider host.
- Setup: none beyond D.

**F. Response rewrite: the proxy wraps the login.** The CLI refreshes through
the proxy with a placeholder refresh token. The proxy puts the real token into
the body, forwards the request, and replaces the tokens in the answer with
placeholders.

- Exposes: nothing, if every field is caught. A missed field, or an error body
  that echoes a token, reaches the agent.
- Build: everything E costs, plus a request body injection, parsing and
  rewriting the provider's answer, and a refresh write on the agent's
  schedule.
- Setup: as E. E does the same job without forwarding, so F is not
  recommended.

**G. Access tokens on the machine.** As D, but the hooks get a real
access token: `scro` prints one for `GROK_AUTH_PROVIDER_COMMAND`, or writes
one to gcloud's `auth/access_token_file`.

- Exposes: a derived credential that works from anywhere, without the proxy,
  until it expires: 1 h for a Google user token, 6 h observed for Grok,
  unverified for Claude and Codex.
- Build: the refresh client, plus an agent host route that hands out an
  access token.
- Setup: as D. It contradicts the mint guard, and matches `PRODUCT.md`'s
  gcloud line.

### 4.1 Rotation and the refresh write

Which logins rotate:

- Codex: yes.
- Grok: probably, judging by the client's code.
- Claude: unverified. C avoids the question.
- Google user logins: no.
- Service accounts: they hold no refresh token.

So D needs no vault write for gcloud. Grok and Codex need either the refresh
write or memory only.

- **Refresh write.** On a rotation the proxy process does the following:
  1. Seals the new refresh token under the vault key.
  2. Recomputes the record MAC and the state MAC.
  3. Adds one to `state_seq` and writes `state.json`.
  4. Appends a `credential.refresh` record to the vault audit log, naming the
     credential id and the old and new credential stamps. The record carries
     no passkey id, as the local lock's `vault.lock` record does (ARCHITECTURE
     "Vault").

  The write changes only the sealed secret: allowlist, injection, gate,
  placeholder and `env` stay as signed. So it is not an access change.
  `audit verify` must accept it without an assertion, but only for a
  credential from a login preset, and only when nothing but
  `ciphertext_sha256` changed.

  A refresh write happens only while the vault is unlocked, since it needs the
  vault key. The proxy process refreshes on its own schedule, so writes are
  bounded by the access token's life, not by how many requests the agent
  makes. A failed write must not drop the new token: an error lock would lose
  the login at once. What to do instead is left for the build.

  This amends `proxy/PRODUCT.md` "Access changes" ("Changing … a stored
  credential … requires a fresh passkey assertion") and the ARCHITECTURE
  "Vault" line on admin writes.
- **Memory only.** The proxy keeps each rotated refresh token in memory, and
  the vault keeps the first. The first rotation makes the stored token stale,
  so every lock or restart loses the login: at least every 12 h with the
  default `SCRO_PROXY_MAX_WINDOW`. That is not usable.
- **Rollback.** An older `state.json` is consistent under the vault key
  (ARCHITECTURE "Vault"). Restoring one restores a used refresh token, which a
  provider with reuse detection may answer by revoking the login. The vault
  page's `state_seq` warning still applies.
- **Credential stamp.** A refresh changes the credential stamp. No gateless
  credential's gate reads stamps.

### 4.2 Gate or gateless

- **Claude Code, Codex and Grok: gateless**, as the LLM presets are (D144).
  Inference has no action worth asking about per call. The control is allow
  rules narrowed to the inference routes, because the same token reaches
  account routes too:
  - Claude: `/api/oauth/claude_cli/create_api_key` mints an API key, and
    `/v1/code/sessions`, `/v1/mcp_servers` and `mcp-proxy.anthropic.com`
    reach remote sessions and connectors.
  - Codex: allow only `/backend-api/codex/**`, since `chatgpt.com/backend-api/`
    is the whole ChatGPT backend.
  - Grok: allow `cli-chat-proxy.grok.com` only, not `code.grok.com`.
- **gcloud: a user login needs a gate to be safe.** It reaches everything the
  account may do in every project. Gateless, the deny rules would be the only
  control, which was AWS's situation before the AWS gate. Without a GCP gate,
  take only a service account whose IAM roles are the control, as the IAM
  policy on the stored AWS key is the backstop (`aws-proxy.md` §6).
  - Deny rules cover the routes that mint a credential or grant access:
    `iamcredentials.googleapis.com`, `sts.googleapis.com`,
    `oauth2.googleapis.com` (except the stand-in), service account key create
    and upload on `iam.googleapis.com`, key strings on
    `apikeys.googleapis.com`, HMAC key create on `storage.googleapis.com`, and
    every `setIamPolicy`. The list must be checked against each API reference
    at build. A literal segment also matches its `:verb` form (D31, D146).
  - Hosts: the allowlist has no wildcard hosts (ARCHITECTURE "LLM presets"),
    so the preset lists one host per service the person picks, as the preset
    `aws` fills regions.

### 4.3 What `scro import` reads and rewrites

**The rule.** `scro import` rewrites a static key in a CLI's file, as it does
`~/.npmrc` (`intake.md` §2). It never rewrites a login, for four reasons:

- The format belongs to the CLI and changes with its version. Codex refuses
  an `auth.json` whose `id_token` is not a JWT. Grok keys entries by
  `issuer::client id`. Claude's file also holds MCP logins.
- Claude Code on macOS, and Codex with `keyring` or `auto`, keep the login in
  the OS credential store.
- A running CLI holds the tokens in memory and writes its file back at the
  next refresh.
- A placeholder where the CLI expects a real refresh token makes its next
  refresh fail. The person then signs in again, and a real login is back on
  disk.

Instead, the CLI takes the placeholder through its own hook, as a setup line
or config line, and the person removes the login. The one exception, if Q5
says yes, is Codex's ChatGPT login: it has no CLI hook, so E needs `auth.json`
to hold placeholders.

**Do not run the CLI's logout** once the vault holds that same login:

- `codex logout` revokes the refresh token (§3.2).
- `gcloud auth revoke` and `grok logout` may revoke too (unverified).
- Claude's `/logout` "removes and revokes" a keyless Console sign-in
  (authentication page). With C the vault holds a separate setup token, so
  `/logout` of the interactive login is the right step (unverified that it
  leaves the setup token valid).

The steps tell the person to delete the file instead.

Per CLI:

- **Claude Code**
  - Reads: `$CLAUDE_CONFIG_DIR/.credentials.json` or
    `~/.claude/.credentials.json`, `claudeAiOauth`. On macOS, the Keychain
    item.
  - Seals: nothing. `CLAUDE_CODE_OAUTH_TOKEN` in a `.env` file maps to C's
    preset like any key name.
  - Rewrites: nothing.
  - Steps: run `claude setup-token` where no agent runs, store the token,
    load the setup line, then `/logout` on the machine.
- **Codex**
  - Reads: `$CODEX_HOME/auth.json`.
  - Seals: `OPENAI_API_KEY` when set, as an `openai` credential. With Q2 and
    Q5 yes, also `tokens.refresh_token` as a login credential.
  - Rewrites: the API key's value, as `.npmrc`. With Q5 yes,
    `access_token` and `refresh_token` to the placeholder, keeping `id_token`,
    with Codex stopped.
  - Steps: otherwise the ChatGPT login is a left-behind source.
- **Grok**
  - Reads: `$GROK_HOME/auth.json`, each `oidc` entry.
  - Seals: with Q2 yes, `refresh_token` together with `principal_type` and
    `principal_id`.
  - Rewrites: nothing.
  - Steps: delete `auth.json`, and load the `GROK_AUTH_PROVIDER_COMMAND`
    setup line.
- **gcloud**: §4.4.

### 4.4 gcloud's profile picker

Like the AWS source:

- **Reads** `$CLOUDSDK_CONFIG`, default `~/.config/gcloud`: every
  `configurations/config_<name>` with its `account` and `project`, the row of
  `credentials.db` for that account, `application_default_credentials.json`,
  and the file `GOOGLE_APPLICATION_CREDENTIALS` names. The CLI is one Bun
  binary (gate D221), and Bun's `bun:sqlite` could read the database
  (unverified in the compiled CLI).
- **Entries**: one per configuration, named by it:
  - `[name] refresh_token` for a user login.
  - `[name] service_account_key` for a service account. The whole key JSON is
    one secret and fits the 8 KiB value bound.
  - `[adc] …` for the ADC file.
  - `[name] project` and `[name] account` as setting entries. These are local
    settings, never sealed, that prefill the credential form, as a profile's
    `region` prefills AWS regions (C62).
- **Skipped and listed**: impersonation (`auth/impersonate_service_account`),
  external accounts (workforce or workload identity federation), and a
  configuration with no row.
- **The page** lists each entry with its account and project, and the person
  ticks which to seal, as with AWS profiles. Unless Q4 says otherwise, a user
  login is listed and not sealed.
- **Rewrites** nothing in `credentials.db`, which holds every account. The
  setup line is `CLOUDSDK_AUTH_ACCESS_TOKEN=<placeholder>`. The steps name the
  files that hold the login, since no gcloud command forgets a login without
  revoking it (unverified).
- **ADC client libraries** have no hook for a placeholder (§3.4). They need E
  on `oauth2.googleapis.com`, or the ADC file stays a left-behind source.

## 5. Recommendation

The order:

**Decided for Claude Code** (product owner, 2026-12-10; C556,
C557, C558). scro gates nothing on Anthropic; its value there
is custody. The API key goes in the vault under `anthropic` (B), the setup
token under `claude-code` (C), and the browser login stays on the
machine, passed through untouched, until D can hold it. Two proxy changes
make the third work: a host no gate or ask rule covers is terminated only
for a token that may use a credential naming it, and a request that carries
an own login on such a host goes upstream untouched, while the vault is
locked too. The guide still tells the reader to give an agent on the browser
login no credential naming `api.anthropic.com`, so the proxy process cannot
read the login or the prompts. So Q1 is answered yes for self-hosted scro.

The order this section proposed; step 2 is now built, and step 1 holds for the other CLIs:

1. **A and B now.** The agent docs (`gate/docs/getting-started.md`, the
   `scro` skill) say subscription logins stay outside scro and API keys are
   the supported route. `scro import` lists the four login stores as
   left-behind sources. Each CLI gets a run through the proxy process on its
   API key.
2. **C for Claude Code**, once Q1 is yes: one preset, nothing else.
3. **D for gcloud with a service account key**, then user logins if Q4
   allows. Google's tokens do not rotate, so the refresh client, the minted
   injection and the profile picker get built and proven with no refresh
   write.
4. **The refresh write**, once Q2 is yes. Then D for Grok through
   `GROK_AUTH_PROVIDER_COMMAND`, then D with E for Codex's ChatGPT login (Q5)
   and for ADC.

Never F. G only if Q3 keeps `PRODUCT.md`'s gcloud line.

Why this order: each step adds one mechanism, and the risk grows with each
step.

- Step 1 changes nothing in the proxy process.
- Step 2 is a preset. It removes the refresh problem for the CLI that
  matters most here, because `claude setup-token` never refreshes.
- Step 3 adds minted access tokens without touching the rule that a
  credential changes only by assertion.
- Step 4 breaks two stated rules: no vault write without an assertion, and no
  request body parse on a provider host. So it comes last, and only on the
  product owner's word.

## 6. Questions for the product owner

1. **May scro hold a Claude subscription token (`claude setup-token`), given
   Anthropic's line that developers "may not collect, store, or intermediate
   Claude.ai credentials"?** Step 2 applies to self-hosted scro. No: Claude Code goes through scro on an API
   key only, and the docs say so.
2. **May the proxy process store a rotated refresh token with no assertion
   (the refresh write, §4.1)?** Yes: Grok and Codex logins can be built, with a
   decision in `decisions/` amending `PRODUCT.md` "Access changes".
   No: rotating logins stay
   outside scro.
3. **Does a derived access token on the machine stay acceptable
   anywhere (`PRODUCT.md`'s gcloud line), or never (the mint guard's rule)?**
   Acceptable: G is a cheaper path for gcloud and Grok. Never: a decision in
   `decisions/` supersedes the `PRODUCT.md` line.
4. **gcloud: service account keys only, or user logins too, without a GCP
   gate?** Keys only: the picker lists user logins as left-behind. Users too:
   deny rules become the only control over the whole account, and a GCP gate
   joins the backlog.
5. **May `scro import` write placeholders into Codex's own `auth.json` (§4.3
   exception)?** Yes: Codex's ChatGPT login can move, with E. No: Codex uses an
   API key, or an Enterprise access token through C.
6. **Which CLIs matter first, and is Codex's Enterprise access token in
   scope?** This reorders steps 2 to 4 and decides whether C gets a Codex
   preset.

## 7. Unverified points

- Claude Code:
  - Whether Anthropic rotates refresh tokens, and how long its access tokens
    last.
  - Whether Anthropic answers a setup token on `/v1/messages` without the
    headers the proxy process drops on a vaulted credential's request. 2.1.336
    sends `x-app`, `x-client-request-id`, `x-claude-1p-request-class`,
    `anthropic-dangerous-direct-browser-access` and the `x-stainless-*` and
    `x-claude-code-*` headers there. Only a real token can show it; a fake
    upstream cannot. An own login keeps them.
  - The macOS Keychain item's name.
  - Whether `/logout` of the interactive login leaves a setup token valid.
  - Whether `setup-token` runs with stdout not a TTY, which `scro import`
    would need to carry its output.
- Codex:
  - Whether it falls back from WebSocket to HTTP through the proxy process.
  - Whether chatgpt.com works without the cookies the proxy process drops.
  - How long its access token lasts.
  - Whether OpenAI accepts the `id_token` as a bearer anywhere.
  - Whether a stand-in answer must carry an `id_token`.
  - Whether the app-server's externally managed tokens
    (`AuthMode::ChatgptAuthTokens`) serve the CLI.
  - `CODEX_REFRESH_TOKEN_URL_OVERRIDE` is undocumented and may change.
- Grok:
  - Refresh rotation, inferred from client code only.
  - Whether the provider command's token must be a JWT.
  - Whether `SSL_CERT_FILE` reaches its trust store.
  - Whether `grok logout` revokes.
  - Hosts beyond `cli-chat-proxy.grok.com` that carry the session token.
- gcloud:
  - Whether `gcloud auth revoke` revokes server-side.
  - Whether there is a command that forgets a login without revoking it.
  - Session-control reauth for Workspace accounts, which would make the
    proxy's refresh fail.
  - The user login's scopes on a real account.
  - `bun:sqlite` in the compiled CLI.
- Terms: xAI's text (the fetch was refused), and Google's for proxies.
