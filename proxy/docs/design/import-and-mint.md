# Import and mint, second pass

Status: designed 2026-11-05 after the first real-key run through the canary
proxy process (`~/canary/cram-proxy`); the choices marked "David" are his.
Built: step 1, the proxy process (C93–C99); step 2, the vault page's section
5, section 6's machine name and source CIDRs, shift-click from section 3,
section 2's gateway region and suffix pairing, and section 7's `_ACCOUNT_ID`
and `CLOUDFLARE_API_KEY` (C101–C105); step 3, the vault page on step 1
(C106–C112), which narrows section 1's placeholder rule to the set the page
prints in a shell line (C106).
Builds on `credential-sets.md` (D134–D168), which this amends where it says
so.

## Summary

The first real-key run stored a pydantic-ai `.env` and minted a token. It
found these gaps:

1. Two keys for one provider cannot share a token: both match the same
   requests, and D15 refuses a request that two credentials match. The import
   therefore makes the person drop one.
2. Some keys belong to one route only: a Z.ai coding-plan key works on the
   coding endpoints, a Pydantic AI Gateway key on its own region's host. The
   import cannot tell them apart.
3. A `.env` import stores a flat list of credentials, and every list on the
   vault page is flat: mint, a token's credential editor, the credentials
   screen, the import review.
4. A token's machine name and source CIDRs are fixed at mint.
5. The setup lines are a block to paste into a shell profile, not a command.
6. The mint form refuses a machine name with no hint of a valid one, offers no
   source CIDR choices, and prints port 8080 whatever the proxy listens on.
7. Common keys have no preset, and `CLOUDFLARE_ACCOUNT_ID` is taken for a
   secret.

## 1. Placeholders that pick a credential

David chose this over one credential per token.

- Each credential gets its own **placeholder**, stored in its record
  (`placeholder`, omitted when empty so older records keep their record MAC)
  and signed with it at `credential.put` and `credential.put_many`.
- The page proposes `{preset placeholder}-{credential id}`: `scro-openai`,
  `scro-zai-coding-plan`, `hf_scro-huggingface`. The preset part keeps the
  prefixes SDKs check (D163).
- The proxy process refuses a placeholder that another credential already
  holds, and any value outside 1–128 of `A-Za-z0-9_.-` or without `scro`
  (C106): `state.json` holds placeholders in plaintext, so a key pasted as
  one would land on disk.
- Setup lines print each credential's placeholder in place of `scro`.

The selection rule amends D15:

- One credential matches: it is used, whatever the request carries. That is
  today's behavior.
- Several of the token's credentials match, all without a gate, and the
  request carries exactly one of their placeholders: that credential is used.
- In every other case: `403` "several credentials match", as today.
- The placeholder is read where the credential's injection would put the
  secret on that host:
  - `bearer` and `token`: the `Authorization` value after its scheme word;
  - `basic`: the password;
  - `header`: the named header.
- The value is compared, never logged, and deleted by `Inject` as every
  client credential header is today.
- Credentials with a gate use D106's credential group unless the proxy already
  picked a credential by placeholder (see `proxy/docs/ARCHITECTURE.md`, "Match").

Security: the agent chooses only among credentials that its token already
holds and that all match the request, so it gains nothing. The choice is
explicit, so D15's "no hidden precedence" holds.

## 2. Route-bound keys

- **Z.ai.** Since 2026-10-16 a key's type sets its billing, not the endpoint:
  a standard key works on the coding endpoints at pay-as-you-go rates, and a
  Coding Plan key works on `/api/paas/v4`, where Z.ai's own Vision MCP sends
  it (https://docs.z.ai/devpack/notice/api-key-management.md;
  `@z_ai/mcp-server` 0.1.6 `loadEnvironmentConfig`). So the routes bind each
  key to the endpoints its tools use:
  - `zai` keeps `/api/paas/v4/**` and `/api/v1/**`.
  - `zai-coding-plan` takes `/api/coding/paas/v4/**`, `/api/anthropic/**`,
    `/api/mcp/**` (plan keys only, https://docs.z.ai/devpack/faq.md) and
    `/api/paas/v4/**`, for the Vision MCP.
  - The two overlap only on `/api/paas/v4`, where a token that holds both
    needs the request's placeholder (section 1).
  - The import maps `ZAI_CODING_PLAN_API_KEY` (Goose) and other
    `ZAI_CODING_PLAN_*` key names to `zai-coding-plan`.
  - Credentials already stored keep the rules they were signed with; the
    split applies to new puts.
  - Left out: the MCP servers' SSE form, which sends the key in the query
    (`/sse?Authorization=…`), and key management under `/api/biz/v1/`, which
    takes a console login rather than a key.
- **Pydantic AI Gateway, host from the key.** The import reads the region
  from the key itself, as pydantic-ai's `_infer_base_url` does
  (`providers/gateway.py`):
  - `pylf_v{n}_staging…_` → `gateway.pydantic.info`;
  - `pylf_v{n}_{region}_` → `gateway-{region}.pydantic.dev`.
  A host from `PYDANTIC_AI_GATEWAY_BASE_URL` (D168) still wins. The preset's
  placeholder becomes `pylf_v1_{region}_scro`, so pydantic-ai infers the same
  host from the placeholder. The plain `scro` makes pydantic-ai raise unless
  the base URL is set.
- **Pairing by suffix.** A key name `{name}_{SUFFIX}`, where `{name}` is a
  preset's key name, maps to that preset. Its host comes from
  `{host env}_{SUFFIX}` when the file sets it. Example:
  `PYDANTIC_AI_GATEWAY_API_KEY_STAGING` pairs with
  `PYDANTIC_AI_GATEWAY_BASE_URL_STAGING`.
- **Ids for a second key.** Two keys that map to one preset with different
  values are now stored as two credentials:
  - the preset's own key name keeps the preset id;
  - another name gets the id from its name, lowercased, with `_` turned into
    `-` and the key suffix (`_API_KEY`, `_KEY`, `_TOKEN`) dropped. For example
    `ZAI_CODING_PLAN_BACKUP_KEY` → `zai-coding-plan-backup`.
  This replaces the "Different keys for one provider" pick.

## 3. Folders

A **folder** groups credentials on the vault page. David chose the name, so
the page never shows two kinds of "group": the credential group (D106) keeps
its meaning.

- A credential record gains `folder`, omitted when empty, signed with it.
- A `.env` import puts every credential it stores in a new folder
  `folder-{n}`: one more than the highest `folder-{n}` in use, starting at 1.
- `credential.set_folder` (`ids`, `folder`) moves credentials into a folder.
  An empty folder moves them out, and renaming a folder is moving all of its
  credentials. One tap, on an unlocked vault: the record MAC is keyed by the
  vault key (`docs/formats.md`, "Record MAC"), as it is for every edit below.
- Display and selection only. A token still lists its credentials one by one,
  and the proxy process never reads `folder`, so a folder adds no authority.
  This reverses `credential-sets.md`'s summary, which kept no stored set
  because a token's list is one.
- On the credentials screen, in mint, in a token's credential editor and in
  the import review:
  - credentials sit under their folder, collapsed by default, and loose
    credentials come last;
  - in a list of checkboxes, a folder's checkbox ticks or clears all of its
    credentials and shows a mixed state for a partial pick;
  - shift-click on a checkbox ticks or clears the range since the last click.

## 4. Token label and source CIDR edits

- **Label.** David chose this over renaming the machine name.
  - The gate keys approvals, grants, rules, history and blocks by machine
    name (`docs/seam.md` §3, D114), so a rename would escape a block and orphan
    pending approvals.
  - A token record gains `label`: free text, 0–100 characters, omitted when
    empty. It is set at mint and changed with `token.set_label` (`id`,
    `label`), one tap.
  - The machines view shows the label under the machine name. The name stays the
    token's identity and its proxy username.
- **Source CIDRs.** `token.set_cidrs` (`id`, `source_cidrs`) replaces the list
  under the same checks as mint, one tap.
  - Narrowing takes effect on the next request (`verifiedToken` checks
    `Accepts` on every one).
  - Widening is allowed with the second confirmation for a widening (D92),
    like `token.set_credentials`. It extends a secret that may have been
    copied, as `token.renew` does (D122). Minting a new token is the way to
    get a fresh secret.

## 5. Setup lines as one command

The page prints the setup lines as one command to run on the machine,
not as lines to paste into a profile. Exports reach only the shell that runs them, so an agent
started from another shell never sees pasted lines.

```sh
mkdir -p "$HOME/.config/scro" && cat > "$HOME/.config/scro/ca.pem" <<'EOF'
…
EOF
mkdir -p "$HOME/.config/scro/certs.{hash}" && cp "$HOME/.config/scro/ca.pem" "$HOME/.config/scro/certs.{hash}/{hash}.0" && ln -sfn "certs.{hash}" "$HOME/.config/scro/certs"
(umask 077; cat > "$HOME/.config/scro/env" <<'EOF'
export HTTPS_PROXY=https://{machine name}:{token}@{proxy host}:{proxy port}
# Clears earlier Git credential helpers that match this proxy URL
case "$HTTPS_PROXY" in *://*@*) _scro_git="'credential.${HTTPS_PROXY%%://*}://${HTTPS_PROXY##*@}.helper='"; case " ${GIT_CONFIG_PARAMETERS-}" in *" $_scro_git") ;; *) export GIT_CONFIG_PARAMETERS="${GIT_CONFIG_PARAMETERS:+$GIT_CONFIG_PARAMETERS }$_scro_git" ;; esac; unset _scro_git ;; esac
roots=/etc/ssl/certs/ca-certificates.crt; [ -f "$roots" ] || roots=/etc/ssl/cert.pem
(scro_bundle="$HOME/.config/scro/ca-bundle.pem"; scro_ca="$HOME/.config/scro/ca.pem"; scro_t=$(mktemp "$scro_bundle.XXXXXX") && { { { [ ! -r "$roots" ] || cat "$roots"; } && [ -s "$scro_ca" ] && cat "$scro_ca"; } >| "$scro_t" && chmod 644 "$scro_t" && [ ! -d "$scro_bundle" ] && mv -f "$scro_t" "$scro_bundle" || rm -f "$scro_t"; }) || :
export SSL_CERT_FILE="$HOME/.config/scro/ca-bundle.pem"
export SSL_CERT_DIR="$HOME/.config/scro/certs"
export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE"
export NODE_EXTRA_CA_CERTS="$HOME/.config/scro/ca.pem"
export NODE_USE_ENV_PROXY="${NODE_USE_ENV_PROXY:-1}"
export NO_PROXY=localhost,::1,127.0.0.1,0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,…
export no_proxy="$NO_PROXY"
…the preset lines and one placeholder line per placeholder name…
EOF
)
printf '%s\n' 'scro: wrote ~/.config/scro/env. Load it in one shell:' '  . ~/.config/scro/env' 'or start one agent with it, with the scro CLI:' '  scro run -- claude' '  scro run -- codex' '  scro run -- opencode' 'and an MCP server, as the command its harness starts:' '  scro run -- scro mcp' 'or, without the scro CLI:' '  (. ~/.config/scro/env && exec claude)'
```

The page offers the command in two variants (C137). After a mint, both fold
under "Other ways to set it up" (C-one-setup-line); for a stored token, the
person picks one under "Where scro applies":

- **Env file only**, the default, as above: it writes the env file and
  changes no shell. Only a shell that loads it uses scro, and every other
  shell keeps working when the token expires or is revoked.
- **Every shell**: in place of the `printf` line, it adds the
  line that loads the env file to the shell's rc file, once, and loads it in
  this shell. Every `CONNECT` needs an accepted token, so once the token
  expires or is revoked, HTTPS from every such shell fails, an agent's own
  model calls included.

  ```sh
  rc="$HOME/.$(basename "$SHELL")rc"
  grep -qxF '. "$HOME/.config/scro/env"' "$rc" 2>/dev/null || echo '. "$HOME/.config/scro/env"' >> "$rc"
  . "$HOME/.config/scro/env"
  ```

- The env file holds the machine token at mode 0600, as the profile did.
- The roots line replaces the "On macOS, use /etc/ssl/cert.pem" note.
- `NO_PROXY` and `no_proxy` hold `GET /v1/status`'s `no_proxy`: `localhost`,
  `::1`, every IPv4 address the network guard refuses for blind tunnels as
  prefixes (`NoProxy` in `internal/proxy/guard.go`), and
  `release-assets.githubusercontent.com` for direct public GitHub release asset
  downloads (C-public-github-release-assets). A request to a non-public IP,
  such as a LAN or tailnet service by IP, goes direct instead of getting the
  guard's refusal. An IPv4 prefix matches no name, so other services reached by
  name still go through the proxy process, and so does the agent host.
  The IPv6 ranges are left out: httpx, the HTTP client of the OpenAI and
  Anthropic Python SDKs, refuses an IPv6 prefix in `NO_PROXY` when it makes a
  client. A prefix that holds an IPv4 host of one of the token's credentials
  is left out too, and `release-assets.githubusercontent.com` is left out when
  any stored credential overlaps it under curl's `NO_PROXY` suffix rules, so
  requests to credentialed hosts stay on the proxy.
- An agent already running must be restarted, or started again from a shell
  that loads the env file.
- One env file per machine token (C426): `~/.config/scro/env` for the
  token the machine set up first, `~/.config/scro/env.<machine name>` for
  each other. Minting again for the same machine name replaces its file.
- After `token.set_credentials`, the "Show setup lines" button prints the same
  env file without `HTTPS_PROXY`'s token, which the page never keeps.

## 6. Mint form helpers

- **Machine name.** The page checks the machine name itself, with the lowercase rule
  message, instead of the browser's pattern message.
  Under the message it offers one suggestion to click:
  - letters are lowercased and every run of characters outside `a-z0-9._-`
    becomes `-`;
  - leading characters that are not a lowercase letter or digit are dropped;
  - the result is cut to 64.
  For example, `ant+gemini+openai+paig+xai` → `ant-gemini-openai-paig-xai`.
- **Source CIDRs.** A button next to the field opens a short list. Each choice
  replaces the field:
  - This machine only: `127.0.0.1/32`, `::1/128`.
  - Private networks: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
    `fc00::/7`.
  - Tailscale: `100.64.0.0/10`, `fd7a:115c:a1e0::/48`.
  - Any address: `0.0.0.0/0`, `::/0` (the default, C46).
- **Proxy port.** `GET /v1/status` gains `proxy_port`, from
  `SCRO_PROXY_PROXY_ADDR`. The setup lines use it in place of the fixed 8080
  in `proxySuffix` (D74).

## 7. Presets and settings

- **`zai`, `zai-coding-plan`:** routes per section 2. Both use `bearer`, env
  `ZAI_API_KEY`; `ZAI_CODING_PLAN_API_KEY` (Goose) and `Z_AI_API_KEY` (Z.ai's
  Vision MCP).
- **`elevenlabs`.**
  - Host `api.elevenlabs.io`, header `xi-api-key`, env
    `ELEVENLABS_API_KEY` (elevenlabs-python `core/client_wrapper.py`,
    `environment.py`).
  - Residency hosts (`api.{eu,in,sg}.residency.elevenlabs.io`) belong to
    separate accounts with their own keys, so they are left out, and so is
    `api.us.elevenlabs.io` until a default key is shown to work there.
  - Its socket routes, the realtime, agent conversation, text to speech
    input and realtime speech to text sockets, are carried
    (`websocket.md` §9).
  - Deny rules, from https://api.elevenlabs.io/openapi.json:
    - keys: `/v1/service-accounts/**`, `/v1/workspaces/api-keys/**`;
    - tokens usable without the proxy for an unknown time:
      `/v1/convai/conversation/token`, `/v1/convai/agents/*/link`. The
      signed URL and the single-use token, 15 minutes each, and
      `/v1/convai/realtime/client_secrets` under the lifetime cap are
      allowed, each with a mint note (`websocket.md` §8);
    - members and sharing: `/v1/workspace/members/**`,
      `/v1/workspace/invites/**`, `/v1/workspace/groups/**`,
      `/v1/workspace/resources/*/share`, `/v1/reception/team/**`;
    - webhooks: `/v1/workspace/webhooks/**`;
    - stored secrets: `/v1/workspace/auth-connections/**`,
      `/v1/convai/secrets/**`, `/v1/convai/environment-variables/**`;
    - billing: `/v1/user/subscription`, `/v1/reception/reseller/**`.
- **`cloudflare`.**
  - Host `api.cloudflare.com`, path `/client/v4/**`, `bearer`, env
    `CLOUDFLARE_API_TOKEN` and `CF_API_TOKEN` (wrangler `env-vars.ts`).
  - Deny rules, from https://github.com/cloudflare/api-schemas, all under
    `/client/v4`:
    - tokens, method-scoped so that `GET /user/tokens/verify` stays open
      (`wrangler whoami` calls it): `POST /user/tokens`,
      `PUT, DELETE /user/tokens/*`, `PUT /user/tokens/*/value`, and the same
      under `/accounts/*/tokens`;
    - membership: `/accounts/*/members/**`, `/accounts/*/roles/**`,
      `/accounts/*/iam/**`, `/memberships/**`, `/user/invites/**`,
      `/organizations/**`, `PATCH /user`;
    - billing: `/accounts/*/billing/**`, `/accounts/*/subscriptions/**`,
      `/user/billing/**`;
    - routes that mint other credentials:
      `/accounts/*/r2/temp-access-credentials`,
      `/accounts/*/cfd_tunnel/*/token`,
      `/accounts/*/access/service_tokens/**`,
      `/accounts/*/pages/projects/*/upload-token`,
      `/accounts/*/containers/registries/*/credentials`,
      `/accounts/*/stream/*/token`.
    - C316 narrows the memberships rule to `PUT` and `DELETE`
      `/memberships/*`, since Wrangler reads `GET /memberships`, and adds the
      mint and secret routes this list missed. C355 gives the preset the gate
      `cloudflare` and narrows its deny rules to the routes the gate locks or
      denies (`docs/design/cloudflare.md` §7.2). `docs/ARCHITECTURE.md` lists
      the rules in force.
  - `CLOUDFLARE_API_KEY`, the global key, is not for agents. It carries the
    user's full permissions, needs `X-Auth-Email` beside `X-Auth-Key`, and
    Cloudflare advises against it
    (https://developers.cloudflare.com/fundamentals/api/get-started/keys/).
    The import lists it with the refused management keys (D164).
- **Settings.** A name ending `_ACCOUNT_ID` is a setting, not a secret
  (D164's list), e.g. `CLOUDFLARE_ACCOUNT_ID`.
- **`S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`: left unmapped.**
  - These are Bun's S3 client names (https://bun.com/docs/runtime/s3), read
    with `S3_ENDPOINT`.
  - The S3-compatible services each sit on a per-account or per-region host,
    such as `{account}.r2.cloudflarestorage.com`.
  - The allowlist has no wildcard hosts (D166), and the SigV4 signer signs
    only the sigv4 host table (C33) and
    R2's S3 hosts (C-r2-s3-uploads).

## Steps

1. **Proxy process.**
   - Covers sections 1 and 4, `credential.set_folder` and the record field
     from section 3, `proxy_port` from section 6, and section 7's presets.
   - Includes audit verify for each new action, the docs, and a C entry per
     decision.
2. **Vault page, needing nothing from step 1.**
   - Covers section 5, section 6's machine name and source CIDRs, shift-click from
     section 3, and section 2's gateway region and suffix pairing.
   - Adds `_ACCOUNT_ID` to the settings.
3. **Vault page, on step 1.**
   - Covers the folders UI, per-credential placeholders in the setup lines,
     two keys per preset stored as two credentials, the Z.ai mapping, the
     token label and the source CIDR editor.

Steps 1 and 2 touch different files and can run at once. Step 3 follows
step 1.

## Decisions to log

One C entry each, as it lands: the placeholder field and the D15 amendment;
the Z.ai split; gateway region from the key and pairing by suffix; two keys
per preset as two credentials; folders, reversing the no-stored-set summary;
the token label; `token.set_cidrs`; the setup lines as one command; the mint helpers and
`proxy_port`; the new presets and `_ACCOUNT_ID`.
