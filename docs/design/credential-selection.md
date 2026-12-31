# Credential selection across gates

When a machine token holds more than one credential that can serve a request,
scro must choose a single credential deterministically before attaching a
secret. New gates default to **placeholder selection** in the proxy process
(C-placeholder-selection-default).

## 1. Default rule

In the proxy process (`proxy/internal/proxy/terminated.go`):

- **`match` + `byPlaceholder`:** Whenever more than one matching credential can
  serve an HTTP request and the hits do not form a GitHub credential group,
  `byPlaceholder` compares the value carried in each credential's injection
  header (`carried` in `proxy/internal/proxy/inject.go`) against each hit's
  stored `Placeholder` (and `mcpoauth.PlaceholderFor(c.ID)` for `mcp_oauth`
  credentials). Exactly one match selects that credential; zero or multiple
  matches fail closed with `403` before any gate call.
- **Single match:** On hosts without a mandatory bearer picker (`gcp`,
  `googleworkspace`, `azure`, and the ungated `google-search-console` preset)
  or distinct-name AWS check (`aws`), a single matching credential is selected
  regardless of the request header.
- **Distinct placeholder names (`presets.GatePicks`):**
  `proxy/internal/presets/setuplines.go` allowlists only `github` and `aws` for
  shared placeholder env names. Every other gate and ungated credential
  requires distinct placeholder env names per machine token (`409 name_taken`
  on clash), so the setup lines export every credential's placeholder without
  shadowing.
- **Vault page (`groupPickedGates`):** `proxy/internal/admin/assets/app.js`
  treats only `github` as gate-selected by credential group; all other gates
  omit credential-group mismatch warnings.

## 2. Per-gate credential-selection matrix

Every served gate in `gate/apps/web/src/server/gates.ts` and ungated
credentials:

| Gate | Selection mechanism | Single match | Multiple matches on one token | `GatePicks` (shared env names) | Gate-side guard |
|---|---|---|---|---|---|
| `github` | **Owner-based credential group** (exception, §3) | Sent as 1 candidate | `oneGroup` sends all matching group members; gate picks by repository owner from its signed credential map (or read credential) | `true` | `chooseCredential` in `gate/packages/core/src/github/credentials.ts` |
| `aws` | **Placeholder** (SigV4 access key ID in `Authorization`) (C-aws-placeholder-selection) | Direct unless token holds another AWS credential under distinct access-key env names | `pickAWS` (`byAWSPlaceholder`) matches SigV4 access key ID against `presets.PlaceholderOf(c)` across token's AWS credentials; missing/unknown/ambiguous refuses `403` | `true` (legacy setup-line compatibility; use distinct `--env` names for multiple keys) | `awsCredentialChoice` (`candidates.length === 1`) |
| `gcp` | **Placeholder** (`Authorization: Bearer`) | `pickGoogleBearer` requires matching placeholder; no `Authorization` forwards uncredentialed | `pickGoogleBearer` (`byBearer`); token host (`oauth2.googleapis.com`) uses `pickGoogleAll` and matches refresh token by placeholder | `false` | `gcpCredentialChoice` (`candidates.length === 1`) |
| `googleworkspace` | **Placeholder** (`Authorization: Bearer`) | `pickWorkspaceBearer` requires matching placeholder on Workspace routes; no `Authorization` forwards uncredentialed | `pickWorkspaceBearer` (`byBearer`); token host uses `pickGoogleAll`; non-Workspace credentials on `www.googleapis.com` use `pickNotWorkspace` + `byPlaceholder` | `false` | `workspaceCredentialChoice` (`candidates.length === 1`) |
| `azure` | **Placeholder** (`Authorization: Bearer`) | `pickAzureBearer` requires matching placeholder; no `Authorization` forwards uncredentialed | `pickAzureBearer` (`byBearer`); Entra token host uses `pickAzureAll` and matches client secret by placeholder | `false` | `azureCredentialChoice` (`candidates.length === 1`) |
| `cloudflare` | **Placeholder** (injected header: `Authorization: Bearer`) | Direct | Default `byPlaceholder` across gated and ungated hits; missing/unknown/ambiguous refuses `403`. On an R2 S3 host the placeholder is the SigV4 access key ID in `Authorization` | `false` | `cloudflareCredentialChoice` (`candidates.length === 1`) and lookup guard |
| `railway` | **Placeholder** (injected header: `Authorization: Bearer` or `project-access-token`) + CLI default for unauthenticated reads (C-several-railway-tokens) | Direct | `pickRailway` runs `byPlaceholder`; if neither header is sent, picks the sole credential under `RAILWAY_TOKEN`, else `RAILWAY_API_TOKEN`; otherwise refuses (`400` on `POST /project/*/environment/*/up`, `403` on GraphQL/other routes via `writeRefusal`) | `false` | `railwayCredentialChoice` (`candidates.length === 1`) and lookup guard |
| `fly` | **Placeholder** (injected header: `Authorization: FlyV1` or `Bearer`) | Direct | Default `byPlaceholder` (`carried` accepts `FlyV1` or `Bearer`); missing/unknown/ambiguous refuses (`200` GraphQL error envelope on `POST api.fly.io/graphql`, `403` on other Fly hosts via `writeRefusal`) | `false` | `flyCredentialChoice` (`candidates.length === 1`) and lookup guard |
| `slack` | **Placeholder** (injected header: `Authorization: Bearer`) | Direct | Default `byPlaceholder` (e.g. bot and user tokens); missing/unknown/ambiguous refuses (`200` Web API error envelope on `slack.com`, `403` on `files.slack.com` via `writeRefusal`) | `false` | `slackCredentialChoice` (`candidates.length === 1`) |
| `polar` | **Placeholder** (injected header: `Authorization: Bearer`) | Direct | Default `byPlaceholder`; missing/unknown/ambiguous refuses `403` in Polar's error shape | `false` | `polarCredentialChoice` (`candidates.length === 1`) and lookup guard |
| `ssbroker` | **Placeholder** (injected header: `Authorization: Bearer`) | Direct | Default `byPlaceholder`; missing/unknown/ambiguous refuses `403` in the broker's error shape | `false` | `ssbrokerCredentialChoice` (`candidates.length === 1`) |
| `hetzner` | **Placeholder** (injected header: `Authorization: Bearer`) | Direct | Default `byPlaceholder` across gated and ungated hits; missing/unknown/ambiguous refuses `403` in Hetzner's error envelope | `false` | `hetznerCredentialChoice` (`candidates.length === 1`), lookup guard in `classifyHetznerWithLookups`, and `credential_id` scoping in `consumeTrackedHetznerDelete` |
| `llm` | **Placeholder** (injected header: `Authorization: Bearer` on OpenAI/OpenRouter, `x-api-key` on Anthropic, `x-goog-api-key` on Gemini) | Direct | Default `byPlaceholder` across gated `llm` and ungated hits on the same Tier-1 host; missing/unknown/ambiguous refuses `403` | `false` | `llmCredentialChoice` (`candidates.length === 1`) |
| `mcp` | **Placeholder** on remote Streamable HTTP; explicit `credentialId` or derived `stdio-*` id on stdio (`POST /v1/agent/mcp/authorize`) | Direct on HTTP; 1 resolved id on stdio | Remote HTTP: default `byPlaceholder` matches injected header (`Bearer`, `token`, `Basic`, custom header) or `mcpoauth.PlaceholderFor(c.ID)` (`scro-mcp-<id>`) for `mcp_oauth` credentials; missing/unknown/ambiguous refuses `403` in JSON-RPC 2.0 envelope. Stdio: `serveAgentMcpAuthorize` verifies an explicit stored `credentialId` against token-held `mcp` credentials (or accepts it when unstored if it equals `stdioCredentialID(serverName)`), and when omitted derives `stdioCredentialID(serverName)` (disambiguated via `disambiguateStdioCredentialID` if it collides with a stored credential id) | `false` | `mcpCredentialChoice` (`candidates.length === 1`) |
| `pg` | **Target contract + operation kind** on reserved virtual host `https://pg.scro.agent/mcp/<target_id>` (`action.v1`, no HTTP placeholder header) | Deterministic per target and operation kind | Named PostgreSQL credentials hold empty `allow`, `ask`, `deny`, and `inject` (and never use HTTP placeholders), so they never enter HTTP `match()`. `pgbroker.Broker.ServeHTTP` parses `target_id` from `/mcp/<target_id>` and passes it to `CallTool`, which selects `read_credential_id` for `read` operations or `exec_credential_id` for `mutation` operations and checks token membership (`AllowedCreds`) and principal role/DB user before calling the gate with 1 candidate | `false` | `pgCredentialChoice` (`candidates.length === 1`) and `verifyPgContractPin` |
| `route` (generic gate for ask rules) & ungated credentials | **Placeholder** (injected header) | Direct (except `google-search-console`: `pickSearchConsole` requires a matching bearer placeholder on `searchconsole.googleapis.com` and refuses missing or wrong tokens with `401`) | Default `byPlaceholder` picks 1 credential before ask-rule dispatch to `route`; missing/unknown/ambiguous refuses `403`. `google-search-console` uses `pickSearchConsole` (`byBearer`, `401` Google error shape on missing or wrong bearer) and `pickGoogleAll` on `oauth2.googleapis.com` | `false` | `routeCredentialChoice` (`candidates.length === 1`) |

## 3. GitHub owner-based credential group exception

GitHub is the sole gate where the gate process chooses among multiple candidate
credentials in a credential group.

Clients such as `git` and `gh` read one token environment variable (`GH_TOKEN`)
across repositories belonging to different organizations and users without
switching variables per remote. When a machine token holds several GitHub
credentials in one credential group (`Group != ""` and `Gate == "github"`),
`oneGroup` passes all matching members to the `github` gate. The gate classifies
the repository owner from the request URL, GraphQL query, or `git-receive-pack`
target and picks the credential mapped to that owner in the signed GitHub
policy (or the configured read credential for unrouted reads).

Mixing a `github` credential with an ungated credential or an ungrouped `github`
credential does not fall back to placeholder selection: `byPlaceholder`
declines any hit set containing a `github` credential and fails closed with
`403`.

## 4. Requirements for new gates

A new HTTP gate inherits placeholder selection automatically without adding a
host-specific branch to `match()` or changing `presets.GatePicks`:

1. Keep `presets.GatePicks` unchanged so distinct placeholder env names are
   enforced per machine token.
2. Implement `<gate>CredentialChoice` requiring `candidates.length === 1`, with
   a refusal message stating that the proxy process selects by placeholder.
3. If the gate performs read-through lookups during classification, verify
   `call.credential_ids.length === 1` before invoking the resolver.
4. Scope any per-credential state, caches, or paired-grant tables by
   `credential_id` so two credentials on one machine token stay isolated.
5. Add a row to the table in §2. Only introduce a custom `hitPick` or protocol
   router when the client protocol cannot carry a placeholder in its injected
   header (as with AWS SigV4, Railway unauthenticated public GraphQL reads, or
   named PostgreSQL operations).
