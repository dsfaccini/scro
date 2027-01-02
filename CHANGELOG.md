# Changelog

Each release of scro: the host (`scro-host upgrade`) and the `scro` CLI (`@scro/cli` on npm, `scro` on PyPI) share one version.
Upgrade both. After an upgrade to v0.13.3 or earlier, run `scro setup skill` on every agent machine; later versions of `scro run` update the unedited copies of the agent skill themselves.

scro is at 0.x: a release may change commands, settings or behavior, and its
notes say what changed and how to upgrade. A renamed command keeps its old name
as a hidden alias.

## v0.15.0 — 2027-01-02

### Highlights

- **Laptop deployment mode, whole-agent confinement & suspend-aware deadlines (#409, #415):** Adds self-contained laptop release bundles, `scro setup laptop` with atomic upgrade and rollback staging, passive `scro doctor` checks, multi-socket activation, a Unix-domain socket seam, and MagicDNS/UI-only isolation with `K_ui`-bound cookie-free UI sessions (`X-Scro-Session`). Adds whole-agent confinement on Linux (`bwrap --unshare-net` over a read-only UDS bridge to a restricted forwarder lease port, with `.git` and linked-worktree mount-point locks against rename swaps) and macOS (deny-default Seatbelt profiles), OS/socket-backed confinement detection that does not depend on environment variables, and suspend-aware wall-clock deadlines across vault windows, holds, request records, and CLI long-polls verified by `SuspendDeadline.tla`.
- **Approval communications, burst signing & `--replaces` supersession (#393, #394, #399, #413, #414, #415):** Adds two-way approval communications across the CLI, forwarder, gate, and web UI (`0062`), `scro config` / `cli.json` standing timeouts, forwarder request-context options (`--note`, `--hold-timeout`, `--reply-timeout`) with session-pinned contexts and honest validation, and v2 managed CLI shims (#393, #394, #415). Adds generalized burst signing (`approval.batch`) across all gates with Vault Web per-gate high-impact parity and atomic `--replaces` supersession (`0065`) with 4-bucket `ScopeDelta` escalation confirmation and audience-widening enforcement (#399, #413, #414).
- **Streaming secret redactor, JWT-shaped placeholders & AWS protocol hardening (#404, #413):** Adds a streaming multi-encoding Aho-Corasick response secret redactor with bounded memory accounting, opt-in canonical RFC 4648 base64url JWT-shaped placeholders with strict v5/v6 vault state validation and WAL-hardened host rollback, and AWS RFC 9110 single-value `Content-Type` / `Accept` media-type validation across the proxy and gate (#404, #413).
- **Self-upgrade commands, update notices & Web UI modernization (#379, #380, #381, #383, #387, #388, #392, #411, #412, #414, #415):** Adds `scro self upgrade` for the CLI (with `--ignore-scripts` and package-manager environment stripping, #381, #415) and `scro-host self-upgrade` for host deployments (validating all bundled Compose overlays against a closed YAML allowlist and hardened fallback parser without pre-apply builds, #387, #412), plus opt-out self-hosted update notifications and `/update` drill-down (`0061`, hidden cleanly when `SCRO_UPDATE_CHECK=off`, #380, #414). Unifies Gate & Vault chrome with an animated logo drawer trigger (#383), adds the schema-driven policy rule builder and active grants bridge (#388, #414), adds the Vault live matrix tab, 2-row cards, and live-sync status (#392), removes number spinbuttons and hardens Caddy P-384 / SSH defaults (#379), and left-aligns collapsible payload headers while updating Polar, Fly.io, and Azure icons across Gate Web and Vault Web (#411).
- **Enterprise seams, audit hash chains & principal sign-out (#397, #398, #405, #413, #414):** Adds corporate upstream proxy and root-CA configuration (with local DNS and IP-literal `CONNECT` enforcement documented in `proxy/docs/deploy.md`, #398, #413), Gate SQLite hash chains (`0063`) and fail-closed proxy `audit.Open` with keyed `OpenWithCheckpointKey` (#398, #413), unified 4-level `payloadVisibility` controls (#398, #405), principal/authority seams (`0064`), per-principal sign-out and fail-closed `/api/logout-everywhere` + `/api/logout-everywhere/vault` with verification-time `principal_signout_epoch` snapshots (`0067`), unsigned grant duration shortcuts (`0066`), and read-only Vault network substrate visibility (#397, #405, #414).

### Also in this release

- **Gates, reliability & CI hygiene (#358, #375, #377, #378, #403, #413):** Names the HTTP method in generic route approval titles (#378); fixes approval-log time-grant, retry, and audit-export handling (#358), enforced lapse deduplication, dual-symlink skill refresh, R2 batch account, and Railway version pins (#375), and truncation warnings, overflow Cloudflare findings, ask-rule coverage, and custom request validation (#377). Enforces pure-package import and global I/O boundaries across Gate and Proxy CI (#403) and scans laptop release bundles before artifact upload (#413).

### Upgrade

`scro-host upgrade --apply` (or `sudo scro setup laptop --upgrade --bundle <dir>` on laptop
deployments) upgrades both processes and applies SQLite migrations
`0061`–`0067` (`update_check`, `approval_comms`, `audit_hash_chain`,
`principal_authority_seams`, `bundle_replaces`, `person_grant_durations`,
`signin_principal_epoch`). Unlock the vault once after upgrading, and reload
any open Vault browser tabs.

- **Non-rollback upgrade (`v0.14.0` → `v0.15.0`):** SQLite migrations
  `0061`–`0067` (and optional v6 proxy vault state when JWT-shaped or >128-byte
  placeholders are stored) are forward-only and cannot be rolled back to
  `v0.14.0`. Back up `/var/lib/scro` (or your laptop state directory) before
  upgrading, and fix forward with a newer release if an issue arises.
- **Corporate upstream proxies (`SCRO_PROXY_UPSTREAM_PROXY_URL`):** `scro-proxy`
  resolves allowed targets locally against its endpoint/SSRF guard and tunnels
  via IP-literal `CONNECT <ip>:<port>`, so upstream HTTP proxies must permit
  IP-literal `CONNECT` and the host running `scro-proxy` needs local DNS
  resolution for allowed targets (`proxy/docs/deploy.md`).
- **Agent skill refresh:** After upgrading the CLI (`@scro/cli` on npm, `scro`
  on PyPI, or the GitHub release), `scro run` refreshes unedited copies of the
  agent skill automatically. Run `scro setup skill` only on machines with an
  edited skill copy.

## v0.14.0 — 2026-12-31

### Highlights

- **Approval UX, policy durations & caller clarity (#239, #257, #259, #264, #270, #293, #294, #301, #314, #318, #319, #320, #336):** Refines the approval experience across the gate and vault pages with policy-only loopholes, grouped bindings, short reach chips, decided titles, calm info tones, collapsible Request payload previews, amber warning tiers, compact action bars, caller surface tags, brand waiting indicators, instant SPA Back skip onto `/approvals`, and a left-edge `/approvals` swipe menu (#293, #294, #314, #318, #319, #320). Adds policy-configured grant duration choices on both the approval and vault pages, Cloud job labels, per-width grant caps, remembered `uses` counts, non-grantable `none`-cap enforcement, and clearer sentences and policy-diff warnings (#239, #257, #259, #264, #270, #301, #336).
- **Grant bundles, custom key requests, tracked teardown & rule wildcards (#241, #267, #286, #287, #305, #334, #341, #343, #344, #345, #355):** Adds custom key requests, approved credential releases, and passkey-signed bundle template removal requests (`0060`, #344) alongside enforced-mode commit-authorization allowlist parity, historic crash-recovery redo handlers, and `pending_commits` reservation guards for bundle ceremonies (#355). Adds gated Cloudflare R2 S3 streaming uploads over 64 MiB with a vaulted key pair (#345), Cloudflare bundle grants by Worker prefix, new Access app, and custom domain with fail-closed zone conflict checks and broad-reach disclosures (#334, #343), multi-resource Cloudflare Worker grants across previously endorsed names (`0058`, #305), pre-approved teardown of resources created by an approved action (`0056`, #286), `*` wildcards within custom credential rule path segments (#341), multi-credential storage in one passkey tap (#287), `scro key rules propose` with Vault Edit-rules prefill (#267), and agent policy proposal withdrawal and desired-JSON submission (`0055`, #241).
- **New presets & typed gates (#236, #238, #269, #285, #289, #306, #337):** Adds a typed Polar gate for refunds, charges, and subscription changes (#285), the Session Syncer broker (`ssbroker`) preset, gate, and `scro doctor` checks (#289), package registry presets (`npm`, `PyPI`, `TestPyPI`, `crates.io`, #337), `Key` auth scheme presets (`fal`, `vercel`, `planetscale`, `scrapecreators`, `agent37`, #238), `fishaudio`, `scaleway`, `meta`, and `google-search-console` presets (#269), Google Cloud Speech-to-Text v2 (#236), and multi-field custom credentials (#306).
- **Provider gates & model refreshes (#233, #234, #235, #237, #240, #242, #243, #246, #249, #255, #256, #258, #260, #261, #262, #265, #266, #271, #272, #277, #279, #298, #302, #313, #339):** Adds owner-signed per-repo GitHub `/deploy` chatops scopes (#271), `comment.delete` author and delete-vs-minimize conditions (#249), new GitHub artifact, Agent Merge, and Copilot route classifications (#339), tighter GitHub grant scoping (#258), and anonymous downloads of public GitHub release assets (#246). Expands Cloudflare GraphQL `analytics.query` targets (#233), `anyResource` grants and D1 name lookups (#279), bulk zone settings `{ items: [...] }` (#277), path-parameter pinning and DNS `recordType` grants (#243), and payload previews (#256). Adds AWS first-account proposals (#302), Bedrock `keyPrefix` / >64 KiB `object.read` / EC2/S3/SSM improvements (#262), and updated AWS botocore (#235, #339), Cloudflare (#240), Railway (#237), and Fly.io (#234) schema pins. Refines GCP/Azure (#255), Fly.io/Railway (#260, #298), Hetzner/Google Workspace (#242), PG/Slack/MCP/LLM (#261), Polar (#313), placeholder-default credential selection (#265), per-gate `policyVersions` and caller-scoped grants/blocks (#266), and provider keycheck fixtures (#272).
- **CLI, agent skill & iOS push updates (#244, #245, #252, #254, #268, #280, #282, #283, #312, #321, #324, #335, #338):** Splits the agent skill into a router and reference docs (#280) with automatic stale-skill refresh in `scro run` and skill parity checks (#338); adds managed CLI shims for `railway` and `fly` (#245), live `/v1/attestation` challenge and SPKI/settings checks in `scro attest` (#244), bundle/audit env auto-load and `scro key request --ask` (#268), MCP login host checks and forwarder warnings (#282), and Linux UPG, symlink, and SQLite overflow fixes (#252, #254, #283, #312). Decouples signed iOS v1 push registration lifetime with a 24-hour lapse notice (`0059`, #321), carries over v1 mutes on same-pairing refresh and retires enforced rows across pairing (#324), and refreshes the gate's first-setup witness after each fence change (#335).

### Also in this release

- **Confidential guest images, Azure ACI SKR & deploy bundles (#206, #208, #209, #210, #211, #281, #291, #292, #295, #296, #307, #308, #311):** Ships a checksummed self-host deploy bundle (#281), adds the Azure ACI SKR sidecar attestation provider and pinned `azure-encfs` v2.16 recipe (#291, #292, #295, #307), binds `settings_sha256`, `tenant_incarnation`, and TLS leaf SPKIs into SEV-SNP attestation evidence, caps TPM2 PCR 15 before `switch_root`, isolates Caddy and `claim-relay` off root, rate-limits `GET /v1/attestation`, and hardens container images and Compose setups (#206, #208, #209, #210, #211, #296, #308, #311).
- **Telemetry, proxy & gate reliability (#248, #250, #251, #263, #273, #274, #278, #299, #303, #304, #315):** Adds default-off weekly operational telemetry (`0057`, #304), a configurable request-body preview cap (#273), per-token blind-tunnel `CONNECT` rate limits (#251), unlisted Google `CONNECT` guards, `client_capabilities` negotiation, and witness monotonicity checks (#315), hold-timed approval notices and `gh secret set` retry matching (#299), code-split `/policy` gate panels and Copy policy JSON (#250), Vault UI and ask-only audit fixes (#248, #278, #303), and deterministic browser/CI test synchronization fixes (#263, #274).

### Upgrade

`scro-host upgrade --apply` upgrades both processes and applies SQLite
migrations `0055`–`0060` (`proposal_withdraw`, `teardown_resources`,
`telemetry`, `observed_values`, `push_relay_lapse_noticed_for`,
`grant_bundle_removals`). Unlock the vault once after upgrading, and reload any
open Vault browser tabs.

- **CLI first for credential releases:** Older `v0.13.x` CLIs calling
  `scro key release` (`POST /v1/credential-releases`) now receive
  `409 approval_required`; upgrade the CLI before running `scro key release`.
- **Azure attestation bindings:** `scro attest` for Azure now requires all four
  runtime bindings (`proxy_ca_sha256`, `settings_sha256`,
  `vault_tls_spki_sha256`, `ui_tls_spki_sha256`).
- **Existing Polar refund grants:** Pre-`v0.14.0` Polar `refund.create` grants
  stop matching after the upgrade until re-approved.
- **Agent skill refresh:** After upgrading the CLI (`@scro/cli` on npm, `scro`
  on PyPI, or the GitHub release), `scro run` refreshes unedited copies of the
  agent skill automatically — including unedited `v0.7.0`–`v0.13.3` installs.
  Run `scro setup skill` only on machines with an edited skill copy.

## v0.13.3 — 2026-12-27

### Highlights

- **Concurrent authorize reliability (#288):** Avoids spurious `503 start-over-uncertain` refusals when overlapping `/v1/authorize` requests reach the gate for the same unlocked vault, using a per-database post-commit start-over witness with cross-channel invalidation and bounded confirm re-reads while keeping rollback, lock, block, fence, and unauthorized-transition checks fail-closed.
- **Policy-diff sampling & work bounds (#290):** Shares glob pattern sampling across the Hetzner Cloud (`hetzner`) and MCP (`mcp`) gates with case-folded agent sampling, nested-prefix handling, and fail-closed evaluation work caps so multi-rule policy reviews accurately surface loosenings and high-impact edits.

### Upgrade

`scro-host upgrade --apply` upgrades the host (no new SQLite migrations). From
v0.13.2, only the gate process restarts and the vault stays unlocked. From an
older release, unlock the vault once if the upgrade plan says the proxy process
restarts.

The CLI has no changes in this release. If you upgrade it anyway, run
`scro setup skill` on every agent machine.

## v0.13.2 — 2026-12-25

### Highlights

- **Upgrade & forwarder enrollment reliability (#194, #195, #196):** Restores the agent proxy route in `scro-host upgrade --finish` as soon as the new proxy and gate containers pass health so a transient admission check never leaves `scro-upgrade-notice` active, adds rate-limited refusal logging and witness-lag handling in `scro-ingress-fence`, and returns `502 fence_upstream_closed` (instead of `503 fence_admission_blocked`) when an upstream connection drops after forwarding (#194); runs local forwarder `read-setup-env` preflight before opening a vault offer or revoking a `--replace` token and safely rebuilds legacy group-writable (`0664`) `ca-bundle.pem` files created under `umask 0002` (#195); and pre-fills `--enroll --replace` dialogs from the old token (carrying over granted credentials, label, and alerts, or warning if the old token is gone) while adding a copy button beside credential IDs (#196).
- **Vault & approval UI polish (#183, #185, #192, #197):** Opens info `(i)` hints at a readable width across every container and fixes cramped card rows (#183); clarifies what each EC2 approval allows and refreshes approval docs and screenshots (#185); shows honest status messages when a vault read is refused, removes deleted machine rows as soon as the server confirms revoke, and fixes false "Not done" notices on `Block machine` and breach-detection edits (#192); and isolates interactive demo storage so reloading or replaying the demo never triggers a state-rollback warning (#197).
- **Confidential guest image & live SEV-SNP attestation (#198, #199, #200, #201, #202, #203):** Allows 1 or 2 `router_vpc_addrs` in guest config and Caddyfile (#198); accepts `cspIds` lists in `scro attest` for multi-region AWS VLEK manifests (#199); reads EC2 IMDSv2 user-data when `/v1.json` returns `401` (#200); builds a reproducible ESP with a pinned Debian 6.12 kernel (`ena`, `sev-guest`, TPM, #201); adds optional Secure Boot signed UKI and NitroTPM LUKS2 `/data` sealing (#202); and serves live AMD SEV-SNP attestation bundles at `GET /v1/attestation` (#203).

### Also in this release

- **Gates & CI (#177, #179, #181, #182):** Classifies Cloudflare zone edits naming a plan as `spend.commit` (#179), shards seam e2e and parallelizes browser jobs for faster CI (#181), checks approval screens for design drift (#182), and updates two e2e rehearsals (#177).

### Upgrade

`scro-host upgrade --apply` upgrades both processes (no new SQLite migrations).
Unlock the vault once after upgrading.

After upgrading the CLI (`@scro/cli` on npm, `scro` on PyPI, or the GitHub
release), run `scro setup skill` on every agent machine.

## v0.13.1 — 2026-12-24

### Highlights

- **AWS EC2 & Service Quotas (#137):** Adds typed AWS EC2 (`ec2` protocol) and Service Quotas (`json` 1.1) support to the AWS gate and SigV4 host table, keeping existing IAM, STS, SSM, and S3 locks untouched and leaving new EC2 write and data actions without grants.
- **New typed gates & presets (#112, #119, #120, #121, #127):** Adds `polar` and `polar-sandbox` presets with approval lookups (#112), the `azure` preset and typed gate for Resource Manager and Key Vault (#119), the `google-workspace` preset and typed gate for Gmail, Drive, and Calendar (#121), the typed `slack` gate with `slack` and `slack-user` presets (#120), and AWS credential selection by access key placeholder (`C-aws-placeholder-selection`, #127).
- **MCP gate, federated OAuth & multi-harness gateway (#62, #67, #75):** Adds the MCP gate for remote Streamable HTTP MCP servers (#62), a two-leg federated OAuth 2.1 broker for remote MCP credentials (#67), and multi-harness MCP adoption over the loopback gateway and stdio (#75).
- **Grant bundles, composable AI/LLM scopes & payload safety (#71, #72, #80, #81, #82, #85, #87, #88, #90, #95, #97):** Adds multi-action grant bundles across gate, proxy, vault, web UI, and CLI (`0052`, #72); explicit grant caps for allow-by-default actions (#71); composable `ScopeAxis` scopes for Bedrock (#80), GCP `vertex.invoke` (#85), and Workers AI `body.model` (#87); raised default inference grant caps (8 h / 50,000 uses, #81); structured LLM payload readers with `InvokeModel` blob-JSON parsing, `payloadVisibility` policy/UI/diff, and AI safety hardening for Anthropic, Workers AI, and Vertex AI (#82, #88, #90); and the opt-in shared direct `llm` gate for Tier-1 providers with a Vault toggle and CLI `--gate llm` (#95, #97).
- **Offline attestation, confinement, canaries & mounted-data startup (#91, #98, #122, #123, #125, #126):** Adds offline confidential-computing attestation verification (`scro attest`) with `Endorsed` vs `Attested` separation and `AMD-SB-3020` / `AMD-SB-3027` firmware warnings (#125); mounted proxy storage wait and `0600` file loading for seam secrets (`SCRO_PROXY_SEAM_SECRET_FILE`, `SCRO_GATE_SEAM_SECRET_FILE`, #126); opt-in local per-agent kernel confinement (#91); default-off randomized breach-detection canaries behind `SCRO_PROXY_BREACH_CANARIES` (`0053`, #98); and Slice 1 named PostgreSQL actions (`pg.target.v1`, `action.v1` seam, `pg` gate, `0054`, default-off `pg.scro.agent` broker behind `SCRO_PROXY_PG_BROKER=off`, #122, #123).
- **One-sentence approval screen & Cloudflare spend warnings (#132, #140, #141):** Replaces the multi-control approval card with a single interactive sentence whose highlighted words are the choices (who, what, where, and for how long), matched across the approval page, vault page, and group approvals, with a dedicated Deny screen and CI/build/dependency exclusions enforced on timed grants (#132); warns before Cloudflare requests that can start a charge (#140); and classifies direct Cloudflare Cache Reserve enablement as `spend.commit` (#141).
- **Vault & approval UX (#58, #66, #73, #93, #99, #101, #110):** Compacts approval warnings, waiting indicators, and footer text (#58); adds an optional "Skip this screen next time" vault confirmation (`0051`, #66); separates truncated fields from unshown fields with collapsible long untrusted payloads (#73); clamps mobile grid tracks and fixes audit-export controls, `dl` markup, and bundle fold dialogs (#93); declutters approval review and tier caveats (#99); introduces a 3-slot visual budget and compact finding chips (#101); and displays/restores remembered pick `uses` counts (#110).

### Also in this release

- **Release pipeline, manifest & CI (#94, #96, #131, #145):** Adds the RC-first prerelease gate and channel isolation (`npm` `rc` dist-tag, PyPI `X.Y.ZrcN`, GitHub prerelease, GHCR `:rc` without `:latest` or `release` advance until promoted, #94); serves and validates `site/public/releases/latest.json` at `scro.dev/releases/latest.json` in the docs build, and in `cli-release.yml` validates it on prerelease tags (skipping updates) while generating, validating, and attaching `latest.json` plus the `release-latest-json` artifact on stable releases for review before updating `site/public/releases/latest.json` and deploying `site/` (#131); and adds an isolated HTTP/3 0-RTT probe, live Caddy CI check, and `remote-https` `RehearsalBrowser` (#96).
- **Fixes (#64, #65, #100, #116, #130, #133, #134, #135):** Fixes Cloudflare `worker.route_write` zone parsing and double-paren sentinels (#64), GitHub slash-merge refs on non-PRs with PR-freeze warnings (#65), Snyk JSON parsing and transitive dependency advisories (#100), and binds the browser-test `srvx` server to `127.0.0.1` (#116). Waits calmly for transient `503` `fence_admission_blocked` responses in the vault page and probes live ingress-fence admission in `scro-host` on startup and upgrade (#130); sets a 15-minute / 5-use grant cap on Cloudflare `assets.upload` and handles `~DEFAULT_BRANCH` in grant-bundle floor evaluation without external I/O (#133); classifies Railway `sandboxCreate` requests with `publicDomains` as `network.expose` and body-splits Cloudflare `PATCH /zones/{zone_id}/smart_shield` so `smart_routing` and `cache_reserve` emit `spend.commit` (#134); and signs vault page requests to `/v1/machine-offers`, `/v1/canaries`, `/v1/pg-targets`, and `/v1/pg-target-offers` with device proof so vaults enforcing known devices load those lists and PostgreSQL target offers instead of failing with `401` (#135); shows actionable pending device sign-ins, known devices, blocked devices, and a missing security-destination warning on the vault page (#139); names matrix release jobs explicitly while matching legacy `registry` job names in `verify-rc-gate` (#145); and preserves trailing `-` characters on MCP approval IDs (#176).
- **Docs & site (#113, #115, #144):** Adds `Why scro?`, `Security measures`, `THREAT_MODEL.md`, and the `docs/security` index (#113), documents Vercel under `gate/docs/deploy/unsupported.md` (#115), and polishes the interactive homepage demo readability, guiding glows, and device switching (#144).

### Upgrade

`scro-host upgrade --apply` upgrades both processes and applies SQLite
migrations `0051`–`0054` (`skip_approval_done`, `grant_bundles`,
`canary_alerts`, `action_executions`). Unlock the vault once after upgrading.

After upgrading the CLI (`@scro/cli` on npm, `scro` on PyPI, or the GitHub
release), run `scro setup skill` on every agent machine.

## v0.12.1 — 2026-12-21

### Fixes

- **Fix HTTP/3 0-RTT `400` on host Caddy ingress-fence (#56, #57):** Removes `header_up X-Forwarded-For {http.request.remote.host}` from `gate/deploy/admission-fence/Caddyfile.host` so Caddy's default `addForwardedHeaders` preserves the socket peer IP instead of overwriting `X-Forwarded-For` with an empty header during HTTP/3 0-RTT early data, adds `(no_early_data)` (`425 Too Early`) ahead of `reverse_proxy` for standalone installs, and emits `servers { 0rtt off }` in `scro-host`'s host Caddy configuration (`r21_caddy_config()`).

### Upgrade

`scro-host upgrade --apply` upgrades both processes and refreshes the host
Caddy configuration (no new SQLite migrations). Unlock the vault once after
upgrading.

## v0.12.0 — 2026-12-21

### Highlights

- **Hardware-bound machine identity, 1-tap enrollment & local session groups (#34):** Makes the OS-isolated token forwarder (`sudo scro setup forwarder --enroll`) the default macOS and Linux setup with one-tap 8-digit `machine_offer` enrollment and zero pasted secrets (`scro setup env --connect` remains the fallback for containers and machines without admin). Binds enrolled machine tokens to non-exportable macOS Secure Enclave (`libscro_se.dylib`) or Linux TPM 2.0 (`/dev/tpmrm0`) P-256 keys — or an OS-isolated `0600` forwarder key when no hardware chip is present — proven on every TLS 1.3 `CONNECT` via `Scro-Key-Proof` (`EXPORTER-scro-connect-v1`), removing IP CIDR restrictions on roaming laptops and behind L4 proxies. Adds forwarder-minted local sessions (`scro session`, `scro run --session/--isolated/--only/--no-credentials/--ttl`) with monotonic credential and TTL attenuation, group grants (`grants.group_id`, migration `0046`), and explicit group blocks (`fw:<token_id>:g_<group>/*`).
- **Pattern A approval reach UI & unified Gate/Vault duration picker (#38, #40, #46, #49):** Replaces the multi-radio approval card with a single live signed sentence, calm entity highlights, direct scope switches, compact `Time` chip row (`Once` default, presets, `Other`, cap hints), choosable grant counts (`uses`), remembered picks (7-day Apply/Forget bar, never preselected, migration `0048`), per-action `capReason` across all seven gates, owner-raised timed grant caps up to 24 h / 250 uses (agent proposals above built-in caps refused), `thisMachine` narrowest-first Stop asking reach, `workflow.rerun` `anyWorkflow` (24 h) and `anyRef` widths with overlap replacement, and a unified Gate and Vault duration picker while keeping the `v:1` `RenderModel` closed. Declutters Vault and Gate approvals, links credential IDs to `#credential=<id>`, folds technical details, and limits loophole warnings to policy-change views.
- **Hetzner Cloud `namePrefix` tracked-ID paired delete & policy form editor (#39):** Adds `server.create` `namePrefix` grants (24 h / 100 creates) with tracked-ID paired `server.delete` (migration `0049`), authorizing deletes strictly for server IDs observed created under that grant via proxy outcome reporting and live `GET /v1/servers/{id}` validation, with RFC 8785 canonical body HMAC pinning (excluding top-level `name` only), delete-time prefix/type/location recheck, and atomic single-use delete consumption. Replaces the raw Hetzner policy JSON editor with a mobile-friendly form editor with 5 s reversible undo.
- **Paginated audit history & passkey-signed audit exports (#37, #41, #47):** Adds cursor pagination and multi-facet filtering across Gate History and audit logs (migration `0047`), `GET /v1/audit` cursor pagination with Vault "Show older", and passkey-approved CLI/MCP audit exports (`scro audit`, migration `0050`) with frozen snapshots and permanent exclusion of session, push, recovery, and passkey records.
- **Multi-arch GHCR images & one-click Railway template (#6, #13, #26):** Publishes signed multi-arch (`linux/amd64`, `linux/arm64`) `ghcr.io/dsfaccini/scro-proxy` and `ghcr.io/dsfaccini/scro-gate` container images with keyless Cosign signatures and build provenance attestations, plus a Railway template tracking the `release` branch.
- **Signed iOS v1 alerts & silent settlement (#4, #5, #11, #19, #22, #33):** Adds P-384/HPKE-sealed iOS v1 push notices, best-effort silent background settlement via `push-relay`, and scopes legacy push cleanup strictly to `notice_version = 0`.

### Also in this release

- **Hosting & VM image networking (#7, #8, #10, #12, #14, #15, #16, #17, #18):** Adds mandatory PROXY protocol v2 support for trusted routers, multi-NIC DHCP and metadata `/v1.json` wiring, dynamic Caddy certificates in `claim-relay`, and macOS bash 3.2 compatibility in `run-local.sh`.
- **Docs, site & CI (#3, #25, #32, #35, #36, #42, #43, #44, #45, #48):** Publishes `/terms/` and `/privacy/`, refreshes the interactive demo, homepage, and README for Two-Wall machine security and Pattern A approval reach, updates shared `scroDescription`, adds `agent_docs/machine-security.md`, adds the autonomous local rehearsal harness (`#36`), hardens CI for external fork PRs (`#25`, `#32`), and mutes `setup-uv` empty-workdir warnings in `cli-release.yml` (`#35`).

### Upgrade

`scro-host upgrade --apply` upgrades both processes and applies SQLite
migrations `0046`–`0050` (`grant_group_id`, `audit_history_indexes`,
`remembered_picks`, `hetzner_tracked_servers`, `audit_exports`). Unlock the
vault once after upgrading.

After upgrading the CLI (`@scro/cli` on npm, `scro` on PyPI, or the GitHub
Release archive), run `scro setup skill` on every agent machine. To switch a
macOS or Linux machine to hardware-bound token forwarding, run
`sudo scro setup forwarder --enroll --user NAME --vault URL` (existing
`scro setup env --connect` and earlier forwarder setups continue to work).

### Rollback

Never start a gate older than v0.12.0 on a database migrated to `0046`–`0050`:
gates since v0.10.0 refuse newer database schemas, and gates older than v0.10.0
do not check.

## v0.11.0 — 2026-12-20

### Highlights

- **Known-device confirmation (R21, #151):** Ties Vault sessions, approvals, and sensitive actions to verified passkey devices and enforces genesis/epoch admission ordering across the gate, proxy, and browser client. `GET /v1/wrapped-vault-keys` remains outside known-device enforcement; unwrapping a browser passkey's vault key still requires the authenticator's WebAuthn PRF output.
- **GitHub gate 1 MiB request bodies (#168, #145):** The GitHub gate reads request bodies up to 1 MiB whole (other gates keep the 64 KiB preview), so `gh release create` and `gh release edit` with up to GitHub's 125,000-character release notes receive a decision instead of a refusal. Notes longer than 65,536 characters display in consecutive signed parts on the approval page. Bodies over 1 MiB are still refused (except git and release asset uploads), and the refusal names the limit.
- **Ingress fence browser navigation page (#182):** When an ingress fence blocks a browser navigation, it serves a reloading page instead of a dead error response.
- **Deployment and Fly rerun fixes (#195):** Resolves shellcheck notices, guards missing `/etc/ufw` during host setup/upgrade, and matches Fly `raw_slug` accurately on reruns.
- **Logout documentation (#160):** Documents unsetting all four `gh` token environment variables, notes `--user`, and clarifies refresh-token handling when logging out.
- **Cloudflare email-sending zones (#171):** Classifies `GET /accounts/{account_id}/email/sending/zones` in the vendored Cloudflare catalog (called by Wrangler 4.169.0) so it is no longer denied as unknown.
- **VM image recipe v0 (`image/`, #170):** Adds the release raw disk image build recipe (GPT + ESP for UEFI/BIOS, read-only squashfs under `dm-verity`) and QEMU boot test; keeps first-boot `setup_code` proxy output off the serial console.
- **Fly read-only billing reads (#189):** Allows read-only billing endpoints on Fly.io (`C-fly-billing-reads`).

### Security fixes since v0.10.0

- **Vault access:** Protected Vault data and private approval details require a current passkey sign-in (#99). The Vault clears protected review details when that sign-in expires.
- **Passkeys:** You can cancel a pending passkey removal while the Vault is locked. An unlocking passkey can also remove an approve-only passkey while the Vault is locked; that removal takes effect immediately for signing and approvals, and the next unlock applies both changes before any other change.
- **Approval review:** The Vault shows the request's destination and scope before you tap (#93), distinguishes caller-supplied text from facts retrieved for review and flags important omitted fields (#112), and explains when a GitHub Actions secret value is hidden from review (#125). API JSON responses carry `no-store` so a signed policy version is never masked by a stale read (#188).
- **GitHub authorization:** Live requests and dry runs use only the GitHub credentials available to the calling machine for that request (#109, #115). Branch freezes stay in force when scro cannot verify the GitHub state needed to lift them.
- **Hetzner grants:** A server-creation grant applies to the exact request body you approved.
- **CLI setup and token forwarder:** Setup keeps proxy credentials out of Git credential helpers (#84) and updates the proxy CA bundle atomically (#95). Token forwarders support CA refresh mode without minting a new machine token (#136). Setup docs treat the `setup_code` log line as a secret until setup finishes (#166).

### Also in this release

- **Managed CLI shims:** Added optional managed shims for GitHub (#130), AWS (#131), Google Cloud (#135), Wrangler (#137), Hetzner Cloud (#140), and E2B (#127), plus the `e2b` API preset (#121).
- **Policy ceremonies & CLI ergonomics:** Policy ceremonies allow 30 minutes to be read and tapped (#186); `scro key replace` lists credential IDs when omitted (#165); `scro doctor` detects `gh` 2.108 refreshable logins without rotating them (#163); policy commands and MCP tools accept a gate selector; `scro-host` serves an agent update notice during upgrades (#132).
- **iOS push & Android web app:** Added the iOS push relay (#76), APNs gate notices (#101), Active presentation for original iOS push alerts (#148), and the Android web app install page (#126).
- **Public repo boundary & site:** Added the standalone `scro setup` page (#91), redesigned homepage/deploy page (#123), and removed unreleased commercial documentation from the public tree (#124).
- **Fly & Cloudflare fixes:** Checks each Fly app by exact name before creating it; reads a service environment's bindings and subdomain status as the Worker read (#187); CLI release registry check waits for npm platform tarballs to serve (#67/#68).

### Upgrade

`scro-host upgrade --apply` stops the old gate process, restarts the proxy
process and only then starts the new gate, so unlock the vault once. Never run
an older gate or proxy process beside the new gate. The new gate's first start
ends every pending approval, and every Fly and AWS grant and unused Fly and AWS
approval, before it serves: the agent's next try asks again, with this
version's review. Never start a gate older than v0.10.0 on the upgraded
database: an older gate does not refuse a database a newer gate wrote.

For by-hand Compose upgrades, use `gate/deploy/compose.yml` from the new tag.
A stale Compose file that passes empty Fence or admission-key paths still fails
startup. Fenced installs also use `gate/deploy/admission-fence/compose.r21.yml`.

scro's setup clears inherited Git credential helpers for the env file's proxy
URL. After upgrading the CLI, run `scro run -- scro setup env` to refresh the
env file, `scro setup skill` on every agent machine, and `scro doctor` to look
for saved copies and possible proxy CA certificates in a keychain or trust
store.

### Rollback

Never start a gate older than v0.10.0 on the upgraded database. On a fenced
install, follow the pre-R21 cold-restore policy cleanup guard before rolling
back below v0.11.0.

## v0.10.0 — 2026-12-12

**Words:** a machine is where agents work. Its capability token is now its machine token, its agent id its machine name, and a JWT trust a cloud job. The vault page, the gate app, the CLI, the proxy's refusals and the agent skill use these words. Commands, flags and wire names keep theirs, such as `--agent`, `--for` and `agent_id`.

**Cloud jobs:**

- **Sign in with no stored token:** a GitHub Actions job, a GitLab CI pipeline, or another workload whose platform signs it a JWT trades that JWT for an ephemeral token. Add a cloud job on the vault page under **Machines**, then **Cloud jobs**: it pins the claims a JWT must carry and the credentials the job may use. Adding one takes a passkey that unlocks.
- **Lifetime:** an ephemeral token lasts the lifetime its cloud job was signed with, past the JWT's own expiry too. A lock, a restart or removing the cloud job ends it, and its refusals say to exchange a new JWT.
- **Runs:** each GitHub Actions run, its re-runs included, and each GitLab pipeline sees and waits on only its own approvals. A block can stop one run or every run.
- **Names:** a cloud job and a machine never share a name.

**Approvals:**

- **Unshown fields:** an approval lists under "Not shown here" each field the request sends that the page does not show, and warns that approving sends them unseen. This covers Hetzner Cloud server creates and renames, GitHub deployments and the body of a request an ask rule matched. An ask with more than 16 such fields is denied, and the agent is told to send fewer.
- **The request you saw:** a tap approves only the request its page showed. When the agent changed the request meanwhile, the page says so and asks for a new tap.
- **Stop asking** drafts a rule that also covers the next requests like this one, such as tags that match `v*`, a named AWS target, a Cloudflare zone or DNS type, or a Fly.io app, instead of one value or the whole account.
- **Blocking moves to the vault page:** an approval no longer blocks its agent. It links to its machine or cloud job, whose card blocks it.
- **Session labels:** approvals and History show the label `scro run --label` set, as text scro did not check.

**Vault page:**

- **Machines tab:** the Tokens tab is now Machines, with the sub-tabs Machines and Cloud jobs. Add machine replaces Mint token. Renew, edit and delete are icons, and Renew opens a dial of lifetimes. A tap that deletes for good has a red approve button. The Vault tab has the sub-tabs Status and Proxy CA.
- **Block a machine:** its block icon blocks a machine, a cloud job or one run for an hour, and the proxy process refuses each of its requests that would use a credential. Starting a block takes no passkey; lifting it early takes a passkey that unlocks.
- **Machines that use it:** under a credential's pencil, one tap changes which machines use it. Giving it to a machine takes a passkey that unlocks.
- **Replace proxy CA:** on Proxy CA, one tap of a passkey that unlocks puts in a new P-384 CA, with no restart. Machine tokens stay valid; each machine needs the new CA command.
- **Search** the stored credentials by service, host, placeholder, folder, label or id.
- **Folders:** a move names its destination, and Move stays off until you pick one. A credential's folder icon moves that credential alone.
- **Store a key** and **Change credentials** open as pages, and an eye shows a pasted secret.
- **Settings:** Text size and Black passkey buttons move to a Settings sheet. Extend and Lock stay at the top on every tab.
- **Passkey offers** lead with their code. An offered passkey's name shows as text scro did not check.
- **Mint notes:** storing rules that let agents mint a secret that works without scro shows an amber line for each such route, with how long the secret works.

**Gate app:**

- **Policy page:** each category folds into a card with its count of asks. The menu links Policy and Proposals.
- **Review changes:** in a JSON policy editor, a review that fails shows in the draft bar, by its button. When the policy changed under the draft, Reload reads it again and keeps the draft.
- **Logo:** the brackets mark replaces the shield on the gate app's, the vault page's and the docs' icons.

**CLI:**

- **Apps that ignore `HTTPS_PROXY`:** `scro setup gateway` installs a loopback gateway, `scro gateway`, as a launch agent on macOS or systemd user units on Linux. A GUI or launchd app calls its local base URL with a placeholder, and holds no real key, machine token or proxy CA.
- **Token forwarder:** `sudo scro setup forwarder --user NAME` keeps the machine token under an OS user of its own, so agents hold only a forwarder secret that works on this machine. Pick **Token forwarder** among the vault page's setup lines. It is opt-in.
- **`scro doctor`** lists bypasses, not only real tokens: credentials in git's config and in MCP configs, GitHub SSH remotes, submodules and rewrites, remote MCP servers that reach a gated service without a placeholder, and Terraform tokens. It reads the MCP configs of more agent harnesses. It exits 2 only on a bypass. It prints what it cannot tell is a bypass as a note, with exit 0, and `--json` lists notes apart. Run it in each project folder the agents work in.
- **`scro key add --for NAME`** with a name the vault does not know offers to add that machine: one tap adds it, one stores the key. `--new-agent` skips the question.
- **`--wizard`** asks for a command's values one at a time, never for a count. `scro key add --wizard` asks for the preset first, then only what it needs, with the vault's machines as a list.
- **`scro key presets`** lists the presets `scro key add` takes. `scro key add` at a terminal asks for a missing `--label`.
- **`scro run --label NAME`**, or `SCRO_SESSION_LABEL`, labels the requests of one session on approvals and History. A label never matches a policy rule.
- **`scro whoami`** says a 401 may mean a missing permission, and that later requests succeeded when they did.
- **Colors:** the CLI prints only colors that read on a light and on a dark background.
- **Hidden prompt:** a key typed right after another prompt no longer shows on screen.
- **Downloads:** each GitHub release carries the CLI's binary for each platform, with SHA256SUMS.

**WebSockets:**

- **Sockets:** OpenAI, Gemini, xAI, DeepInfra and ElevenLabs keys stored without a gate carry those providers' realtime, Live API and Responses WebSockets. The key rides the handshake only, and the provider's frames are scrubbed. A socket closes when its token, credential or rules stop allowing it, when the vault locks, or after 10 minutes with no traffic. A machine token holds up to 32 sockets.
- **Client secrets:** an agent may mint an OpenAI, xAI or ElevenLabs realtime client secret that lives 10 minutes at most.
- **OpenAI calls:** WebRTC calls go through. SIP calls are refused.
- **Rules:** an allow rule carries a socket only with the method `WEBSOCKET`. A deny or ask rule of any method covers an upgrade on its path.
- **Deny notes:** a refusal by a preset's deny rule says why and what to do instead.

**Claude Code:**

- **Every login:** an API key (`anthropic`) or a `claude setup-token` token can sit in the vault. A browser login passes through untouched, while the vault is locked too.
- **Other machines' traffic:** a key stored for some machines no longer intercepts other machines' traffic to its host: they get a blind tunnel. A host whose credential has a gate or ask rules stays intercepted for every machine.

**Presets:** `claude-code` (`CLAUDE_CODE_OAUTH_TOKEN`), for a `claude setup-token` token, which reaches only the Messages API and its token count, and Vultr (`VULTR_API_KEY`), with destructive deletes, halts and restores asking and IAM, key and console routes denied. The vault page checks a Vultr key before it stores it.

**GitHub:** a 403 for a permission the vaulted token lacks names the credential, the permission and the token's edit page.

**Cloudflare:** a Worker's settings and route writes preselect a 15-minute grant on the Worker, so a `wrangler deploy` takes one tap per action.

**Railway:** scro advises a workspace token first, and an account token only for the CLI's commands Railway refuses to a workspace token.

**Self-host and docs:** a guide for Google Cloud, on a Compute Engine VM. The docs are at https://scro.dev, with new guides: sign in from GitHub Actions without a stored token, keep API keys out of Claude Code, and approve a git push or a deploy from your phone.

**Security:**

- **Approve-only passkeys:** a passkey that only approves no longer signs a policy version or lifts a block or a frozen branch early.
- **Requests under way:** a request that waited on the gate, your approval or its body no longer gets the credential after its machine token was revoked or expired, the credential was taken off it, or the vault locked.
- **Joined approvals:** a different request that joined an approval no longer goes through on the tap for the request the page showed.
- **Hidden body:** an approval for a service without a gate of its own says when the request has a body it doesn't show.
- **Paths:** the Hetzner Cloud and generic gates read a path as the proxy process does, so a Hetzner Cloud path spelled another way no longer skips an ask.
- **Blocks:** a blocked machine's requests no longer use a key for a service without a gate.
- **Cloud-internal addresses:** the proxy process refuses the addresses Azure and IBM Cloud keep inside their clouds, and more reserved IPv6 ranges.

**Also hardened**, with no advisory:

- **Other names of a gated host:** a request to a gated host under another of its names no longer skips its gate.
- **Passkey offers:** a name someone else wrote on a passkey offer no longer reads as scro's words.

**Limits:** a client that sends no byte of a body for 2 minutes gets 408. When the vault locks while the gate holds a request, the request fails with 503 and goes nowhere, and its approval stays unspent.

**Fixes:** Review changes on the Hetzner Cloud policy works again. A streamed upload the provider answers early no longer hangs. Closing a dialog on the vault page keeps the page where it was and gives the focus back.

**Upgrade:**

- **Unlock once:** the gate and the proxy process restart.
- **No way back:** this release adds a gate migration and raises the proxy's state version. `scro-host upgrade --rollback` refuses to go back to v0.9.0; fix forward. On Railway and Fly.io, a v0.9.0 proxy process refuses the state this release writes. From this release on, the gate process refuses to start on a database a newer release migrated.
- **Host kit:** the upgrade says the host kit changed. Its one new host setting is for a Google Compute Engine VM: there, run `sudo scro-host install` after `--apply`. It removes Google's guest environment, so `gcloud compute ssh` and metadata SSH keys stop working and the admin key is the only way in. `scro-host check` lists those packages. On any other VM it has nothing new to apply.
- **Machines in Azure or IBM Cloud:** run `scro setup env`, which `scro run` does on its own, so `NO_PROXY` sends those clouds' internal addresses around the proxy process, which now refuses them.
- **Keys stored before:** an OpenAI, Gemini, xAI, DeepInfra or ElevenLabs key without a gate carries WebSockets after **Apply it to** on its row.
- **Scripts:** the proxy's refusals say `scro: machine token` where they said `scro: capability token`. A CLI from this release reads both.

## v0.9.0 — 2026-12-08

**Presets:** Refuseless (`REFUSELESS_API_KEY`), with its top-ups blocked, and OrcaRouter (`ORCAROUTER_API_KEY`). The vault page checks a key of either before it stores it.

**Gate app:**

- **Now** has three tabs, Waiting, Allowed and Blocked, each with its count.
- **Policy page:** a rule's mode and a trash can sit at its row's end. Deleting a rule offers Undo for 5 seconds. Edit is a button at the bottom right.
- **One look** across every view: hairline cards on a light canvas, no colored card edges.

**Vault page:**

- **Text size**, on this device.
- **Delete** moves into a credential's pencil menu.
- **Approvals:** a key icon marks only the buttons that ask for your passkey, and "Deny on scro" sits under them.
- **Same network:** its warning is amber.

**Search engines:** the gate app and the vault page ask search engines not to index them.

**Upgrade:**

- **Unlock once:** the gate and the proxy process restart.
- **Rollback:** `scro-host upgrade --rollback` goes back to v0.8.0.

## v0.8.0 — 2026-12-08

**CLI:**

- **Commands as a noun, then a verb:** `scro key list|add|replace|request|names|release|import`, `scro approval list|wait|withdraw`, `scro vault wait`, `scro policy show|actions|check|propose|proposals`, `scro branch unfreeze` and `scro token request`. `whoami`, `run`, `doctor`, `skill`, `mcp` and `setup` stay as they were. The old names still work this release.
- **`scro key list`** lists the credentials this machine's token holds: id, service, label and placeholder names.
- **`--table`** prints `key list`, `approval list`, `policy actions` and `policy proposals` as a table.
- **An older proxy process:** `scro key add --for`, `scro key replace` and `scro key release` work against one, or say to upgrade scro on the scro VM.

**Keys and certificates:**

- **Post-quantum key sealing:** `scro key add` and `scro key replace` seal a key to the proxy process with HPKE MLKEM768-X25519, and with P-256 against an older proxy process. The vault page and `scro key import` stay on P-256 until browsers support ML-KEM.
- **P-384 certificates:** a new proxy CA and every certificate the proxy process issues use ECDSA P-384. An install from before v0.8.0 keeps its P-256 CA until `sudo scro-host rotate`, then Copy the CA command on each agent machine.

**Hetzner Cloud:** creating a server asks. Its grant, or Stop asking, covers the one server name, as for a delete.

**Gate app:**

- **Now and approvals** take the vault page's look, and no card has a colored edge.
- **Tabs** show each view's name. The page after a decision starts with the last one, linked to it.
- **Settings** in the menu: the text size, on this device, and Now's After a decision.
- **Policy page:** the search, the gate, the version and Edit share one row.
- **Vault page on a phone:** the time left, Extend and Lock stay beside the brand.

**Upgrade:**

- **Unlock once:** the proxy process restarts.
- **Rollback:** `scro-host upgrade --rollback` goes back to v0.7.0, until you rotate the CA: a proxy process before v0.8.0 does not start with a P-384 CA.
- **Scripts:** move to the new command names before a later release drops the old ones.

## v0.7.0 — 2026-12-07

**Railway:**

- **A gate for Railway:** every call the `railway` CLI makes to Railway's API is decided per action. Reads go through; writes, deploys, logs and reads of variable values ask; minting a token, granting access, moving or publishing a project and destroying a project, volume or workspace are locked.
- **Keys:** `railway` stores a workspace or account token, `railway-project` a project token. A capability token holds one of them, never both.
- **Asks:** a call waits 50 seconds for your tap. Approving `railway up` preselects a 15-minute grant on that service.
- **Doctor:** `scro doctor` names Railway tokens, the CLI's login, an SSH host for Railway and a Railway MCP server, each of which skips the gate.

**Fly.io:**

- **A gate for Fly.io:** flyctl's calls to `api.fly.io`, the Machines API and `registry.fly.io` are decided per action. Reads, logs and image uploads go through; writes, `fly machine exec` and reads of secret values ask; minting a token, WireGuard peers and SSH certificates, granting access and destroying an app, an org or a Postgres cluster are locked. Remote builders are denied: build with BuildKit through scro, or deploy a built image.
- **Asks:** a call waits 90 seconds. A `fly deploy` asks once, with a 15-minute grant on the whole app picked.
- **Pushes:** image layers stream through the proxy with no size cap.
- **Rules:** name an org by its slug. `personal` reads as unknown.
- **Doctor:** `scro doctor` names Fly.io tokens, flyctl's login and its WireGuard keys.

**More services:**

- **Hetzner Cloud:** deleting or renaming a server asks; every other call the key's rules allow goes through. A delete's grant, or Stop asking, covers one server name, so a test loop that deletes and recreates a server need not ask each time.
- **Ask rules:** a key with no gate of its own, such as Tailscale's, can carry ask rules, and each request that matches one asks you. Deleting or expiring a Tailscale device asks instead of failing.
- **Presets:** DeepInfra. Mistral keys also reach the routes Mistral Vibe uses.

**Approvals:**

- **Approval groups:** when one agent asks 2 to 10 times for the same action on the same repo, "Approve all" approves each once with one tap. The vault page lists every request above the button.
- **Words:** an approval's heading names the operation, such as "Delete an Actions repository secret". GitHub approvals show what matters, such as a new repo's visibility or a gist's files. A changed value shows as a word diff.
- **AWS, Google Cloud and Cloudflare:** approvals offer "This request only", "Requests like this, until …" and "Requests like this, from now on".
- **Stop asking** names every condition its rule keeps, such as the one tag of a tag push.
- **Withdraw:** an agent takes back its own approval request with `scro withdraw`.

**Vault page:**

- **Redesign:** a lighter page built for the phone. Approve is green and every other passkey tap blue, or black with "Black passkey buttons" on the Vault tab. A tall view fills the screen, and back or the edge swipe leaves it. Replace is now Edit secret, and Edit names Edit placeholders.
- **Key hints:** each credential shows the last 4 characters of its key and the provider's id for it where there is one: the AWS access key id, the Google service account, the GitHub login, the Cloudflare token id.
- **Key check:** before the store tap, the page checks a GitHub, Cloudflare, AWS, Hetzner Cloud or model provider key with read-only calls, and warns when it fails.
- **Deleting a credential** takes it off every token that lists it.
- **Narrowing:** a passkey that only approves can take credentials off a token. Adding one still needs a passkey that unlocks.

**Keys and setup:**

- **`scro key`:** `scro key add`, `scro key request` and `scro key names` replace `add-key`, `request-key` and `request-names`, which still work this release. `scro key replace <credential id>` rotates a stored key in place: its id, rules, placeholders, tokens and policies stay.
- **Labels:** `scro key add` requires `--label`, which tells keys of one service apart. A mistyped `--for` gets a pick list of the vault's agent ids.
- **Several keys of one service:** `--env NAME` gives a key its own placeholder names, so one machine holds two keys of a service, picked by the placeholder a request carries. `scro key names` asks you to rename a credential's placeholders.
- **A token's keys:** `scro release-key` takes a credential off this machine's token, with no tap. `scro key request <credential id>` asks you to add a stored one.
- **Setup at a hidden prompt:** `scro setup env --connect` reads the setup line the vault page copies and empties the clipboard, so the capability token stays out of the process list and shell history. `--proxy` and `--ca-sha256` are refused.
- **One env file per token:** a second token on a machine gets `~/.config/scro/env.<agent id>`, and `scro run --agent ID` loads it.
- **Lowercase agent ids:** minting refuses capitals. Tokens minted with them keep working, shown in lowercase. The mint form suggests the ids already in use.
- **`scro whoami`** lists this token's credentials, when a provider last refused one, and whether the vault holds the GitHub credentials the policy reads with.
- **Refusals:** when the proxy refuses the CLI with 407, the CLI prints why, such as an expired token. GitHub's GraphQL rate limit reads as a spent limit, not a missing target.

**Policy:**

- **High-impact changes:** an agent's proposal can allow a high-impact action, drop a gate or merge label, or drop a chatops command or change how it matches. Such a proposal holds that one change, in red, and you sign it only after you tick that you reviewed it. Policy links that drafted a change are gone: every suggestion is a proposal.
- **Read credential:** an agent can propose a new GitHub credential for the policy's reads when the old one was deleted. The policy page marks, and a notice names, a GitHub credential the policy uses that the vault no longer holds.
- **Loopholes:** `scro policy` prints each rule's loophole warning, as the policy page shows it.
- **Chatops:** a command found only inside a longer word, such as a path, still asks, and the agent's message names the word.

**Upgrades and restarts:**

- **Planned restarts:** `scro-host upgrade` builds the new images first and prints which processes restart. `--apply` restarts only what changed, and stops the gate before the proxy. The lock alert says "Locked by the upgrade to v0.7.0"; a restart no upgrade announced tells you to find out why before you unlock.
- **Rollback:** `scro-host upgrade --rollback` puts the previous tree and images back with no build. It refuses when the newer release changed the gate's database or the proxy's state. `scro-host status` shows each process's health and version.
- **Approvals across a restart:** a request that waited for you ends once you unlock, and the agent's next try asks again. One you approved that the agent had not sent yet gets its 15 minutes again from the unlock.
- **Agents wait:** after a restart's lock, an agent tells you once, waits with `scro wait`, then sends the request again. Only a lock you made stops their work.
- **Fetch lists:** a change to them alone reloads the proxy process without a restart, so the vault stays unlocked.

**Recovery:** a start-over ends every grant, pending approval and unused approval of the old vault.

**Self-host:** a guide for Railway. The Fly.io guide is checked on a live deployment. `SCRO_PROXY_PROXY_PORT` sets the proxy port agent machines use when a platform maps another one. An opt-in layer trims memory on a small VM. The images no longer declare a volume: mount one at `/data` when you run one without compose.

**Cloudflare and AWS:** a Worker with containers or Queues deploys through the gate, and each container step gets a grant. Workers AI takes any model's input, so a new model no longer waits for a scro release. The AWS gate knows botocore 1.44.15's operations; STS `GetScopedCredentials`, which returns credentials, is locked.

**Security:**

- **Working directory:** the CLI up to v0.6.0 loaded the `.env` files of the directory it ran in, which `scro run` passed to its command, and ran a `bunfig.toml` preload from there.
- **gh logout:** since gh 2.106.0, `gh auth logout` revokes the token at GitHub, a copy in the vault included. `scro doctor`, the vault page and the setup docs now give `env -u GH_TOKEN gh auth logout --no-revoke`. If GitHub calls through scro fail with 401 after a logout, store a new token. `scro import` no longer hands gh's own token to the vault page: store a new fine-grained token instead.

**Upgrade:**

- **Unlock once:** the proxy process restarts.
- **The proxy and the gate together:** the proxy signs agent calls differently, so a pair from different releases answers every agent call with 401. `scro-host upgrade` upgrades both. On Railway and Fly.io, deploy every service from the same commit, then import the fetch lists again.
- **No way back:** this release adds gate migrations, and the proxy writes its state at a version v0.6.0's proxy refuses to load. `scro-host upgrade --rollback` refuses to go back; fix forward.
- **This upgrade** runs v0.6.0's `scro-host upgrade` and `--apply`, so the staged build and the restart plan start with the next one.
- **Host kit:** run `sudo scro-host install` after `--apply`. It refuses while the admin's or the agent user's `authorized_keys` holds an RSA key: add an Ed25519 or ECDSA key first. On a tailnet VM, run `sudo tailscale set --snat-subnet-routes=false`; `scro-host check` fails until you do.
- **CLI before a second token:** CLI 0.6.0 and older know only `~/.config/scro/env`. Setting up a second token with one replaces the first token's file, and its `scro run` starts every agent with the first token. Upgrade the CLI on a machine before you set up another token there. A new setup line needs `scro setup env --connect`, which 0.6.0 lacks.
- **Keys stored before:** a Hetzner Cloud key skips the new gate until Edit rules or Edit secret. A Tailscale key gets the new ask rules from Apply on its row. A Mistral key reaches Vibe's routes after Edit rules or Edit secret. A key shows its hint after Edit secret.
- **Scripts:** move to `scro key add`, `scro key request` and `scro key names`, and add `--label` to `scro key add`.

## v0.6.0 — 2026-11-30

**Cloudflare:**

- **A gate for Cloudflare:** every call `cf`, Wrangler or a script makes to `api.cloudflare.com` is decided per action. Configuration reads go through; writes, data reads and reads that answer a secret ask; minting a credential, granting access and destroying a whole store are locked.
- **Asks:** a call waits 50 seconds for your tap, then fails in Cloudflare's error format with the approval to wait on. Approving a Worker deploy, a D1 export or a tail preselects a short grant for the calls that follow on that Worker or database.
- **Uploads:** Workers asset uploads and Pages uploads go through with the upload token Cloudflare issued for them.
- **Tokens:** `scro cloudflare token-url --permission dns:edit` prints Cloudflare's token page with the permissions picked. `scro request-key cloudflare --permission …` asks you for such a token.
- **Storing a key:** pick "Ask me before changes" or "Let agents do what this token allows", which allows every action on the token's account that is not locked.
- **Keys stored before this release** keep working without the gate, with a notice on the vault page. Replace or Edit rules gives them the gate.
- **Doctor:** `scro doctor` names `cf` and Wrangler logins, Cloudflare's global key and cloudflared's origin certificate.

**Google Cloud:**

- **Keys:** the vault holds a Google root, an `authorized_user` or `service_account` file. The proxy trades it for access tokens, so no Google token reaches the agent machine.
- **A gate for Google Cloud:** Vertex AI calls go through; data reads and writes, IAM and project changes ask; minting credentials and granting IAM on projects and service accounts are locked.
- **CLI:** `scro add-key gcp` stores a Google root, and `scro setup gcloud` points gcloud and the Google SDKs at it. `scro doctor` names real Google tokens.
- **Policy page:** Google Cloud and Cloudflare tabs.

**Keys:** `scro add-key custom` stores a key for a service with no preset, with the hosts, rules and placeholder you name.

**Security and limits:**

- **Vault page:** credentials, tokens, the audit log and credential offers list only in a browser that tapped a passkey there in the last 30 days.
- **Bodies:** the gate refuses a request body past its cap as it reads, chunked ones too. The proxy bounds the bodies it holds at once and answers 503 past that, to send again in a minute.
- **Go 1.27.4** for GO-2026-6859. The proxy never reached the race.

**Fixes:** git pushes that use `http.postBuffer` land. The seam takes plain http to a name under `.internal`, such as Railway's and Fly's private names.

**Upgrade:** the proxy process restarts, so unlock the vault once.

## v0.5.0 — 2026-11-27

**Security:**

- **Approve-only passkeys:** a passkey that only approves no longer mints, renews or replaces a token, changes a token's credentials or addresses, stores a credential, or changes a credential's rules.
- **Passkey changes wait:** with two or more passkeys that unlock, adding or removing a passkey waits 24 hours. Every device is told, and any passkey can cancel the change.
- **Rollback alert:** every device is alerted when the vault's files go back to an older state.
- **Notifications:** "Sign out everywhere" and Stop no longer silence your other devices.
- **ntfy:** an ntfy topic can require a token (`SCRO_GATE_NTFY_TOKEN`).

**Gate app:**

- **Now:** a page for what waits for you and what holds beyond your policy. History replaces Activity, and navigation moves to icons and a side panel.
- **One count:** everything waiting for you is counted once, on the app badge, the Now icon and the Now page, so a lost notification never loses a request.
- **Policy page:** redesigned with sub-tabs and a pencil to edit.
- **Denies:** a deny takes a second tap. A policy change can't be signed while a standing deny conflicts with it.
- **Speed:** smaller and compressed pages. Switching views no longer blanks or jumps the page.

**Policy:**

- **Security advisories:** named actions for advisories, and a rule condition for reruns of a tag's run.
- **Review author:** a rule condition for whose review is dismissed.
- **Allows for a while:** narrower ones end when a wider one covers them. Reruns of tag runs, fork runs and CodeQL runs stay out of them.

**CLI:**

- **Setup:** `scro setup env --proxy … --ca-sha256 …` sets up a machine from one short line. `scro setup skill` installs the agent skill, and `scro skill` prints it.
- **Settings:** scro's own commands read `~/.config/scro/env` themselves.

**Upgrade:** the proxy process restarts, so unlock the vault once. A downgrade below v0.5.0 fails to start once a passkey was added after the upgrade, or while a passkey change waits.

## v0.1.0 — 2026-11-25

**From cram**, scro's name before this release: a deployment in `/opt/cram` moves once. Copy scro to `/opt/scro`, run `sudo /opt/scro/gate/deploy/host/scro-host migrate-from /opt/cram`, mint every capability token again and revoke the old ones, then run `sudo scro-host migrate-from /opt/cram --finish` ([the steps](docs/rename-scro.md#migrating-a-running-deployment)).
