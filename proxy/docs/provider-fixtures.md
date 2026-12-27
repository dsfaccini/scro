# Offline provider response fixtures

`proxy/docs/testdata/provider_responses.json` holds sanitized, recorded-shape
HTTP responses for broad and unusual provider credentials. Tests replay these
responses with zero network access across both processes:

- `proxy/internal/keycheck/keycheck_test.go` — pre-store key verification
  against oversized (>64 KiB) unpaginated Cloudflare responses, all-group
  Cloudflare tokens, user-scoped and zone-only Cloudflare tokens, truncated
  HTTP `200` bodies, and restricted/full/revoked ElevenLabs keys.
- `proxy/internal/proxy/elevenlabs_permission_test.go` — upstream `401`
  missing-permission tracking (`elevenLabsMissingPermission`) on ElevenLabs
  responses for `GET /v1/token` (consumed by `scro whoami`, whose terminal
  formatting is tested in `gate/apps/cli/src/cli.test.ts`).
- `proxy/e2e/browser/fakes.mjs` — pre-store verification upstreams in the
  vault page's headless Chromium check.
- `gate/packages/core/src/cloudflare/lookup.test.ts` and
  `gate/packages/core/src/cloudflare/store-choice.test.ts` — Cloudflare gate
  lookups and account listing against the same sanitized envelopes.

## Scenarios

| Scenario | Provider | What it covers |
| --- | --- | --- |
| `cf_heavy_account` | Cloudflare | Account token with Account Settings read, and edit on Workers Scripts, KV, R2 and D1, on a heavily populated account whose unpaginated `/workers/scripts` and `/r2/buckets` bodies exceed 64 KiB (`maxResponseBytes`), plus missing-permission `403`s and gate Worker/settings lookups. |
| `cf_all_groups` | Cloudflare | Account token with every permission group checked by `cfPermissionChecks` (Workers AI, Scripts, KV, R2, D1, Queues, Pages, Stream, Images, Account API Tokens, Account Settings, Zones, DNS) plus gate lookup routes including `404` code `10222` for an undeployed Worker. |
| `cf_user_scoped` | Cloudflare | User-owned token verified through `/user/tokens/verify` with Zone and DNS permissions and no account visibility (`403` on `/accounts`). |
| `cf_zone_only` | Cloudflare | Account-owned zone-only token where `/accounts` returns an empty list, `/user/tokens/verify` fails with `401`, and `/zones?per_page=1` reveals the owning account for `/accounts/{id}/tokens/verify`. |
| `cf_truncated_200` | Cloudflare | Active token whose `/workers/scripts` endpoint answers HTTP `200` with a JSON body cut off mid-array, exercising `cfEnvelopeFailDetail` diagnostics (also used by `cfFailDetail`). |
| `elevenlabs_restricted` | ElevenLabs | Restricted key lacking `models_read`: `GET /v1/models` answers `401` with `detail.status: "missing_permissions"` while permitted routes answer `200`. |
| `elevenlabs_full` | ElevenLabs | Unrestricted key answering `200` on `GET /v1/models`. |
| `elevenlabs_revoked` | ElevenLabs | Revoked or invalid key answering `401` with `detail.status: "invalid_api_key"`. |

## Sanitization contract

Offline fixture sanitization replaces real account identifiers, domains and
tokens with synthetic values before commit (distinct from runtime response
scrubbing, which replaces secrets with `[scro:redacted]`).

Every committed fixture must satisfy all of the following before commit:

- **Account and zone IDs:** synthetic 32-hex identifiers only
  (`023e105f4ecef8ad9ca31a8372d0c353` and `3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c`).
- **Domains:** RFC 2606 example domains only (`example.com`, `example.test`).
- **IP addresses:** RFC 5737 TEST-NET-2 addresses only (`198.51.100.0/24`).
- **Credentials and tokens:** never commit a real token; use synthetic fixture
  keys prefixed `cf_fixture_` or `sk_fixture_`.
- **Names and emails:** generic synthetic labels only (`Example Account`,
  `example-worker-001`, `redacted@example.test`).
- **Provenance:** every file records `recorded_at` (`YYYY-MM-DD`) and `source`
  (`synthetic-recorded-shape` or `recorded-sanitized`).

`node proxy/scripts/provider-fixtures.mjs --check` automatically enforces
`recorded_at`, `source`, the >64 KiB sizes of `cf_heavy_account`'s
`/workers/scripts` and `/r2/buckets` bodies, `cf_fixture_`/`sk_fixture_`
scenario token prefixes, example-only email domains, and `198.51.100.x` IPv4
addresses. When refreshing from a live capture, `--scrub` rewrites emails and
non-`198.51.100.x` IPv4 addresses and rejects common prefixed secrets, while
account/zone IDs, personal domains, display names, and unprefixed tokens (such
as raw Cloudflare bearer tokens) must be replaced manually before running
`--check` and `node scripts/check-public-hygiene.mjs`.

## Refresh and verification

Verify that `proxy/docs/testdata/provider_responses.json` matches the generator
and passes the automated invariants:

```sh
node proxy/scripts/provider-fixtures.mjs --check
```

Regenerate the deterministic offline fixtures after adding a scenario or
updating a provider response shape:

```sh
node proxy/scripts/provider-fixtures.mjs --write
```

When refreshing from a live scratch account kept only for fixtures (never a
production account), capture raw responses outside the repository, replace
account/zone IDs, domains, names, and tokens with the synthetic values above,
run the sanitizer and hygiene guard, and update `recorded_at`:

```sh
node proxy/scripts/provider-fixtures.mjs --scrub /tmp/raw-responses.json /tmp/sanitized.json
node scripts/check-public-hygiene.mjs
```

Whenever `gate/` tests read a new file under `proxy/docs/testdata/`, keep its
path in `.github/workflows/gate-ci.yml`.
