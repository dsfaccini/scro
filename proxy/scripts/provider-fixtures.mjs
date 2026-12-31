#!/usr/bin/env node
// Generates, checks, or scrubs proxy/docs/testdata/provider_responses.json.
// Zero external dependencies; makes zero network calls.
//
// Usage:
//   node proxy/scripts/provider-fixtures.mjs --write
//   node proxy/scripts/provider-fixtures.mjs --check
//   node proxy/scripts/provider-fixtures.mjs --scrub <raw.json> <out.json>

import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const here = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(here, "..", "..")
const fixturePath = path.join(repoRoot, "proxy", "docs", "testdata", "provider_responses.json")

const CF_API = "https://api.cloudflare.com/client/v4"
const ACCOUNT_ID = "023e105f4ecef8ad9ca31a8372d0c353"
const ZONE_ID = "3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c"
const RECORD_ID = "372e67954025e0ba6aaa6d586b9e0b59"
const WORKER_V2_ID = "e8f70fdbc8b1fb0b8ddb1af166186758"

const cfOK = (result, extra = {}) =>
  JSON.stringify({
    result,
    success: true,
    errors: [],
    messages: [],
    ...extra,
  })

const cfErr = (code, message) =>
  JSON.stringify({
    result: null,
    success: false,
    errors: [{ code, message }],
    messages: [],
  })

const jsonResp = (status, body) => ({
  status,
  content_type: "application/json",
  body,
})

function buildHeavyWorkerScripts() {
  const scripts = []
  for (let i = 1; i <= 165; i++) {
    const num = String(i).padStart(3, "0")
    scripts.push({
      id: `example-worker-${num}`,
      etag: `${num.repeat(21).slice(0, 64)}`,
      handlers: ["fetch"],
      compatibility_date: "2026-11-01",
      compatibility_flags: ["nodejs_compat"],
      usage_model: "standard",
      logpush: false,
      placement: { mode: "smart" },
      tail_consumers: null,
      created_on: "2026-01-15T00:00:00.000Z",
      modified_on: "2026-12-01T12:00:00.000Z",
      last_deployed_from: "wrangler",
      migration_tag: `v${num}`,
      tags: ["example-env", "example-service"],
    })
  }
  return cfOK(scripts)
}

function buildHeavyR2Buckets() {
  const buckets = []
  for (let i = 1; i <= 480; i++) {
    const num = String(i).padStart(3, "0")
    buckets.push({
      name: `example-assets-bucket-${num}`,
      creation_date: "2026-01-15T00:00:00.000Z",
      location: "weur",
      jurisdiction: "default",
      storage_class: "Standard",
    })
  }
  return cfOK({ buckets })
}

function buildFixture() {
  const heavyWorkersBody = buildHeavyWorkerScripts()
  const heavyR2Body = buildHeavyR2Buckets()
  if (Buffer.byteLength(heavyWorkersBody, "utf8") <= 64 * 1024) {
    throw new Error(`heavy workers fixture must exceed 64 KiB (got ${Buffer.byteLength(heavyWorkersBody, "utf8")})`)
  }
  if (Buffer.byteLength(heavyR2Body, "utf8") <= 64 * 1024) {
    throw new Error(`heavy R2 fixture must exceed 64 KiB (got ${Buffer.byteLength(heavyR2Body, "utf8")})`)
  }

  const zoneObj = {
    id: ZONE_ID,
    name: "example.com",
    status: "active",
    paused: false,
    type: "full",
    account: { id: ACCOUNT_ID, name: "Example Account" },
  }

  const dnsRecordObj = {
    id: RECORD_ID,
    zone_id: ZONE_ID,
    zone_name: "example.com",
    name: "api.example.com",
    type: "A",
    content: "198.51.100.4",
    proxied: true,
    ttl: 1,
  }

  const workerSettingsObj = {
    bindings: [
      { type: "secret_text", name: "API_KEY" },
      { type: "kv_namespace", name: "CACHE", namespace_id: "0f2ac74b498b48028cb68387c421e279" },
      { type: "r2_bucket", name: "ASSETS", bucket_name: "example-assets-001" },
      { type: "d1", name: "DB", id: "4a8b0c2d-1e3f-4a5b-8c7d-9e0f1a2b3c4d" },
      { type: "durable_object_namespace", name: "ROOMS", class_name: "Room" },
    ],
    compatibility_date: "2026-11-01",
    logpush: false,
  }

  const workerV2Obj = {
    id: WORKER_V2_ID,
    name: "example-worker-001",
    created_on: "2026-01-15T00:00:00.000Z",
    updated_on: "2026-12-01T12:00:00.000Z",
  }

  const authError = jsonResp(403, cfErr(10000, "Authentication error"))
  const invalidTokenError = jsonResp(401, cfErr(10000, "Invalid access token"))

  return {
    comment:
      "Sanitized offline provider response fixtures for broad and unusual credentials. Replayed with zero network access across proxy/internal/keycheck/keycheck_test.go, proxy/internal/proxy/elevenlabs_permission_test.go, proxy/e2e/browser/fakes.mjs, gate/packages/core/src/cloudflare/lookup.test.ts, and gate/packages/core/src/cloudflare/store-choice.test.ts. Verify with `node proxy/scripts/provider-fixtures.mjs --check` (see proxy/docs/provider-fixtures.md).",
    recorded_at: "2026-12-26",
    source: "synthetic-recorded-shape",
    sanitization_contract: {
      account_ids: `Synthetic 32-hex ID (${ACCOUNT_ID})`,
      zone_ids: `Synthetic 32-hex ID (${ZONE_ID})`,
      domains: "RFC 2606 domains only (example.com, example.test)",
      ips: "RFC 5737 TEST-NET-2 addresses only (198.51.100.0/24)",
      tokens: "Synthetic fixture placeholders prefixed cf_fixture_ or sk_fixture_",
      names: "Generic synthetic names (Example Heavy Account, Example Account, example-worker-001)",
    },
    scenarios: {
      cf_heavy_account: {
        provider: "cloudflare",
        description:
          "Cloudflare account token with Account Settings read, and edit on Workers Scripts, KV, R2 and D1, on a heavily populated account (>64 KiB unpaginated /workers/scripts and /r2/buckets payloads).",
        token: "cf_fixture_heavy_account_000000",
        account_id: ACCOUNT_ID,
        account_name: "Example Heavy Account",
        permissions: [
          { key: "account_settings", type: "read" },
          { key: "workers_scripts", type: "edit" },
          { key: "workers_kv_storage", type: "edit" },
          { key: "workers_r2", type: "edit" },
          { key: "d1", type: "edit" },
        ],
        responses: {
          [`GET ${CF_API}/accounts?per_page=1`]: jsonResp(
            200,
            cfOK([{ id: ACCOUNT_ID, name: "Example Heavy Account", type: "standard" }], {
              result_info: { page: 1, per_page: 1, count: 1, total_count: 1 },
            }),
          ),
          [`GET ${CF_API}/accounts`]: jsonResp(
            200,
            cfOK([{ id: ACCOUNT_ID, name: "Example Heavy Account", type: "standard" }], {
              result_info: { page: 1, per_page: 20, count: 1, total_count: 1 },
            }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/tokens/verify`]: jsonResp(
            200,
            cfOK({ id: "11111111111111111111111111111111", status: "active" }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}`]: jsonResp(
            200,
            cfOK({
              id: ACCOUNT_ID,
              name: "Example Heavy Account",
              type: "standard",
              settings: { enforce_twofactor: true },
              created_on: "2025-01-01T00:00:00.000Z",
            }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts`]: jsonResp(200, heavyWorkersBody),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/storage/kv/namespaces?per_page=1`]: jsonResp(
            200,
            cfOK([{ id: "0f2ac74b498b48028cb68387c421e279", title: "example-kv-001" }], {
              result_info: { page: 1, per_page: 1, count: 1, total_count: 140 },
            }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/r2/buckets?per_page=1`]: jsonResp(
            200,
            cfOK(
              {
                buckets: [
                  {
                    name: "example-assets-bucket-001",
                    creation_date: "2026-01-15T00:00:00.000Z",
                    location: "weur",
                    jurisdiction: "default",
                    storage_class: "Standard",
                  },
                ],
              },
              { result_info: { cursor: "example-cursor-001", per_page: 1 } },
            ),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/r2/buckets`]: jsonResp(200, heavyR2Body),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/d1/database?per_page=1`]: jsonResp(
            200,
            cfOK(
              [
                {
                  uuid: "4a8b0c2d-1e3f-4a5b-8c7d-9e0f1a2b3c4d",
                  name: "example-db-001",
                  version: "production",
                },
              ],
              { result_info: { page: 1, per_page: 1, count: 1, total_count: 45 } },
            ),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/ai/models/search?per_page=1`]: authError,
          [`GET ${CF_API}/zones?per_page=1`]: authError,
          [`GET ${CF_API}/zones/${ZONE_ID}`]: authError,
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts/example-worker-001/settings`]: jsonResp(
            200,
            cfOK(workerSettingsObj),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/workers/${WORKER_V2_ID}`]: jsonResp(
            200,
            cfOK(workerV2Obj),
          ),
        },
      },

      cf_all_groups: {
        provider: "cloudflare",
        description:
          "Full all-group Cloudflare account token covering every check in cfPermissionChecks plus gate lookup routes.",
        token: "cf_fixture_all_groups_000000",
        account_id: ACCOUNT_ID,
        account_name: "Example All-Groups Account",
        permissions: [
          { key: "workers_ai", type: "read" },
          { key: "workers_scripts", type: "edit" },
          { key: "workers_kv_storage", type: "edit" },
          { key: "workers_r2", type: "edit" },
          { key: "d1", type: "edit" },
          { key: "queues", type: "edit" },
          { key: "page", type: "edit" },
          { key: "stream", type: "edit" },
          { key: "images", type: "edit" },
          { key: "account_api_tokens", type: "read" },
          { key: "account_settings", type: "read" },
          { key: "zone", type: "read" },
          { key: "dns", type: "edit" },
        ],
        responses: {
          [`GET ${CF_API}/accounts?per_page=1`]: jsonResp(
            200,
            cfOK([{ id: ACCOUNT_ID, name: "Example All-Groups Account", type: "standard" }], {
              result_info: { page: 1, per_page: 1, count: 1, total_count: 1 },
            }),
          ),
          [`GET ${CF_API}/accounts`]: jsonResp(
            200,
            cfOK([{ id: ACCOUNT_ID, name: "Example All-Groups Account", type: "standard" }], {
              result_info: { page: 1, per_page: 20, count: 1, total_count: 1 },
            }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/tokens/verify`]: jsonResp(
            200,
            cfOK({ id: "22222222222222222222222222222222", status: "active" }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}`]: jsonResp(
            200,
            cfOK({
              id: ACCOUNT_ID,
              name: "Example All-Groups Account",
              type: "standard",
              settings: { enforce_twofactor: true },
            }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/ai/models/search?per_page=1`]: jsonResp(
            200,
            cfOK([{ id: "cf-ai-model-1", name: "@cf/meta/llama-3.1-8b-instruct" }], {
              result_info: { page: 1, per_page: 1, count: 1, total_count: 60 },
            }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts`]: jsonResp(
            200,
            cfOK([{ id: "example-api", etag: "a".repeat(64), handlers: ["fetch"] }]),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/storage/kv/namespaces?per_page=1`]: jsonResp(
            200,
            cfOK([{ id: "0f2ac74b498b48028cb68387c421e279", title: "example-kv" }], {
              result_info: { page: 1, per_page: 1, count: 1, total_count: 4 },
            }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/r2/buckets?per_page=1`]: jsonResp(
            200,
            cfOK(
              {
                buckets: [{ name: "example-assets", creation_date: "2026-01-15T00:00:00.000Z", location: "weur" }],
              },
              { result_info: { per_page: 1 } },
            ),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/d1/database?per_page=1`]: jsonResp(
            200,
            cfOK([{ uuid: "4a8b0c2d-1e3f-4a5b-8c7d-9e0f1a2b3c4d", name: "example-db" }], {
              result_info: { page: 1, per_page: 1, count: 1, total_count: 2 },
            }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/queues?per_page=1`]: jsonResp(
            200,
            cfOK([{ queue_id: "9b1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f", queue_name: "example-queue" }], {
              result_info: { page: 1, per_page: 1, count: 1, total_count: 1 },
            }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/pages/projects?per_page=1`]: jsonResp(
            200,
            cfOK([{ id: "example-pages-id", name: "example-site", subdomain: "example-site.pages.dev" }], {
              result_info: { page: 1, per_page: 1, count: 1, total_count: 1 },
            }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/stream?limit=1`]: jsonResp(
            200,
            cfOK([{ uid: "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d", status: { state: "ready" } }]),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/images/v1?per_page=1`]: jsonResp(
            200,
            cfOK({ images: [{ id: "example-image-1", filename: "logo.png" }] }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/tokens?per_page=1`]: jsonResp(
            200,
            cfOK([{ id: "22222222222222222222222222222222", name: "scro", status: "active" }], {
              result_info: { page: 1, per_page: 1, count: 1, total_count: 3 },
            }),
          ),
          [`GET ${CF_API}/zones?per_page=1`]: jsonResp(
            200,
            cfOK([zoneObj], { result_info: { page: 1, per_page: 1, count: 1, total_count: 2 } }),
          ),
          [`GET ${CF_API}/zones/${ZONE_ID}/dns_records?per_page=1`]: jsonResp(
            200,
            cfOK([dnsRecordObj], { result_info: { page: 1, per_page: 1, count: 1, total_count: 12 } }),
          ),
          [`GET ${CF_API}/zones/${ZONE_ID}`]: jsonResp(200, cfOK(zoneObj)),
          [`GET ${CF_API}/zones/${ZONE_ID}/dns_records/${RECORD_ID}`]: jsonResp(200, cfOK(dnsRecordObj)),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts/example-api/settings`]: jsonResp(
            200,
            cfOK(workerSettingsObj),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts/example-first-deploy/settings`]: jsonResp(
            404,
            cfErr(10222, "This Worker has no versions, which means this Worker has no content or versioned settings."),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/workers/${WORKER_V2_ID}`]: jsonResp(
            200,
            cfOK(workerV2Obj),
          ),
        },
      },

      cf_user_scoped: {
        provider: "cloudflare",
        description:
          "User-owned Cloudflare token verified via /user/tokens/verify with Zone and DNS permissions and no account visibility.",
        token: "cf_fixture_user_scoped_000000",
        permissions: [
          { key: "zone", type: "read" },
          { key: "dns", type: "edit" },
        ],
        responses: {
          [`GET ${CF_API}/accounts?per_page=1`]: authError,
          [`GET ${CF_API}/accounts`]: authError,
          [`GET ${CF_API}/user/tokens/verify`]: jsonResp(
            200,
            cfOK({ id: "33333333333333333333333333333333", status: "active" }),
          ),
          [`GET ${CF_API}/zones?per_page=1`]: jsonResp(
            200,
            cfOK([zoneObj], { result_info: { page: 1, per_page: 1, count: 1, total_count: 1 } }),
          ),
          [`GET ${CF_API}/zones/${ZONE_ID}/dns_records?per_page=1`]: jsonResp(
            200,
            cfOK([dnsRecordObj], { result_info: { page: 1, per_page: 1, count: 1, total_count: 3 } }),
          ),
          [`GET ${CF_API}/zones/${ZONE_ID}`]: jsonResp(200, cfOK(zoneObj)),
          [`GET ${CF_API}/zones/${ZONE_ID}/dns_records/${RECORD_ID}`]: jsonResp(200, cfOK(dnsRecordObj)),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts/example-api/settings`]: authError,
        },
      },

      cf_zone_only: {
        provider: "cloudflare",
        description:
          "Account-owned zone-only Cloudflare token: /accounts returns empty list, /user/tokens/verify fails 401, /zones reveals owning account for /accounts/{id}/tokens/verify.",
        token: "cf_fixture_zone_only_000000",
        account_id: ACCOUNT_ID,
        account_name: "Example Account",
        permissions: [
          { key: "zone", type: "read" },
          { key: "dns", type: "edit" },
        ],
        responses: {
          [`GET ${CF_API}/accounts?per_page=1`]: jsonResp(
            200,
            cfOK([], { result_info: { page: 1, per_page: 1, count: 0, total_count: 0 } }),
          ),
          [`GET ${CF_API}/accounts`]: jsonResp(
            200,
            cfOK([], { result_info: { page: 1, per_page: 20, count: 0, total_count: 0 } }),
          ),
          [`GET ${CF_API}/user/tokens/verify`]: invalidTokenError,
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/tokens/verify`]: jsonResp(
            200,
            cfOK({ id: "44444444444444444444444444444444", status: "active" }),
          ),
          [`GET ${CF_API}/zones?per_page=1`]: jsonResp(
            200,
            cfOK([zoneObj], { result_info: { page: 1, per_page: 1, count: 1, total_count: 1 } }),
          ),
          [`GET ${CF_API}/zones/${ZONE_ID}/dns_records?per_page=1`]: jsonResp(
            200,
            cfOK([dnsRecordObj], { result_info: { page: 1, per_page: 1, count: 1, total_count: 3 } }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts`]: authError,
          [`GET ${CF_API}/zones/${ZONE_ID}`]: jsonResp(200, cfOK(zoneObj)),
          [`GET ${CF_API}/zones/${ZONE_ID}/dns_records/${RECORD_ID}`]: jsonResp(200, cfOK(dnsRecordObj)),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts/example-api/settings`]: authError,
        },
      },

      cf_truncated_200: {
        provider: "cloudflare",
        description:
          "Active Cloudflare token whose /workers/scripts response is cut off mid-JSON with HTTP 200, exercising cfEnvelopeFailDetail diagnostics (also shared by cfFailDetail).",
        token: "cf_fixture_truncated_200_000000",
        account_id: ACCOUNT_ID,
        account_name: "Example Account",
        permissions: [{ key: "workers_scripts", type: "read" }],
        responses: {
          [`GET ${CF_API}/accounts?per_page=1`]: jsonResp(
            200,
            cfOK([{ id: ACCOUNT_ID, name: "Example Account", type: "standard" }]),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/tokens/verify`]: jsonResp(
            200,
            cfOK({ id: "55555555555555555555555555555555", status: "active" }),
          ),
          [`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts`]: jsonResp(
            200,
            '{"result":[{"id":"example-worker-001","etag":"truncated',
          ),
        },
      },

      elevenlabs_restricted: {
        provider: "elevenlabs",
        description:
          "Restricted ElevenLabs API key lacking models_read: GET /v1/models answers 401 with detail.status missing_permissions while permitted routes answer 200.",
        token: "sk_fixture_elevenlabs_restricted_000000",
        responses: {
          "GET https://api.elevenlabs.io/v1/models": jsonResp(
            401,
            JSON.stringify({
              detail: {
                status: "missing_permissions",
                message: "The API key you used is missing the permission models_read to execute this operation.",
              },
            }),
          ),
          "GET https://api.elevenlabs.io/v1/voices": jsonResp(
            200,
            JSON.stringify({
              voices: [{ voice_id: "EXAVITQu4vr4xnSDxMaL", name: "Example Voice", category: "premade" }],
            }),
          ),
        },
      },

      elevenlabs_full: {
        provider: "elevenlabs",
        description: "Unrestricted ElevenLabs API key answering 200 on GET /v1/models.",
        token: "sk_fixture_elevenlabs_full_000000",
        responses: {
          "GET https://api.elevenlabs.io/v1/models": jsonResp(
            200,
            JSON.stringify([
              {
                model_id: "eleven_multilingual_v2",
                name: "Eleven Multilingual v2",
                can_do_text_to_speech: true,
              },
            ]),
          ),
        },
      },

      elevenlabs_revoked: {
        provider: "elevenlabs",
        description: "Revoked or invalid ElevenLabs API key answering 401 with detail.status invalid_api_key.",
        token: "sk_fixture_elevenlabs_revoked_000000",
        responses: {
          "GET https://api.elevenlabs.io/v1/models": jsonResp(
            401,
            JSON.stringify({
              detail: {
                status: "invalid_api_key",
                message: "Invalid API key",
              },
            }),
          ),
        },
      },
    },
  }
}

// Scrub a live-recorded fixture JSON file before committing it.
function scrubText(text) {
  let out = text
  // Replace email addresses.
  out = out.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "redacted@example.test")
  // Replace IPv4 addresses outside RFC 5737 TEST-NET-2 (198.51.100.x).
  out = out.replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, (m, a, b, c) =>
    a === "198" && b === "51" && c === "100" ? m : "198.51.100.1",
  )
  // Refuse raw Bearer or xi-api-key live secrets if present in a recording.
  if (/(?:sk_[a-f0-9]{32,}|cf_[A-Za-z0-9_-]{32,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/i.test(out)) {
    throw new Error("scrub failed: detected unredacted secret-like token in recording")
  }
  return out
}

function verifyScrubInvariants(rawText) {
  const parsed = JSON.parse(rawText)
  if (!parsed.recorded_at || !/^\d{4}-\d{2}-\d{2}$/.test(parsed.recorded_at)) {
    throw new Error("fixture missing YYYY-MM-DD recorded_at")
  }
  if (parsed.source !== "synthetic-recorded-shape" && parsed.source !== "recorded-sanitized") {
    throw new Error(`unexpected fixture source: ${parsed.source}`)
  }
  const heavyWorkers = parsed.scenarios?.cf_heavy_account?.responses?.[`GET ${CF_API}/accounts/${ACCOUNT_ID}/workers/scripts`]
  if (!heavyWorkers || Buffer.byteLength(heavyWorkers.body, "utf8") <= 64 * 1024) {
    throw new Error("cf_heavy_account /workers/scripts fixture must exceed 64 KiB")
  }
  const heavyR2 = parsed.scenarios?.cf_heavy_account?.responses?.[`GET ${CF_API}/accounts/${ACCOUNT_ID}/r2/buckets`]
  if (!heavyR2 || Buffer.byteLength(heavyR2.body, "utf8") <= 64 * 1024) {
    throw new Error("cf_heavy_account /r2/buckets fixture must exceed 64 KiB")
  }
  for (const [name, sc] of Object.entries(parsed.scenarios || {})) {
    if (typeof sc.token !== "string" || (!sc.token.startsWith("cf_fixture_") && !sc.token.startsWith("sk_fixture_"))) {
      throw new Error(`scenario ${name} token must use cf_fixture_ or sk_fixture_ prefix`)
    }
  }
  // Ensure no real emails or non-RFC-5737 IPs appear anywhere in the fixture.
  const emails = rawText.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []
  for (const email of emails) {
    if (!email.endsWith("@example.com") && !email.endsWith("@example.test")) {
      throw new Error(`unsanitized email found: ${email}`)
    }
  }
  const ips = rawText.match(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g) || []
  for (const ip of ips) {
    if (!ip.startsWith("198.51.100.")) {
      throw new Error(`non-TEST-NET-2 IP found: ${ip}`)
    }
  }
}

const args = process.argv.slice(2)
const mode = args[0]

if (mode === "--write") {
  const json = JSON.stringify(buildFixture(), null, 2) + "\n"
  verifyScrubInvariants(json)
  fs.writeFileSync(fixturePath, json, "utf8")
  console.log(`wrote ${path.relative(repoRoot, fixturePath)} (${Buffer.byteLength(json, "utf8")} bytes)`)
} else if (mode === "--check") {
  const actual = fs.readFileSync(fixturePath, "utf8")
  const expected = JSON.stringify(buildFixture(), null, 2) + "\n"
  verifyScrubInvariants(actual)
  if (actual !== expected) {
    console.error(`${path.relative(repoRoot, fixturePath)} is out of date; run: node proxy/scripts/provider-fixtures.mjs --write`)
    process.exit(1)
  }
  console.log(`ok: ${path.relative(repoRoot, fixturePath)} matches generator and scrub invariants`)
} else if (mode === "--scrub") {
  const [inFile, outFile] = args.slice(1)
  if (!inFile || !outFile) {
    console.error("usage: node proxy/scripts/provider-fixtures.mjs --scrub <raw.json> <out.json>")
    process.exit(2)
  }
  const raw = fs.readFileSync(inFile, "utf8")
  const scrubbed = scrubText(raw)
  verifyScrubInvariants(scrubbed)
  fs.writeFileSync(outFile, scrubbed, "utf8")
  console.log(`scrubbed ${inFile} -> ${outFile}`)
} else {
  console.error("usage: node proxy/scripts/provider-fixtures.mjs (--write | --check | --scrub <raw.json> <out.json>)")
  process.exit(2)
}
