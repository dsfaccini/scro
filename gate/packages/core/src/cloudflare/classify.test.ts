/**
 * The Cloudflare classifier (`classify.ts`, `read.ts`): every operation
 * classifies through a request built from its template; each action of the
 * table classifies from a real request, as `cf` and Wrangler send it; each
 * split and body reader; the headers and query of §7.6 and §8.3; and the
 * hostile inputs of `docs/design/cloudflare.md` §14 step 2.
 */
import { assert, describe, it } from "@effect/vitest"
import headersFile from "../../../../../proxy/docs/testdata/cloudflare_headers.json"
import { Result } from "effect"
import { type CloudflareActionName, cloudflareActionNames, cloudflareActions } from "./actions"
import {
  type CloudflareAction,
  type CloudflareClassification,
  classifyCloudflareCall,
  cloudflareOtherSettings,
  cloudflareRecordLookupCap,
  cloudflareSecuritySettings,
} from "./classify"
import { handRows } from "./hand-rows"
import { cloudflareModel } from "./models.gen"
import { operationAction } from "./operation-actions"
import { cloudflareDeclaredHeaders } from "./read"
import { unlistedZoneSettings } from "./upkeep"
import { A, account, api, call, form, formHeaders, metadata, module, realRequests, type Sent, Z, zone } from "./requests.fixture"

const classify = (sent: Sent) => classifyCloudflareCall(call(sent))

const classified = (sent: Sent): CloudflareClassification => {
  const out = classify(sent)
  if (Result.isFailure(out)) throw new Error(`${sent.method} ${sent.url}: ${out.failure.code}: ${out.failure.message}`)
  return out.success
}

const refused = (sent: Sent): string => {
  const out = classify(sent)
  if (Result.isSuccess(out)) throw new Error(`${sent.method} ${sent.url} classified as ${out.success.actions.map((a) => a.action).join(", ")}`)
  return out.failure.code
}

const actionsOf = (sent: Sent): ReadonlyArray<CloudflareActionName> => classified(sent).actions.map((a) => a.action)
const only = (sent: Sent): CloudflareAction => {
  const { actions } = classified(sent)
  assert.strictEqual(actions.length, 1, `${sent.method} ${sent.url}`)
  const [a] = actions
  if (a === undefined) throw new Error("no action")
  return a
}


// ---------------------------------------------------------------- every operation

/** The template with each `{name}` as a distinct value no literal holds, and `{name+}` as two segments. */
const instantiate = (template: string): string => {
  let i = 0
  return template.replaceAll(/\{[^}]+\}/g, (p) => (p.endsWith("+}") ? `v${i++}/w${i}` : `v${i++}`))
}

describe("every operation", () => {
  it("classifies a bodiless request built from its template to its row, or refuses what needs a body", () => {
    // These read their body to pick the action at all.
    const needsBody: Readonly<Record<string, string>> = {
      "scro:graphql": "missing-member",
      "zone-settings-edit-zone-settings-info": "missing-member",
      "dns-records-for-a-zone-batch-dns-records": "missing-member",
      "dns-records-for-a-zone-apply-dns-scan-results": "missing-member",
    }
    const off: Array<string> = []
    for (const op of [...cloudflareModel.operations, ...handRows]) {
      const out = classify({ method: op.method, url: `${api}${instantiate(op.template)}` })
      const pass = ("pass" in op && op.pass === true) || (op.security ?? []).some((s) => s === "assets_jwt" || s === "pages_upload_token")
      const want = pass ? "pass-route" : needsBody[op.id]
      if (Result.isFailure(out)) {
        if (out.failure.code !== want) off.push(`${op.id}: ${out.failure.code} ${out.failure.message}`)
        continue
      }
      if (want !== undefined) off.push(`${op.id}: classified, want ${want}`)
      if (out.success.operationId !== op.id) off.push(`${op.id}: matched ${out.success.operationId}`)
      const base = operationAction(op).action
      const got = out.success.actions.map((a) => a.action)
      // A delete without force, a setting by its path id: the split may move the base.
      const moved = op.template.startsWith("/zones/{zone_id}/settings/") && got[0] === "security.write"
      if (!moved && !got.includes(base)) off.push(`${op.id}: ${got.join(",")} not ${base}`)
    }
    assert.deepStrictEqual(off, [])
  })
})

// ---------------------------------------------------------------- every action


describe("every action", () => {
  it("has a real request in the table", () => {
    assert.deepStrictEqual(
      cloudflareActionNames.filter((a) => !realRequests.some(([want]) => want === a)),
      [],
    )
  })

  for (const [want, sent] of realRequests) {
    it(`classifies ${sent.method} ${sent.url.slice(api.length)} as ${want}`, () => {
      assert.include(actionsOf(sent), want)
    })
  }

  it("keys write.other by its operation", () => {
    const a = only({ method: "POST", url: `${A}/diagnostics/traceroute`, body: { targets: ["203.0.113.1"] } })
    assert.strictEqual(a.operation, "diagnostics-traceroute")
  })
})

// ---------------------------------------------------------------- targets

describe("targets", () => {
  it("names the account, the zone id and the zone lookup", () => {
    const a = only({ method: "GET", url: `${Z}/dns_records` })
    assert.strictEqual(a.zoneId, zone)
    assert.strictEqual(a.account, undefined)
    assert.deepStrictEqual(a.unresolved, ["zone"])
    assert.deepStrictEqual(a.lookups, [{ kind: "zone", zoneId: zone }])
    const b = only({ method: "GET", url: `${A}/workers/scripts` })
    assert.strictEqual(b.account, account)
    assert.deepStrictEqual(b.lookups, [])
    assert.strictEqual(only({ method: "GET", url: `${api}/user/tokens/verify` }).account, undefined)
  })

  it("names the resource of §8.4 from the first collection in the path", () => {
    const cases: ReadonlyArray<readonly [Sent, string]> = [
      [{ method: "GET", url: `${A}/workers/scripts/api/settings` }, "worker/api"],
      [{ method: "PUT", url: `${A}/workers/dispatch/namespaces/tenants/scripts/acme/secrets`, body: { name: "K", text: "v", type: "secret_text" } }, "worker/tenants/acme"],
      [{ method: "GET", url: `${A}/r2/buckets/assets` }, "bucket/default/assets"],
      [{ method: "GET", url: `${A}/r2/buckets/assets`, headers: { "cf-r2-jurisdiction": "eu" } }, "bucket/eu/assets"],
      [{ method: "GET", url: `${A}/event_notifications/r2/assets/configuration/queues/q1`, headers: { "cf-r2-jurisdiction": "eu" } }, "bucket/eu/assets"],
      [{ method: "GET", url: `${A}/storage/kv/namespaces/ns1/keys` }, "kv/ns1"],
      [{ method: "GET", url: `${A}/d1/database/db1` }, "d1/db1"],
      [{ method: "GET", url: `${A}/pages/projects/site/deployments` }, "project/site"],
      [{ method: "GET", url: `${A}/queues/q1` }, "queue/q1"],
      [{ method: "GET", url: `${A}/cfd_tunnel/t1/connections` }, "tunnel/t1"],
      [{ method: "GET", url: `${Z}/access/apps/app1/policies` }, "app/app1"],
      [{ method: "GET", url: `${A}/secrets_store/stores/s1/secrets` }, "store/s1"],
      [{ method: "POST", url: `${A}/ai/run/@cf/meta/llama-3.1-8b-instruct`, body: {} }, "model/@cf/meta/llama-3.1-8b-instruct"],
      [{ method: "POST", url: `${A}/containers/applications/app1/rollouts`, body: { strategy: "rolling" } }, "container/app1"],
      [{ method: "POST", url: `${A}/containers/registries/registry.cloudflare.com/credentials`, body: { expiration_minutes: 15, permissions: ["push", "pull"] } }, "registry/registry.cloudflare.com"],
      [{ method: "POST", url: `${A}/containers/applications`, body: { name: "app", configuration: {} } }, ""],
      [{ method: "GET", url: `${A}/tokens` }, ""],
      [{ method: "PUT", url: `${Z}/rulesets/phases/http_request_firewall_custom/entrypoint`, body: {} }, "ruleset-phase/http_request_firewall_custom"],
      [{ method: "PATCH", url: `${Z}/rulesets/rs_waf_block/rules/r_1`, body: {} }, "ruleset-rule/rs_waf_block/r_1"],
      [{ method: "PUT", url: `${Z}/rulesets/rs_waf_block`, body: {} }, "ruleset/rs_waf_block"],
      [{ method: "PUT", url: `${Z}/snippets/header_fix`, body: form([{ name: "metadata", content: JSON.stringify({ main_module: "fix.js" }) }]), headers: formHeaders }, "snippet/header_fix"],
      [{ method: "DELETE", url: `${Z}/workers/routes/rt_dev` }, "route/rt_dev"],
      [{ method: "PUT", url: `${Z}/workers/routes/rt_dev`, body: { pattern: "dev.example.com/*" } }, "route/rt_dev"],
      [{ method: "PUT", url: `${Z}/workers/routes/rt_dev`, body: { pattern: "dev.example.com/*", script: "" } }, "route/rt_dev"],
      [{ method: "POST", url: `${Z}/workers/routes`, body: { pattern: "dev.example.com/*", script: "" } }, ""],
      [{ method: "DELETE", url: `${A}/workers/domains/dom_1` }, "domain/dom_1"],
      [{ method: "PUT", url: `${Z}/logpush/jobs/42`, body: { enabled: true } }, "logpush/42"],
      [{ method: "PATCH", url: `${Z}/custom_hostnames/ch_1`, body: {} }, "custom-hostname/ch_1"],
      [{ method: "PUT", url: `${A}/gateway/rules/gw_1`, body: {} }, "gateway-rule/gw_1"],
      [{ method: "PATCH", url: `${Z}/firewall/access_rules/rules/fw_1`, body: {} }, "firewall-rule/fw_1"],
      [{ method: "PUT", url: `${Z}/pagerules/pr_1`, body: {} }, "pagerule/pr_1"],
      [{ method: "PUT", url: `${Z}/email/routing/rules/er_1`, body: {} }, "email-rule/er_1"],
      [{ method: "PUT", url: `${A}/access/policies/pol_1`, body: {} }, "access-policy/pol_1"],
      [{ method: "DELETE", url: `${A}/tokens/tok_1` }, "token/tok_1"],
      [{ method: "PUT", url: `${A}/cws/policies/cws_1`, body: {} }, "cws-policies/cws_1"],
      [{ method: "POST", url: `${A}/browser-rendering/script/sess_1`, body: {} }, "browser-rendering-script/sess_1"],
      [{ method: "DELETE", url: `${A}/access/users/u1/mfa_authenticators/a1` }, "access-users/u1/mfa_authenticators/a1"],
      [{ method: "DELETE", url: `${A}/access/users/u1/passkeys/a1` }, "access-users/u1/passkeys/a1"],
    ]
    for (const [sent, resource] of cases) assert.strictEqual(only(sent).resource, resource, sent.url)
    for (const emptyBody of [
      { method: "POST", url: `${A}/r2/buckets`, body: { name: "" } },
      { method: "PUT", url: `${A}/workflows/nightly`, body: { class_name: "Nightly", script_name: "" } },
    ]) {
      const a = only(emptyBody)
      assert.deepStrictEqual([a.resource, a.unknown], [undefined, ["resource"]], emptyBody.url)
    }
  })

  it("#223: pins every extra path parameter across all askable and ai.invoke operations without leaking model/", () => {
    const legacyPrefixes = /^(worker|bucket|kv|d1|project|queue|tunnel|app|store|model|container|registry)\//
    const paramsOf = (template: string): ReadonlyArray<string> =>
      [...template.matchAll(/\{([A-Za-z0-9_-]+)\+?\}/g)].map((m) => m[1] ?? "")
    const buildUrl = (template: string, mutateIdx: number): string => {
      let idx = 0
      return `${api}${template.replaceAll(/\{[^}]+\}/g, (p) => {
        if (p.endsWith("+}")) {
          const cur = idx++
          return cur === mutateIdx ? "@cf/meta/llama-3.1-bbb" : "@cf/meta/llama-3.1-aaa"
        }
        const name = p.slice(1, -1)
        if (name === "account_id") return account
        if (name === "zone_id") return zone
        const cur = idx++
        return cur === mutateIdx ? `v${cur}-bbb` : `v${cur}-aaa`
      })}`
    }
    const failures: Array<string> = []
    for (const op of [...cloudflareModel.operations, ...handRows]) {
      const { action } = operationAction(op)
      const meta = cloudflareActions[action]
      if (meta.locked || (meta.defaultMode !== "ask" && action !== "ai.invoke")) continue
      const pass = ("pass" in op && op.pass === true) || (op.security ?? []).some((s) => s === "assets_jwt" || s === "pages_upload_token")
      if (pass) continue
      const extra = paramsOf(op.template).filter((p) => p !== "account_id" && p !== "zone_id")
      if (extra.length === 0) continue
      const out = classify({ method: op.method, url: buildUrl(op.template, -1) })
      if (Result.isFailure(out)) {
        failures.push(`classify failed: ${action} ${op.method} ${op.template} (${op.id}): ${out.failure.code}`)
        continue
      }
      const [first] = out.success.actions
      if (first === undefined) continue
      if (first.resource === "") failures.push(`empty resource: ${action} ${op.method} ${op.template} (${op.id})`)
      if (first.resource?.startsWith("model/") === true && !op.template.includes("/ai/run/")) {
        failures.push(`unexpected model/ prefix: ${action} ${op.template} -> ${first.resource}`)
      }
      if (first.resource === undefined || first.resource === "" || legacyPrefixes.test(first.resource)) continue
      for (let i = 0; i < extra.length; i++) {
        const mutated = classify({ method: op.method, url: buildUrl(op.template, i) })
        if (Result.isFailure(mutated)) {
          failures.push(`mutated classify failed: ${action} ${op.method} ${op.template} (${op.id}): ${mutated.failure.code}`)
          continue
        }
        const [other] = mutated.success.actions
        if (other?.resource === first.resource) {
          failures.push(`unpinned param ${extra[i] ?? ""}: ${action} ${op.method} ${op.template} -> ${first.resource}`)
        }
      }
    }
    assert.deepStrictEqual(failures, [])
  })

  it("keeps an R2 object's key and a KV key beside the resource", () => {
    const o = only({ method: "GET", url: `${A}/r2/buckets/assets/objects/dir/sub/file.txt` })
    assert.deepStrictEqual([o.action, o.resource, o.object], ["data.read", "bucket/default/assets", "dir/sub/file.txt"])
    const k = only({ method: "GET", url: `${A}/storage/kv/namespaces/ns1/values/dir%2Fkey` })
    assert.deepStrictEqual([k.resource, k.key], ["kv/ns1", "dir/key"])
  })

  it("looks a Workers v2 Worker up by id", () => {
    const a = only({ method: "GET", url: `${A}/workers/workers/w-123/versions` })
    assert.strictEqual(a.resource, undefined)
    assert.deepStrictEqual(a.unresolved, ["resource"])
    assert.deepStrictEqual(a.lookups, [{ kind: "worker", account, workerId: "w-123" }])
  })

  it("reads a target the body names: an R2 bucket create, a zone create, a Workflow's script, a zone route's Worker", () => {
    assert.strictEqual(only({ method: "POST", url: `${A}/r2/buckets`, body: { name: "logs" }, headers: { "cf-r2-jurisdiction": "eu" } }).resource, "bucket/eu/logs")
    const z = only({ method: "POST", url: `${api}/zones`, body: { name: "Example.COM.", account: { id: account } } })
    assert.deepStrictEqual([z.zone, z.account], ["example.com", account])
    assert.strictEqual(only({ method: "PUT", url: `${A}/workflows/nightly`, body: { class_name: "Nightly", script_name: "jobs" } }).resource, "worker/jobs")
    assert.strictEqual(only({ method: "POST", url: `${Z}/workers/routes`, body: { pattern: "api.example.com/*", script: "api" } }).resource, "worker/api")
    assert.strictEqual(only({ method: "POST", url: `${Z}/workers/routes`, body: { pattern: "api.example.com/static/*" } }).resource, "")
  })

  it("reads zone_id for lookup and keeps unverified zone_name or hostname-only account routes unknown", () => {
    const routesWithZoneId = only({
      method: "PUT",
      url: `${A}/workers/scripts/api/routes`,
      body: [
        { pattern: "api.example.com/*", zone_id: zone, zone_name: "Example.COM." },
        { pattern: "www.example.com/*", zone_id: zone },
      ],
    })
    assert.deepStrictEqual(
      [routesWithZoneId.action, routesWithZoneId.zoneId, routesWithZoneId.zone, routesWithZoneId.unresolved, routesWithZoneId.unknown, routesWithZoneId.lookups, routesWithZoneId.routeZoneNames, routesWithZoneId.routeHosts],
      ["worker.route_write", zone, undefined, ["zone"], [], [{ kind: "zone", zoneId: zone }], ["example.com"], ["api.example.com", "www.example.com"]],
    )
    const changeset = only({
      method: "POST",
      url: `${A}/workers/scripts/api/domains/changeset?replace_state=true`,
      body: { origins: [{ hostname: "api.example.com", zone_id: zone }] },
    })
    assert.deepStrictEqual([changeset.zoneId, changeset.unresolved, changeset.lookups], [zone, ["zone"], [{ kind: "zone", zoneId: zone }]])
    const records = only({
      method: "PUT",
      url: `${A}/workers/scripts/api/domains/records`,
      body: { origins: [{ hostname: "api.example.com", zone_id: zone }] },
    })
    assert.deepStrictEqual([records.zoneId, records.unresolved, records.lookups], [zone, ["zone"], [{ kind: "zone", zoneId: zone }]])
    const domainUpdate = only({
      method: "PUT",
      url: `${A}/workers/domains`,
      body: { hostname: "api.example.com", zone_id: zone, service: "api" },
    })
    assert.deepStrictEqual([domainUpdate.zoneId, domainUpdate.unresolved, domainUpdate.lookups], [zone, ["zone"], [{ kind: "zone", zoneId: zone }]])

    // Conflicting, partial, or invalid zone_ids fail closed with bad-value so they cannot downgrade to unknown: ["zone"].
    const otherZone = "1".repeat(32)
    for (const body of [
      [{ pattern: "a.example.com/*", zone_id: zone }, { pattern: "b.other.com/*", zone_id: otherZone }],
      [{ pattern: "a.example.com/*", zone_id: zone }, { pattern: "b.other.com/*" }],
      [{ pattern: "a.example.com/*", zone_id: "../bad" }],
      [{ pattern: "a.example.com/*", zone_id: "" }],
      [{ pattern: "a.example.com/*", zone_id: "a".repeat(256) }],
      [{ pattern: "a.example.com/*", zone_id: zone, zone_name: "" }],
      [{ pattern: "a.example.com/*", zone_id: zone, zone_name: "bad/zone" }],
      [{ pattern: "a.example.com/*", zone_id: zone, zone_name: "example.com" }, { pattern: "b.other.com/*", zone_id: zone, zone_name: "other.com" }],
      [{ pattern: "victim.com/*", zone_id: zone, zone_name: "example.com" }],
      [{ pattern: "victim.com/*", zone_name: "example.com" }],
      [{ pattern: "*example.com/*", zone_name: "example.com" }],
      [{ pattern: "example.com@victim.com/*", zone_name: "example.com" }],
      [{ pattern: `${"a".repeat(260)}.example.com/*`, zone_name: "example.com" }],
      [{ pattern: "api.example.com/*", zone_name: "a".repeat(254) }],
      [{ pattern: "", zone_id: zone }],
    ]) {
      assert.strictEqual(refused({ method: "PUT", url: `${A}/workers/scripts/api/routes`, body }), "bad-value", JSON.stringify(body))
    }
    assert.strictEqual(
      refused({ method: "PUT", url: `${A}/workers/domains`, body: { service: "app-admin", hostname: "login.prod.example", zone_id: zone, zone_name: "" } }),
      "bad-value",
    )
    assert.strictEqual(
      refused({ method: "PUT", url: `${A}/workers/domains`, body: { service: "app-admin", hostname: "login.prod.example", zone_id: zone, zone_name: "bad/zone" } }),
      "bad-value",
    )
    assert.strictEqual(
      refused({ method: "PUT", url: `${A}/workers/scripts/api/domains/records`, body: { origins: [{ hostname: "victim.com", zone_name: "example.com" }] } }),
      "bad-value",
    )
    assert.strictEqual(
      refused({ method: "PUT", url: `${A}/workers/scripts/api/domains/records`, body: { origins: ["scro.dev"] } }),
      "bad-value",
    )

    // Consistent zone_name (without zone_id) is display text only and stays unknown.
    const byName = only({ method: "PUT", url: `${A}/workers/scripts/api/routes`, body: [{ pattern: "api.example.com/*", zone_name: "Example.COM." }] })
    assert.deepStrictEqual([byName.action, byName.zoneId, byName.zone, byName.unknown], ["worker.route_write", undefined, "example.com", ["zone"]])
    const wildcardByName = only({ method: "PUT", url: `${A}/workers/scripts/api/routes`, body: [{ pattern: "*.example.com/*", zone_name: "example.com" }] })
    assert.deepStrictEqual([wildcardByName.zone, wildcardByName.unknown], ["example.com", ["zone"]])

    // Valid entries without zone_id/zone_name or without host/entries keep zone unknown with no lookup.
    for (const sent of [
      { method: "PUT", url: `${A}/workers/scripts/api/routes`, body: [] },
      { method: "PUT", url: `${A}/workers/scripts/api/routes`, body: ["api.example.com/*"] },
      { method: "PUT", url: `${A}/workers/scripts/api/domains/records`, body: { origins: [{ hostname: "scro.dev" }] } },
      { method: "PUT", url: `${A}/workers/scripts/api/domains/records`, body: { origins: [] } },
      { method: "PUT", url: `${A}/workers/scripts/api/domains/records`, body: {} },
      { method: "PUT", url: `${A}/workers/domains`, body: { id: "dom-1", zone_name: "example.com" } },
      { method: "DELETE", url: `${A}/workers/domains/dom-1` },
    ]) {
      const a = only(sent)
      assert.deepStrictEqual([a.action, a.zoneId, a.zone, a.unknown, a.lookups], ["worker.route_write", undefined, undefined, ["zone"], []], `${sent.method} ${sent.url}`)
    }

    // Truncated body fails closed with body-not-read.
    const cut = classified({ method: "PUT", url: `${A}/workers/scripts/api/domains/records`, body: '{"origins":[{"hostname":"scro.dev', headers: { "content-type": "application/json" }, truncated: true })
    assert.deepStrictEqual([cut.actions[0]?.unknown, cut.findings], [["zone"], [{ kind: "body-not-read" }]])

    // Non-string zone/host fields or non-array origins are refused.
    assert.strictEqual(refused({ method: "PUT", url: `${A}/workers/scripts/api/domains/records`, body: { origins: [{ hostname: "scro.dev", zone_id: 123 }] } }), "bad-value")
    assert.strictEqual(refused({ method: "PUT", url: `${A}/workers/scripts/api/domains/records`, body: { origins: "scro.dev" } }), "bad-value")
    assert.strictEqual(refused({ method: "PUT", url: `${A}/workers/scripts/api/routes`, body: [{ pattern: "api.example.com/*", zone_name: 123 }] }), "bad-value")
  })

  it("#330: names a new Access app by the body's name, and leaves a name it cannot use unknown", () => {
    const create = (body: object, base = A, method = "POST", path = "") => {
      const a = only({ method, url: `${base}/access/apps${path}`, body: { type: "self_hosted", domain: "admin.example.com", ...body } })
      return [a.action, a.resource, a.unknown]
    }
    for (const name of ["app-admin", "Admin (staging)", "Büro", "a".repeat(255)]) {
      assert.deepStrictEqual(create({ name }), ["access.app_write", `access/${name}`, []], name)
    }
    for (const name of ["a/b", "a\\b", "app-*", "*", " app", "app ", " ", "a\nb", "a\u202eb", "a".repeat(256)]) {
      assert.deepStrictEqual(create({ name }), ["access.app_write", undefined, ["resource"]], JSON.stringify(name))
    }
    for (const body of [{}, { name: "" }]) assert.deepStrictEqual(create(body), ["access.app_write", "", []], JSON.stringify(body))
    assert.strictEqual(refused({ method: "POST", url: `${A}/access/apps`, body: { name: 7 } }), "bad-value")
    // An update names the app by its id, whatever name the body gives it.
    assert.deepStrictEqual(create({ name: "app-admin" }, A, "PUT", "/a1"), ["access.app_write", "app/a1", []])
  })

  it("#330: names the Worker a custom domain attaches to by the body's service", () => {
    const attach = (body: object) => {
      const a = only({ method: "PUT", url: `${A}/workers/domains`, body: { hostname: "admin.example.com", ...body } })
      return [a.action, a.resource, a.zoneId, a.unknown, a.unresolved]
    }
    assert.deepStrictEqual(attach({ zone_id: zone, service: "app-admin" }), ["worker.route_write", "worker/app-admin", zone, [], ["zone"]])
    assert.deepStrictEqual(attach({ zone_name: "example.com", service: "app-admin" }), ["worker.route_write", "worker/app-admin", undefined, ["zone"], []])
    for (const service of ["ns/app-admin", "app-*", "../app", "App", " app", "a".repeat(129)]) {
      assert.deepStrictEqual(attach({ zone_id: zone, service }), ["worker.route_write", undefined, zone, ["resource"], ["zone"]], service)
      assert.deepStrictEqual(attach({ service }), ["worker.route_write", undefined, undefined, ["zone", "resource"], []], service)
    }
    for (const body of [{}, { service: "" }]) assert.deepStrictEqual(attach({ zone_id: zone, ...body }), ["worker.route_write", "", zone, [], ["zone"]], JSON.stringify(body))
    assert.strictEqual(refused({ method: "PUT", url: `${A}/workers/domains`, body: { service: 7, zone_id: zone } }), "bad-value")
    const cut = only({ method: "PUT", url: `${A}/workers/domains`, body: '{"service":"app-admin","hostname":"', headers: { "content-type": "application/json" }, truncated: true })
    assert.deepStrictEqual([cut.resource, cut.unknown], [undefined, ["zone", "resource"]])
  })

  it("extracts a single accountTag or zoneTag from a GraphQL query and fails closed otherwise", () => {
    const gql = (body: object) => only({ method: "POST", url: `${api}/graphql`, body })
    const otherAccount = "9a7806061c88ada191ed06f989cc3dac"
    const otherZone = "1a2b3c4d5e6f708192a3b4c5d6e7f809"

    // Inline literals (viewer and top-level)
    const acctInline = gql({ query: `{ viewer { accounts(filter: { accountTag: "${account}" }) { d1QueriesAdaptiveGroups { count } } } }` })
    assert.deepInclude(acctInline, { action: "analytics.query", account, zoneId: undefined, zone: undefined, resource: "", unknown: [], unresolved: [], lookups: [] })

    // All 5 allowlisted non-zone account fields (direct and via inline/named fragments) stay unknown: []
    const allPure = gql({
      query: `query { viewer { accounts(filter: { accountTag: "${account}" }) { accountTag __typename d1QueriesAdaptiveGroups { count } ... on Account { d1AnalyticsAdaptiveGroups { count } } ...PureFrag } } } fragment PureFrag on Account { d1StorageAdaptiveGroups { max { databaseSizeBytes } } }`,
    })
    assert.deepInclude(allPure, { account, unknown: [], unresolved: [], lookups: [] })

    // Unlisted or zone-crossing fields under accounts (direct, mixed, multiple accounts selections, or via fragment) keep unknown: ["zone"]
    for (const query of [
      `{ viewer { accounts(filter: { accountTag: "${account}" }) { httpRequests1mGroups { sum { requests } } } } }`,
      `{ viewer { accounts(filter: { accountTag: "${account}" }) { workersInvocationsAdaptive { sum { requests } } } } }`,
      `{ viewer { accounts(filter: { accountTag: "${account}" }) { d1QueriesAdaptiveGroups { count } httpRequests1mGroups { sum { requests } } } } }`,
      `{ viewer { accounts(filter: { accountTag: "${account}" }) { d1QueriesAdaptiveGroups { count } ... on Account { firewallEventsAdaptive { action } } } } }`,
      `query { viewer { accounts(filter: { accountTag: "${account}" }) { d1QueriesAdaptiveGroups { count } ...Cross } } } fragment Cross on Account { httpRequests1mGroups { sum { requests } } }`,
      `query { viewer { accounts(filter: { accountTag: "${account}" }) { d1QueriesAdaptiveGroups { count } ... @include(if: false) { workersInvocationsAdaptive { sum { requests } } } } } }`,
      `{ viewer { a1: accounts(filter: { accountTag: "${account}" }) { d1QueriesAdaptiveGroups { count } } a2: accounts(filter: { accountTag: "${account}" }) { httpRequests1mGroups { sum { requests } } } } }`,
      `{ viewer { a1: accounts(filter: { accountTag: "${account}" }) { httpRequests1mGroups { sum { requests } } } a2: accounts(filter: { accountTag: "${account}" }) { d1QueriesAdaptiveGroups { count } } } }`,
    ]) {
      const a = gql({ query })
      assert.deepInclude(a, { account, zoneId: undefined, zone: undefined, unknown: ["zone"], unresolved: [], lookups: [] }, query)
    }

    // Nested zones/accounts under accounts or zones (direct, aliased, or via inline/named fragments/@skip) fail closed to unknown: ["account", "zone"]
    for (const query of [
      `{ viewer { accounts(filter: { accountTag: "${account}" }) { zones(filter: { zoneTag: "${zone}" }) { __typename } } } }`,
      `{ viewer { accounts(filter: { accountTag: "${account}" }) { z: zones { __typename } } } }`,
      `{ viewer { accounts(filter: { accountTag: "${account}" }) { accounts(filter: { accountTag: "${account}" }) { __typename } } } }`,
      `{ viewer { accounts(filter: { accountTag: "${account}" }) { ... on Account { zones(filter: { zoneTag: "${zone}" }) { __typename } } } } }`,
      `query { viewer { accounts(filter: { accountTag: "${account}" }) { ...NestedZ } } } fragment NestedZ on Account { zones(filter: { zoneTag: "${zone}" }) { __typename } }`,
      `{ viewer { accounts(filter: { accountTag: "${account}" }) { ... @skip(if: true) { zones { __typename } } } } }`,
      `{ viewer { zones(filter: { zoneTag: "${zone}" }) { accounts(filter: { accountTag: "${account}" }) { __typename } } } }`,
      `{ viewer { zones(filter: { zoneTag: "${zone}" }) { a: accounts { __typename } } } }`,
      `{ viewer { zones(filter: { zoneTag: "${zone}" }) { zones(filter: { zoneTag: "${zone}" }) { __typename } } } }`,
      `{ viewer { zones(filter: { zoneTag: "${zone}" }) { ... on Zone { accounts { accountTag } } } } }`,
      `query { viewer { zones(filter: { zoneTag: "${zone}" }) { ...NestedA } } } fragment NestedA on Zone { accounts { accountTag } }`,
    ]) {
      const a = gql({ query })
      assert.deepInclude(a, { account: undefined, zoneId: undefined, unknown: ["account", "zone"] }, query)
    }

    const zoneInline = gql({ query: `{ viewer { zones(filter: { zoneTag: "${zone}" }) { httpRequests1dGroups(limit: 7) { sum { requests } } } } }` })
    assert.deepInclude(zoneInline, { action: "analytics.query", account: undefined, zoneId: zone, zone: undefined, resource: "", unknown: [], unresolved: ["zone"], lookups: [{ kind: "zone", zoneId: zone }] })

    const topLevelAcct = gql({ query: `{ accounts(filter: { accountTag: "${account}" }) { __typename } }` })
    assert.deepInclude(topLevelAcct, { account, unknown: [], unresolved: [] })

    const topLevelZone = gql({ query: `{ zones(filter: { zoneTag: "${zone}" }) { __typename } }` })
    assert.deepInclude(topLevelZone, { zoneId: zone, unknown: [], unresolved: ["zone"] })

    // Variables, variable defaults, runtime override, and explicit null
    assert.strictEqual(
      gql({ query: "query ($a: string) { viewer { accounts(filter: { accountTag: $a }) { __typename } } }", variables: { a: account } }).account,
      account,
    )
    assert.strictEqual(
      gql({ query: `query ($a: string = "${account}") { viewer { accounts(filter: { accountTag: $a }) { __typename } } }` }).account,
      account,
    )
    assert.strictEqual(
      gql({ query: `query ($a: string = "${account}") { viewer { accounts(filter: { accountTag: $a }) { __typename } } }`, variables: { a: otherAccount } }).account,
      otherAccount,
    )
    assert.deepStrictEqual(
      gql({ query: `query ($a: string = "${account}") { viewer { accounts(filter: { accountTag: $a }) { __typename } } }`, variables: { a: null } }).unknown,
      ["account", "zone"],
    )
    assert.strictEqual(
      gql({ query: "query ($f: AccountFilter) { viewer { accounts(filter: $f) { __typename } } }", variables: { f: { accountTag: account } } }).account,
      account,
    )

    // Single-element *_in vs repeated same tag vs multi-element *_in
    assert.strictEqual(gql({ query: `{ viewer { accounts(filter: { accountTag_in: ["${account}"] }) { __typename } } }` }).account, account)
    assert.strictEqual(gql({ query: `{ viewer { accounts(filter: { accountTag_in: ["${account}", "${account}"] }) { __typename } } }` }).account, account)
    assert.strictEqual(gql({ query: `{ viewer { zones(filter: { zoneTag_in: ["${zone}"] }) { __typename } } }` }).zoneId, zone)
    assert.strictEqual(
      gql({ query: "query ($z: [string]) { viewer { zones(filter: { zoneTag_in: $z }) { __typename } } }", variables: { z: [zone] } }).zoneId,
      zone,
    )
    assert.deepStrictEqual(
      gql({ query: `{ viewer { accounts(filter: { accountTag_in: ["${account}", "${otherAccount}"] }) { __typename } } }` }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: `{ viewer { accounts(filter: { accountTag_in: [] }) { __typename } } }` }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: `{ viewer { accounts(filter: { accountTag: "${account}", accountTag_in: ["${otherAccount}"] }) { __typename } } }` }).unknown,
      ["account", "zone"],
    )
    assert.strictEqual(
      gql({ query: `{ viewer { accounts(filter: { accountTag: "${account}", accountTag_in: ["${account}"] }) { __typename } } }` }).account,
      account,
    )

    // Aliased fields: single alias extracts, conflicting aliases fail closed
    assert.strictEqual(gql({ query: `{ viewer { z: zones(filter: { zoneTag: "${zone}" }) { __typename } } }` }).zoneId, zone)
    assert.deepStrictEqual(
      gql({ query: `{ viewer { z1: zones(filter: { zoneTag: "${zone}" }) { __typename } z2: zones(filter: { zoneTag: "${otherZone}" }) { __typename } } }` }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: `{ v1: viewer { zones(filter: { zoneTag: "${zone}" }) { __typename } } v2: viewer { zones(filter: { zoneTag: "${otherZone}" }) { __typename } } }` }).unknown,
      ["account", "zone"],
    )

    // Fragments: same target ok, hidden second target (named or inline or @include(if: false)) fails closed, cycles fail closed without throwing
    assert.strictEqual(
      gql({ query: `query { viewer { ...F } } fragment F on viewer { zones(filter: { zoneTag: "${zone}" }) { __typename } }` }).zoneId,
      zone,
    )
    assert.deepStrictEqual(
      gql({ query: `query { viewer { zones(filter: { zoneTag: "${zone}" }) { __typename } ...F } } fragment F on viewer { zones(filter: { zoneTag: "${otherZone}" }) { __typename } }` }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: `query { viewer { zones(filter: { zoneTag: "${zone}" }) { __typename } ... on viewer { zones(filter: { zoneTag: "${otherZone}" }) { __typename } } } }` }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: `query { viewer { zones(filter: { zoneTag: "${zone}" }) { __typename } ... @include(if: false) { zones(filter: { zoneTag: "${otherZone}" }) { __typename } } } }` }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: "query { viewer { ...A } } fragment A on viewer { ...B } fragment B on viewer { ...A }" }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: "query { viewer { ...Missing } }" }).unknown,
      ["account", "zone"],
    )
    // Diamond DAG fragment succeeds without exponential work
    const diamond = gql({
      query: `query { viewer { ...A ...B } } fragment A on viewer { ...C } fragment B on viewer { ...C } fragment C on viewer { accounts(filter: { accountTag: "${account}" }) { __typename } }`,
    })
    assert.strictEqual(diamond.account, account)

    // Multi-operation document with operationName: extracts executed op only; missing/unknown/ambiguous fails closed
    const multi = `query A { viewer { accounts(filter: { accountTag: "${account}" }) { __typename } } } query B { viewer { accounts(filter: { accountTag: "${otherAccount}" }) { __typename } } }`
    assert.strictEqual(gql({ query: multi, operationName: "A" }).account, account)
    assert.strictEqual(gql({ query: multi, operationName: "B" }).account, otherAccount)
    assert.deepStrictEqual(gql({ query: multi }).unknown, ["account", "zone"])
    assert.deepStrictEqual(gql({ query: multi, operationName: "Missing" }).unknown, ["account", "zone"])
    assert.deepStrictEqual(gql({ query: multi, operationName: "" }).unknown, ["account", "zone"])
    assert.deepStrictEqual(
      gql({ query: `query A { viewer { accounts(filter: { accountTag: "${account}" }) { __typename } } } query A { viewer { accounts(filter: { accountTag: "${otherAccount}" }) { __typename } } }`, operationName: "A" }).unknown,
      ["account", "zone"],
    )

    // Mixed accounts + zones fails closed
    assert.deepStrictEqual(
      gql({ query: `{ viewer { accounts(filter: { accountTag: "${account}" }) { __typename } zones(filter: { zoneTag: "${zone}" }) { __typename } } }` }).unknown,
      ["account", "zone"],
    )

    // Missing filter, OR, AND, neq, duplicate filter key/arg, non-canonical/invalid tag, enum literal, unknown root/viewer fields, __schema all fail closed
    for (const query of [
      "{ viewer { zones { zoneTag } } }",
      "{ viewer { accounts { accountTag } } }",
      "{ viewer { __typename } }",
      `{ viewer { zones(filter: { OR: [{ zoneTag: "${zone}" }, { zoneTag: "${otherZone}" }] }) { __typename } } }`,
      `{ viewer { zones(filter: { AND: [{ zoneTag: "${zone}" }] }) { __typename } } }`,
      `{ viewer { zones(filter: { zoneTag_neq: "${zone}" }) { __typename } } }`,
      `{ viewer { accounts(filter: { accountTag: "${account}", accountTag_neq: "${otherAccount}" }) { __typename } } }`,
      `{ viewer { zones(filter: { zoneTag: "${zone}", zoneTag: "${otherZone}" }) { __typename } } }`,
      `{ viewer { zones(filter: { zoneTag: "${zone}" }, filter: { zoneTag: "${otherZone}" }) { __typename } } }`,
      `{ viewer { zones(filter: { zoneTag: "${zone}" }, extra: 1) { __typename } } }`,
      `{ viewer { accounts(filter: { accountTag: "${account.toUpperCase()}" }) { __typename } } }`,
      `{ viewer { accounts(filter: { accountTag_in: ["${account.toUpperCase()}"] }) { __typename } } }`,
      `{ viewer { zones(filter: { zoneTag: "${zone.toUpperCase()}" }) { __typename } } }`,
      `{ viewer { zones(filter: { zoneTag_in: ["${zone.toUpperCase()}"] }) { __typename } } }`,
      '{ viewer { accounts(filter: { accountTag: "acct1" }) { __typename } } }',
      '{ viewer { accounts(filter: { accountTag: "0000000000000000000000000000000" }) { __typename } } }',
      '{ viewer { accounts(filter: { accountTag: "000000000000000000000000000000000" }) { __typename } } }',
      '{ viewer { zones(filter: { zoneTag: "*" }) { __typename } } }',
      '{ viewer { zones(filter: { zoneTag: "../evil" }) { __typename } } }',
      '{ viewer { zones(filter: { zoneTag: "" }) { __typename } } }',
      "{ viewer { zones(filter: { zoneTag: 123 }) { __typename } } }",
      "{ viewer { zones(filter: { zoneTag: SOME_ENUM }) { __typename } } }",
      `{ viewer { zones(filter: { zoneTag: "${zone}" }) { __typename } otherField } }`,
      `{ viewer { zones(filter: { zoneTag: "${zone}" }) { __typename } } otherRoot }`,
      `{ viewer(arg: 1) { zones(filter: { zoneTag: "${zone}" }) { __typename } } }`,
      "{ viewer }",
      "{ __schema { types { name } } }",
    ]) {
      assert.deepStrictEqual(gql({ query }).unknown, ["account", "zone"], query)
    }

    // Null operationName/variables accepted as omitted; unrelated unresolvable default does not block extraction
    assert.strictEqual(
      gql({ query: `{ viewer { accounts(filter: { accountTag: "${account}" }) { __typename } } }`, operationName: null, variables: null }).account,
      account,
    )
    assert.strictEqual(
      gql({ query: "query ($a: string, $orderBy: OrderBy = COUNT_DESC) { viewer { accounts(filter: { accountTag: $a }) { __typename } } }", variables: { a: account } }).account,
      account,
    )

    // Anonymous + named operation mixing, duplicate fragment/variable defs, SDL definition, and fragment level isolation fail closed
    assert.deepStrictEqual(
      gql({ query: `query { viewer { accounts(filter: { accountTag: "${account}" }) { __typename } } } query A { viewer { accounts(filter: { accountTag: "${account}" }) { __typename } } }` }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: `query { viewer { accounts(filter: { accountTag: "${account}" }) { __typename } } } query A { viewer { accounts(filter: { accountTag: "${account}" }) { __typename } } }`, operationName: "A" }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: `query { viewer { ...F } } fragment F on viewer { accounts(filter: { accountTag: "${account}" }) { __typename } } fragment F on viewer { accounts(filter: { accountTag: "${account}" }) { __typename } }` }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: "query ($a: string, $a: string) { viewer { accounts(filter: { accountTag: $a }) { __typename } } }", variables: { a: account } }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: `query { viewer { accounts(filter: { accountTag: "${account}" }) { __typename } } } type Foo { id: ID }` }).unknown,
      ["account", "zone"],
    )
    assert.strictEqual(
      gql({ query: `query { ...RootF } fragment RootF on Query { viewer { zones(filter: { zoneTag: "${zone}" }) { __typename } } }` }).zoneId,
      zone,
    )
    assert.deepStrictEqual(
      gql({ query: `query { viewer { ...RootF } } fragment RootF on Query { viewer { zones(filter: { zoneTag: "${zone}" }) { __typename } } }` }).unknown,
      ["account", "zone"],
    )

    // Non-string variable fails closed
    assert.deepStrictEqual(
      gql({ query: "query ($z: string) { viewer { zones(filter: { zoneTag: $z }) { __typename } } }", variables: { z: 123 } }).unknown,
      ["account", "zone"],
    )
    assert.deepStrictEqual(
      gql({ query: "query ($z: [string]) { viewer { zones(filter: { zoneTag_in: $z }) { __typename } } }", variables: { z: [zone, 123] } }).unknown,
      ["account", "zone"],
    )
    // Undeclared variable fails closed
    assert.deepStrictEqual(
      gql({ query: "query { viewer { zones(filter: { zoneTag: $z }) { __typename } } }", variables: { z: zone } }).unknown,
      ["account", "zone"],
    )
    // Invalid envelope member types and JSON batch arrays are refused
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: { query: "{ viewer { __typename } }", operationName: 123 } }), "bad-value")
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: { query: "{ viewer { __typename } }", variables: "not-an-object" } }), "bad-value")
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: [{ query: `{ viewer { accounts(filter: { accountTag: "${account}" }) { __typename } } }` }] }), "bad-value")
  })
})

// ---------------------------------------------------------------- splits

describe("splits", () => {
  it("purge: files and tags allow, everything, hosts and prefixes are broad", () => {
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${Z}/purge_cache`, body: { tags: ["v2"] } }), ["cache.purge"])
    for (const body of [{ purge_everything: true }, { hosts: ["www.example.com"] }, { prefixes: ["www.example.com/img/"] }]) {
      assert.deepStrictEqual(actionsOf({ method: "POST", url: `${Z}/purge_cache`, body }), ["cache.purge_broad"], JSON.stringify(body))
    }
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${Z}/purge_cache`, body: { purge_everything: false, files: ["https://example.com/a"] } }), ["cache.purge"])
  })

  it("tunnel-secret: a tunnel create or update with tunnel_secret mints", () => {
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/cfd_tunnel`, body: { name: "home", config_src: "cloudflare" } }), ["tunnel.write"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/cfd_tunnel`, body: { name: "home", tunnel_secret: "AQIDBAUGBwgBAgMEBQYHCAECAwQFBgcIAQIDBAUGBwg=" } }), ["credential.mint"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${A}/warp_connector/t1`, body: { tunnel_secret: null } }), ["credential.mint"])
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${A}/cfd_tunnel/t1` }), ["tunnel.write"])
  })

  it("force-delete: force destroys, a plain Worker delete looks up its Durable Objects", () => {
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${A}/workers/scripts/api?force=true` }), ["store.destroy"])
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${A}/workers/scripts/api?force` }), ["store.destroy"])
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${A}/workers/workers/w-1?force=true` }), ["store.destroy"])
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${A}/secrets_store/stores/s1?force=true` }), ["store.destroy"])
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${A}/secrets_store/stores/s1` }), ["secret.write"])
    const plain = only({ method: "DELETE", url: `${A}/workers/scripts/api?force=false` })
    assert.deepStrictEqual([plain.action, plain.unresolved, plain.lookups], ["worker.delete", ["durableObjects"], [{ kind: "worker-settings", account, worker: "api" }]])
    const v2 = only({ method: "DELETE", url: `${A}/workers/workers/w-1` })
    assert.deepStrictEqual(v2.lookups, [
      { kind: "worker", account, workerId: "w-1" },
      { kind: "worker-settings", account, workerId: "w-1" },
    ])
    assert.strictEqual(refused({ method: "DELETE", url: `${A}/workers/scripts/api?force=false&force=true` }), "repeated-name")
  })

  it("deleted-classes: a deploy whose migrations delete a Durable Object class destroys a store", () => {
    const deploy = (migrations: object) => ({ method: "PUT", url: `${A}/workers/scripts/api`, body: form([metadata({ main_module: "index.js", bindings: [], migrations }), module]), headers: formHeaders })
    assert.deepStrictEqual(actionsOf(deploy({ new_tag: "v2", deleted_classes: ["Counter"] })), ["store.destroy"])
    assert.deepStrictEqual(actionsOf(deploy({ new_tag: "v3", steps: [{ new_classes: ["Room"] }, { deleted_classes: ["Lobby"] }] })), ["store.destroy"])
    assert.deepStrictEqual(actionsOf(deploy({ new_tag: "v2", new_sqlite_classes: ["Counter"] })), ["worker.deploy"])
    const v2 = { method: "POST", url: `${A}/workers/workers/w-1/versions`, body: { main_module: "index.js", migrations: { new_tag: "v2", deleted_classes: ["Counter"] } } }
    assert.deepStrictEqual(actionsOf(v2), ["store.destroy"])
  })

  it("zone-settings: each setting picks its row, by path id, by its own route, and per bulk item", () => {
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/settings/ssl`, body: { value: "off" } }), ["security.write"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/settings/always_online`, body: { value: "on" } }), ["zone.settings_write"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/settings/ssl_automatic_mode`, body: { value: "custom" } }), ["security.write"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/settings/speed_brain`, body: { value: "on" } }), ["zone.settings_write"])
    // A setting scro does not know takes the stricter row.
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/settings/brand_new_protection`, body: { value: "off" } }), ["security.write"])
    const bulk = classified({ method: "PATCH", url: `${Z}/settings`, body: { items: [{ id: "brotli", value: "on" }, { id: "min_tls_version", value: "1.0" }, { id: "waf", value: "off" }] } })
    assert.deepStrictEqual(
      bulk.actions.map((a) => [a.action, a.resource]),
      [
        ["zone.settings_write", "setting/brotli"],
        ["security.write", "setting/min_tls_version"],
        ["security.write", "setting/waf"],
      ],
    )
    assert.strictEqual(refused({ method: "PATCH", url: `${Z}/settings`, body: [{ id: "ssl", value: "off" }] }), "bad-value")
    assert.strictEqual(refused({ method: "PATCH", url: `${Z}/settings`, body: { items: [{ id: "ssl", value: "off" }], extra: 1 } }), "unknown-member")
    assert.strictEqual(refused({ method: "PATCH", url: `${Z}/settings`, body: { items: [] } }), "missing-member")
    assert.strictEqual(refused({ method: "PATCH", url: `${Z}/settings`, body: {} }), "missing-member")
    assert.strictEqual(refused({ method: "PATCH", url: `${Z}/settings`, body: { items: "ssl" } }), "bad-value")
    assert.strictEqual(refused({ method: "PATCH", url: `${Z}/settings`, body: { items: [{ id: "ssl", value: "off", editable: true, Editable: false }] } }), "bad-json")
    assert.strictEqual(refused({ method: "PATCH", url: `${Z}/settings`, body: { items: [{ id: "ssl", value: "off", enabled_at: 1 }] } }), "unknown-member")
  })

  it("dns-batch: one action per item, each by-id item looked up", () => {
    const batch = classified({
      method: "POST",
      url: `${Z}/dns_records/batch`,
      body: {
        posts: [{ name: "new.example.com", type: "CNAME", content: "app.pages.dev", proxied: true }],
        patches: [{ id: "r1", content: "198.51.100.9" }],
        puts: [{ id: "r2", name: "mail.example.com", type: "MX", content: "mx.elsewhere.example", priority: 10 }],
        deletes: [{ id: "r3" }],
      },
    })
    assert.deepStrictEqual(
      batch.actions.map((a) => [a.action, a.record]),
      [
        ["dns.record_write", { name: "new.example.com", type: "CNAME", content: "app.pages.dev", proxied: true }],
        ["dns.record_write", { id: "r1", content: "198.51.100.9" }],
        ["dns.record_write", { id: "r2", name: "mail.example.com", type: "MX", content: "mx.elsewhere.example" }],
        ["dns.record_delete", { id: "r3" }],
      ],
    )
    assert.deepStrictEqual(
      batch.lookups.filter((l) => l.kind === "dns-record"),
      ["r1", "r2", "r3"].map((recordId) => ({ kind: "dns-record", zoneId: zone, recordId })),
    )
    assert.deepStrictEqual(
      batch.findings.map((f) => f.kind),
      ["dns-traffic", "dns-record-type"],
    )
  })

  it("dns-batch: more than 50 records by id is refused", () => {
    const deletes = Array.from({ length: cloudflareRecordLookupCap + 1 }, (_, i) => ({ id: `r${i}` }))
    assert.strictEqual(refused({ method: "POST", url: `${Z}/dns_records/batch`, body: { deletes } }), "too-many-lookups")
    assert.strictEqual(actionsOf({ method: "POST", url: `${Z}/dns_records/batch`, body: { deletes: deletes.slice(1) } }).length, cloudflareRecordLookupCap)
    // Creates need no lookup, so they do not count.
    const posts = Array.from({ length: 80 }, (_, i) => ({ name: `h${i}.example.com`, type: "A", content: "198.51.100.1" }))
    assert.strictEqual(actionsOf({ method: "POST", url: `${Z}/dns_records/batch`, body: { posts } }).length, 80)
  })

  it("dns-scan-review: accepts write, rejects delete", () => {
    const review = classified({ method: "POST", url: `${Z}/dns_records/scan/review`, body: { accepts: [{ name: "old.example.com", type: "A", content: "192.0.2.1" }], rejects: [{ id: "r9" }] } })
    assert.deepStrictEqual(
      review.actions.map((a) => a.action),
      ["dns.record_write", "dns.record_delete"],
    )
    const rejects = Array.from({ length: cloudflareRecordLookupCap + 1 }, (_, i) => ({ id: `r${i}` }))
    assert.strictEqual(refused({ method: "POST", url: `${Z}/dns_records/scan/review`, body: { rejects } }), "too-many-lookups")
  })

  it("access-saas: a SaaS app create or update mints, a self-hosted one asks", () => {
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/access/apps`, body: { name: "crm", type: "saas", saas_app: { auth_type: "oidc" } } }), ["credential.mint"])
    assert.deepStrictEqual(actionsOf({ method: "PUT", url: `${Z}/access/apps/a1`, body: { name: "crm", saas_app: { auth_type: "saml" } } }), ["credential.mint"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/access/apps`, body: { name: "admin", type: "self_hosted", domain: "admin.example.com" } }), ["access.app_write"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/access/policies`, body: { name: "staff", decision: "allow", include: [{ email_domain: { domain: "example.com" } }] } }), ["access.app_write"])
  })

  it("graphql: a query is analytics, a mutation or subscription is refused", () => {
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${api}/graphql`, body: { query: "query Q { viewer { accounts { accountTag } } }", operationName: "Q" } }), ["analytics.query"])
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: { query: "mutation { deleteEverything }" } }), "graphql")
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: { query: "query A { viewer { zones { zoneTag } } } mutation B { x }", operationName: "A" } }), "graphql")
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: { query: "subscription { events }" } }), "graphql")
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: { query: "fragment F on Viewer { zones { zoneTag } }" } }), "graphql")
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: { query: "{ viewer {" } }), "graphql")
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: { query: "{ viewer { zones { zoneTag } } }", extensions: {} } }), "unknown-member")
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: { variables: {} } }), "missing-member")
  })
})

// ---------------------------------------------------------------- body readers

describe("DNS writes", () => {
  it("reads the record a create sets, as Cloudflare stores the name", () => {
    const a = only({ method: "POST", url: `${Z}/dns_records`, body: { name: "API.Example.com.", type: "aaaa", content: "2001:db8::1", proxied: true } })
    assert.deepStrictEqual(a.record, { name: "api.example.com", type: "AAAA", content: "2001:db8::1", proxied: true })
    assert.strictEqual(a.resource, undefined)
    assert.deepStrictEqual(a.unresolved, ["zone", "record"])
  })

  it("looks a write by id up, with the name and type the body sets after", () => {
    const a = only({ method: "PATCH", url: `${Z}/dns_records/r1`, body: { name: "www.example.com", type: "CNAME" } })
    assert.deepStrictEqual(a.record, { id: "r1", name: "www.example.com", type: "CNAME" })
    assert.deepStrictEqual(a.lookups, [
      { kind: "zone", zoneId: zone },
      { kind: "dns-record", zoneId: zone, recordId: "r1" },
    ])
    const d = only({ method: "DELETE", url: `${Z}/dns_records/r1` })
    assert.deepStrictEqual([d.action, d.record], ["dns.record_delete", { id: "r1" }])
    assert.deepStrictEqual(d.unresolved, ["zone", "record"])
  })

  it("finds NS, MX and CAA records, the apex, wildcards, proxied off and proxied traffic", () => {
    const findings = (body: object) => classified({ method: "POST", url: `${Z}/dns_records`, body }).findings
    assert.deepStrictEqual(findings({ name: "dev.example.com", type: "NS", content: "ns1.elsewhere.example" }), [{ kind: "dns-record-type", type: "NS", name: "dev.example.com" }])
    assert.deepStrictEqual(findings({ name: "@", type: "MX", content: "mx.example.com" }), [{ kind: "dns-record-type", type: "MX", name: "@" }, { kind: "dns-apex" }])
    assert.deepStrictEqual(findings({ name: "*.example.com", type: "CAA", data: { flags: 0, tag: "issue", value: "ca.example" } }), [
      { kind: "dns-record-type", type: "CAA", name: "*.example.com" },
      { kind: "dns-wildcard", name: "*.example.com" },
    ])
    assert.deepStrictEqual(findings({ name: "origin.example.com", type: "A", content: "203.0.113.7", proxied: false }), [{ kind: "dns-unproxied", name: "origin.example.com" }])
    assert.deepStrictEqual(findings({ name: "app.example.com", type: "TXT", content: "v=spf1 -all", proxied: true }), [])
  })

  it("refuses a name that is not Punycode and a record member the operation lacks", () => {
    assert.strictEqual(refused({ method: "POST", url: `${Z}/dns_records`, body: { name: "bücher.example.com", type: "A", content: "192.0.2.1" } }), "bad-value")
    assert.strictEqual(refused({ method: "POST", url: `${Z}/dns_records`, body: { name: "a.example.com", type: "A", content: "192.0.2.1", zone_id: zone } }), "unknown-member")
  })

  it("leaves the records of a zone file import unknown", () => {
    const a = only({ method: "POST", url: `${Z}/dns_records/import`, body: form([{ name: "file", filename: "zone.txt", type: "text/plain", content: "www 300 IN A 192.0.2.1" }]), headers: formHeaders })
    assert.deepStrictEqual([a.action, a.unknown], ["dns.record_write", ["record"]])
  })
})

describe("KV bulk", () => {
  const ns = `${A}/storage/kv/namespaces/ns1`
  it("is one action with the key count and the first ten keys, never the values", () => {
    const pairs = Array.from({ length: 25 }, (_, i) => ({ key: `k${i}`, value: `secret-${i}` }))
    const a = only({ method: "PUT", url: `${ns}/bulk`, body: pairs })
    assert.deepStrictEqual([a.action, a.keys], ["kv.write", { count: 25, first: pairs.slice(0, 10).map((p) => p.key) }])
    assert.notInclude(JSON.stringify(classified({ method: "PUT", url: `${ns}/bulk`, body: pairs })), "secret-")
    assert.deepStrictEqual(only({ method: "POST", url: `${ns}/bulk/delete`, body: ["a", "b"] }).keys, { count: 2, first: ["a", "b"] })
    assert.deepStrictEqual(only({ method: "DELETE", url: `${ns}/bulk`, body: ["a"] }).keys, { count: 1, first: ["a"] })
    const get = only({ method: "POST", url: `${ns}/bulk/get`, body: { keys: ["a", "b", "c"], type: "text" } })
    assert.deepStrictEqual([get.action, get.keys], ["data.read", { count: 3, first: ["a", "b", "c"] }])
  })

  it("asks with the finding when Wrangler's 1000 keys run past 64 KiB", () => {
    const out = classified({ method: "PUT", url: `${ns}/bulk`, body: `[{"key":"k0","value":"`, headers: { "content-type": "application/json" }, truncated: true })
    assert.deepStrictEqual(
      out.actions.map((a) => [a.action, a.keys]),
      [["kv.write", undefined]],
    )
    assert.deepStrictEqual(out.findings, [{ kind: "body-not-read" }])
  })

  it("refuses an item member the bulk write lacks", () => {
    assert.strictEqual(refused({ method: "PUT", url: `${ns}/bulk`, body: [{ key: "a", value: "b", Expiration: 1 }] }), "unknown-member")
  })
})

describe("Worker uploads", () => {
  const script = `${A}/workers/scripts/api`

  it("reads the bindings of the one metadata part, never their values", () => {
    const out = classified({
      method: "PUT",
      url: script,
      body: form([
        metadata({
          main_module: "index.js",
          bindings: [
            { type: "secret_text", name: "API_KEY", text: "sk-live-123" },
            { type: "plain_text", name: "MODE", text: "prod" },
            { type: "kv_namespace", name: "CACHE", namespace_id: "ns1" },
            { type: "r2_bucket", name: "ASSETS", bucket_name: "assets" },
          ],
        }),
        module,
      ]),
      headers: formHeaders,
    })
    const [a] = out.actions
    assert.deepStrictEqual(a?.worker?.bindings.map((x) => x.name), ["API_KEY", "MODE", "CACHE", "ASSETS"])
    assert.strictEqual(a?.worker?.secretBindings, true)
    assert.deepStrictEqual(out.findings, [
      { kind: "secret-binding", name: "API_KEY", type: "secret_text" },
      { kind: "store-binding", name: "CACHE", type: "kv_namespace" },
      { kind: "store-binding", name: "ASSETS", type: "r2_bucket" },
    ])
    assert.notInclude(JSON.stringify(out), "sk-live-123")
  })

  it("can read no secret when every binding is read, none is a secret and none is kept", () => {
    const a = only({ method: "PUT", url: script, body: form([metadata({ main_module: "index.js", bindings: [{ type: "plain_text", name: "MODE", text: "x" }], keep_bindings: ["plain_text", "json"] }), module]), headers: formHeaders })
    assert.deepStrictEqual([a.worker?.secretBindings, a.unresolved, a.unknown], [false, [], []])
  })

  it("looks the live settings up when the upload keeps secrets or inherits a binding", () => {
    // Wrangler keeps secret_text and secret_key on every deploy (create-worker-upload-form.ts).
    const kept = only({ method: "PUT", url: script, body: form([metadata({ main_module: "index.js", bindings: [], keep_bindings: ["secret_text", "secret_key"] }), module]), headers: formHeaders })
    assert.deepStrictEqual([kept.worker?.secretBindings, kept.unresolved, kept.lookups], [undefined, ["secretBindings"], [{ kind: "worker-settings", account, worker: "api" }]])
    const inherit = only({ method: "POST", url: `${script}/versions`, body: form([metadata({ main_module: "index.js", bindings: [{ type: "inherit", name: "DB" }] }), module]), headers: formHeaders })
    assert.deepStrictEqual(inherit.unresolved, ["secretBindings"])
    // A content-only upload keeps every live binding.
    const content = only({ method: "PUT", url: `${script}/content`, body: form([metadata({ main_module: "index.js" }), module]), headers: { ...formHeaders, "cf-worker-main-module-part": "index.js" } })
    assert.deepStrictEqual([content.worker?.keeps, content.unresolved], ["all", ["secretBindings"]])
  })

  it("leaves a binding type scro does not know as doubt", () => {
    const a = only({ method: "PUT", url: script, body: form([metadata({ main_module: "index.js", bindings: [{ type: "unsafe_new_thing", name: "X" }] }), module]), headers: formHeaders })
    assert.deepStrictEqual([a.worker?.secretBindings, a.unknown], [undefined, ["secretBindings"]])
  })

  it("reads metadata seen before the cut as partial, and hidden past it as unread, never none", () => {
    const wasm = { name: "big.wasm", filename: "big.wasm", type: "application/wasm", content: "\u0000asm".padEnd(2000, "x") }
    const before = form([metadata({ main_module: "index.js", bindings: [] }), module, wasm])
    const partial = classified({ method: "PUT", url: script, body: before.slice(0, before.length - 500), headers: formHeaders, truncated: true })
    assert.deepStrictEqual([partial.actions[0]?.worker?.metadata, partial.actions[0]?.worker?.secretBindings, partial.actions[0]?.unknown], ["partial", undefined, ["secretBindings"]])
    assert.deepStrictEqual(partial.findings, [{ kind: "bindings-not-read" }])
    // Wrangler puts metadata after every wasm_module, text_blob and data_blob part.
    const after = form([wasm, metadata({ main_module: "index.js", bindings: [], migrations: { deleted_classes: ["Counter"] } }), module])
    const unread = classified({ method: "PUT", url: script, body: after.slice(0, 1500), headers: formHeaders, truncated: true })
    assert.deepStrictEqual(
      unread.actions.map((a) => [a.action, a.worker?.metadata, a.unknown]),
      [["worker.deploy", "unread", ["secretBindings"]]],
    )
    assert.deepStrictEqual(unread.findings, [{ kind: "bindings-not-read" }])
  })

  it("reads a settings PATCH's settings part and a dev --remote preview's metadata", () => {
    const settings = only({ method: "PATCH", url: `${script}/settings`, body: form([{ name: "settings", filename: "blob", type: "application/json", content: JSON.stringify({ bindings: [{ type: "secrets_store_secret", name: "TOKEN", store_id: "s1", secret_name: "t" }] }) }]), headers: formHeaders })
    assert.deepStrictEqual([settings.action, settings.worker?.secretBindings], ["worker.settings_write", true])
    const tags = only({ method: "PATCH", url: `${script}/settings`, body: form([{ name: "settings", content: JSON.stringify({ tags: ["prod"] }) }]), headers: formHeaders })
    assert.deepStrictEqual([tags.worker?.keeps, tags.unresolved], ["all", ["secretBindings"]])
    const preview = only({
      method: "POST",
      url: `${script}/edge-preview`,
      body: form([metadata({ main_module: "index.js", bindings: [{ type: "d1", name: "DB", id: "db1" }] }), module]),
      headers: { ...formHeaders, "cf-preview-upload-config-token": "eyJ.preview.token" },
    })
    assert.deepStrictEqual([preview.action, preview.worker?.secretBindings], ["worker.preview", false])
    assert.notInclude(JSON.stringify(classified({ method: "POST", url: `${script}/edge-preview`, body: form([metadata({ main_module: "index.js", bindings: [] }), module]), headers: { ...formHeaders, "cf-preview-upload-config-token": "eyJ.preview.token" } })), "eyJ.preview")
  })

  it("refuses a second metadata part, filename*, a transfer encoding, a preamble and no metadata", () => {
    const twice = form([metadata({ main_module: "index.js", bindings: [] }), module, metadata({ main_module: "index.js", bindings: [{ type: "secret_text", name: "K", text: "v" }] })])
    assert.strictEqual(refused({ method: "PUT", url: script, body: twice, headers: formHeaders }), "multipart")
    const starred = form([module]).replace('filename="index.js"', "filename*=UTF-8''index.js")
    assert.strictEqual(refused({ method: "PUT", url: script, body: form([metadata({ bindings: [] })]).replace("--\r\n", "") + starred, headers: formHeaders }), "multipart")
    const encoded = form([metadata({ bindings: [] }), module]).replace("Content-Type: application/javascript+module", "Content-Transfer-Encoding: base64")
    assert.strictEqual(refused({ method: "PUT", url: script, body: encoded, headers: formHeaders }), "multipart")
    assert.strictEqual(refused({ method: "PUT", url: script, body: `preamble\r\n${form([metadata({ bindings: [] })])}`, headers: formHeaders }), "multipart")
    assert.strictEqual(refused({ method: "PUT", url: script, body: form([module]), headers: formHeaders }), "missing-member")
    assert.strictEqual(refused({ method: "PUT", url: script, body: form([metadata({ bindings: [] })]), headers: { "content-type": "multipart/form-data" } }), "multipart")
  })

  it("refuses migrations whose deleted_classes differ only in case", () => {
    const body = form([{ name: "metadata", content: '{"main_module":"index.js","migrations":{"Deleted_Classes":["Counter"]}}' }, module])
    assert.strictEqual(refused({ method: "PUT", url: script, body, headers: formHeaders }), "case-variant")
  })
})

describe("findings the body shows", () => {
  const kinds = (sent: Sent) => classified(sent).findings
  it("names a Logpush destination's scheme and host, never its keys", () => {
    const out = kinds(realRequests.find(([a]) => a === "logs.export_write")?.[1] ?? { method: "GET", url: api })
    assert.deepStrictEqual(out, [{ kind: "logpush-destination", scheme: "s3", host: "logs-bucket" }])
    assert.deepStrictEqual(kinds({ method: "POST", url: `${A}/logpush/jobs`, body: { destination_conf: "https://user:pw@collector.example/ingest?header_Authorization=Bearer%20x" } }), [
      { kind: "logpush-destination", scheme: "https", host: "collector.example" },
    ])
  })

  it("names email forwards, tunnel ingress, two-factor off, lifecycle deletes, public R2, D1 restores, Access includes and whole-zone routes", () => {
    assert.deepStrictEqual(kinds(realRequests.find(([a]) => a === "email.routing_write")?.[1] ?? { method: "GET", url: api }), [{ kind: "email-forward", address: "me@elsewhere.example" }])
    assert.deepStrictEqual(kinds({ method: "POST", url: `${A}/email/routing/addresses`, body: { email: "me@elsewhere.example" } }), [{ kind: "email-forward", address: "me@elsewhere.example" }])
    assert.deepStrictEqual(kinds(realRequests.find(([a]) => a === "tunnel.write")?.[1] ?? { method: "GET", url: api }), [{ kind: "tunnel-ingress", service: "http://localhost:8080", hostname: "admin.example.com" }])
    assert.deepStrictEqual(kinds(realRequests.find(([a]) => a === "account.write")?.[1] ?? { method: "GET", url: api }), [{ kind: "twofactor-off" }])
    assert.deepStrictEqual(kinds(realRequests.find(([a]) => a === "r2.lifecycle_write")?.[1] ?? { method: "GET", url: api }), [{ kind: "r2-lifecycle-delete", rule: "expire-tmp" }])
    assert.deepStrictEqual(kinds(realRequests.find(([a]) => a === "r2.public_write")?.[1] ?? { method: "GET", url: api }), [{ kind: "r2-public" }])
    assert.deepStrictEqual(kinds({ method: "PUT", url: `${A}/r2/buckets/assets/domains/managed`, body: { enabled: false } }), [])
    assert.deepStrictEqual(kinds({ method: "POST", url: `${A}/d1/database/db1/time_travel/restore?bookmark=00000085-0000024c-00004c6d-8e61117bf38d7adb71b934ebbf891683` }), [{ kind: "d1-restore" }])
    assert.deepStrictEqual(kinds(realRequests.find(([a]) => a === "access.app_write")?.[1] ?? { method: "GET", url: api }), [{ kind: "access-include", include: "everyone" }])
    assert.deepStrictEqual(kinds({ method: "POST", url: `${A}/access/policies`, body: { name: "net", decision: "allow", include: [{ ip: { ip: "0.0.0.0/0" } }, { any_valid_service_token: {} }] } }), [
      { kind: "access-include", include: "ip" },
      { kind: "access-include", include: "any_valid_service_token" },
    ])
    assert.deepStrictEqual(kinds({ method: "POST", url: `${Z}/workers/routes`, body: { pattern: "*example.com/*", script: "api" } }), [{ kind: "route-whole-zone", pattern: "*example.com/*" }])
    assert.deepStrictEqual(kinds({ method: "PUT", url: `${A}/workers/scripts/api/routes`, body: ["*.example.com/*", { pattern: "example.com/blog/*" }] }), [{ kind: "route-whole-zone", pattern: "*.example.com/*" }])
  })

  it("asks with the finding when the body a finding reads runs past 64 KiB", () => {
    const out = classified({ method: "POST", url: `${Z}/logpush/jobs`, body: '{"dataset":"http_requests","destination_conf":"', headers: { "content-type": "application/json" }, truncated: true })
    assert.deepStrictEqual([out.actions.map((a) => a.action), out.findings], [["logs.export_write"], [{ kind: "body-not-read" }]])
  })
})

describe("zone settings lists", () => {
  it("place every setting with a route of its own, on exactly one list", () => {
    assert.deepStrictEqual(unlistedZoneSettings(cloudflareModel.operations), [])
    assert.deepStrictEqual(
      [...cloudflareSecuritySettings].filter((id) => cloudflareOtherSettings.has(id)),
      [],
    )
  })
})

// ---------------------------------------------------------------- truncation

describe("truncation", () => {
  const cut = (url: string, text: string): Sent => ({ method: "POST", url, body: text, headers: { "content-type": "application/json" }, truncated: true })
  it("refuses a cut body on an allow row, a GraphQL request and a lock's split", () => {
    assert.strictEqual(refused(cut(`${Z}/purge_cache`, '{"files":["https://example.com/a",')), "body-truncated")
    assert.strictEqual(refused(cut(`${api}/graphql`, '{"query":"query { viewer')), "body-truncated")
    assert.strictEqual(refused(cut(`${A}/cfd_tunnel`, '{"name":"home","config_src":"')), "body-truncated")
    assert.strictEqual(refused(cut(`${A}/access/apps`, '{"name":"crm","domain":"')), "body-truncated")
  })

  it("asks with the finding on an ask row, the body's targets unknown", () => {
    const out = classified(cut(`${Z}/dns_records`, '{"name":"api.example.com","type":"A","content":"'))
    assert.deepStrictEqual(
      out.actions.map((a) => [a.action, a.unknown]),
      [["dns.record_write", ["record"]]],
    )
    assert.deepStrictEqual(out.findings, [{ kind: "body-not-read" }])
    const batch = classified(cut(`${Z}/dns_records/batch`, '{"posts":['))
    assert.deepStrictEqual(
      batch.actions.map((a) => [a.action, a.unknown]),
      [
        ["dns.record_write", ["record"]],
        ["dns.record_delete", ["record"]],
      ],
    )
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/settings`, body: '{"items":[{"id":"brotli","value":"on"},', headers: { "content-type": "application/json" }, truncated: true }), ["security.write"])
  })

  it("does not read a cut body no row reads", () => {
    assert.deepStrictEqual(actionsOf(cut(`${A}/ai/run/@cf/meta/llama-3.1-8b-instruct`, '{"messages":[{"role":"user","content":"')), ["ai.invoke"])
  })
})

// ---------------------------------------------------------------- headers, query and the body's form

describe("headers", () => {
  it("refuses Content-Encoding, the R2 key headers and an undeclared cf-, tus- or upload- header", () => {
    assert.strictEqual(refused({ method: "POST", url: `${Z}/dns_records`, body: "\u001f\u008b", headers: { "content-type": "application/json", "content-encoding": "gzip" } }), "content-encoding")
    assert.strictEqual(refused({ method: "GET", url: `${A}/logs/retrieve?jurisdiction=default&bucket=b&prefix=p`, headers: { "r2-access-key-id": "id", "r2-secret-access-key": "key" } }), "header")
    for (const name of ["cf-connecting-ip", "cf-async-upload", "tus-extension", "upload-offset"]) {
      assert.strictEqual(refused({ method: "GET", url: `${Z}/dns_records`, headers: { [name]: "x" } }), "header", name)
    }
  })

  it("refuses a declared header on an operation that does not take it", () => {
    assert.strictEqual(refused({ method: "GET", url: `${A}/r2-catalog/assets`, headers: { "cf-r2-jurisdiction": "eu" } }), "header")
    assert.strictEqual(refused({ method: "GET", url: `${Z}/dns_records`, headers: { "cf-preview-upload-config-token": "t" } }), "header")
    assert.strictEqual(refused({ method: "GET", url: `${Z}/dns_records`, headers: { "cf-r2-data-catalog-check": "true" } }), "header")
  })

  it("declares the names of the proxy process's cloudflare_headers.json", () => {
    assert.deepStrictEqual([...cloudflareDeclaredHeaders].sort(), headersFile.names)
  })

  it("takes an R2 object's metadata and Content-Encoding on its put alone, and upload-creator where the OpenAPI lists it", () => {
    const metadataHeaders = { "cache-control": "max-age=60", "content-disposition": "inline", "content-language": "en", expires: "Wed, 21 Oct 2026 07:28:00 GMT" }
    const put = { method: "PUT", url: `${A}/r2/buckets/assets/objects/app.js`, body: "\u001f\u008b", headers: { "content-type": "text/javascript", "content-encoding": "gzip", ...metadataHeaders } }
    assert.deepStrictEqual(actionsOf(put), ["r2.object_write"])
    for (const [name, value] of Object.entries(metadataHeaders)) {
      assert.strictEqual(refused({ method: "GET", url: `${A}/r2/buckets/assets/objects/app.js`, headers: { [name]: value } }), "header", name)
    }
    assert.strictEqual(refused({ method: "GET", url: `${A}/r2/buckets/assets/objects/app.js`, headers: { "content-encoding": "gzip" } }), "content-encoding")
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/stream/copy`, body: { url: "https://example.com/v.mp4" }, headers: { "upload-creator": "ada" } }), ["write.other"])
    assert.strictEqual(refused({ method: "GET", url: `${Z}/dns_records`, headers: { "upload-creator": "ada" } }), "header")
  })

  it("takes Stream's TUS headers and reads a jurisdiction that is a name", () => {
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/stream`, headers: { "tus-resumable": "1.0.0", "upload-length": "1048576", "upload-metadata": "name dmlkZW8ubXA0" } }), ["write.other"])
    assert.strictEqual(refused({ method: "GET", url: `${A}/r2/buckets/assets`, headers: { "cf-r2-jurisdiction": "EU/../default" } }), "bad-value")
  })
})

describe("query", () => {
  it("takes a repeated array parameter, a + as a space, and a meta.<field> filter", () => {
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${Z}/dns_records?type=A&type=AAAA&comment.contains=my+note` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${A}/images/v2?meta.owner[eq]=ada&per_page=10` }), ["read"])
  })

  it("takes the query a client sends that the OpenAPI omits, on its operation alone", () => {
    // wrangler deploy's first upload of a Worker (deploy.ts at wrangler@4.169.0).
    const upload = { method: "PUT", url: `${A}/workers/scripts/api?excludeScript=true&bindings_inherit=strict`, body: form([metadata({ main_module: "index.js", bindings: [] }), module]), headers: formHeaders }
    assert.deepStrictEqual(actionsOf(upload), ["worker.deploy"])
    assert.strictEqual(refused({ method: "DELETE", url: `${A}/workers/scripts/api?excludeScript=true` }), "unknown-member")
    // wrangler deploy's lookup of each Queue its config names (queue-consumers.ts at wrangler@4.169.0).
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${A}/queues?page=1&name=jobs` }), ["read"])
    assert.strictEqual(refused({ method: "GET", url: `${A}/workers/scripts?name=jobs` }), "unknown-member")
  })

  it("refuses an empty query pair and a raw byte the proxy refuses", () => {
    assert.strictEqual(refused({ method: "GET", url: `${Z}/dns_records?type=A&&page=1` }), "bad-url")
    assert.strictEqual(refused({ method: "GET", url: `${Z}/dns_records?&` }), "bad-url")
    assert.strictEqual(refused({ method: "GET", url: `${Z}/dns_records?name=a;b` }), "bad-encoding")
  })
})

describe("the body's form", () => {
  it("reads a body as JSON wherever the operation takes JSON, whatever its Content-Type", () => {
    // Wrangler's Workflows PUT: a JSON string, which undici sends as text/plain (triggers/deploy.ts).
    const workflow = { method: "PUT", url: `${A}/workflows/nightly`, body: JSON.stringify({ script_name: "jobs", class_name: "Nightly" }) }
    assert.strictEqual(only({ ...workflow, headers: { "content-type": "text/plain;charset=UTF-8" } }).resource, "worker/jobs")
    assert.strictEqual(only(workflow).resource, "worker/jobs")
    assert.strictEqual(refused({ method: "POST", url: `${Z}/dns_records`, body: "name=a", headers: { "content-type": "application/x-www-form-urlencoded" } }), "bad-json")
    assert.strictEqual(refused({ method: "POST", url: `${Z}/dns_records`, body: form([metadata({})]), headers: formHeaders }), "bad-json")
    // An operation's own non-JSON type is not read: the SQL text of an Analytics Engine query.
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/analytics_engine/sql`, body: "SELECT count() FROM events", headers: { "content-type": "text/plain" } }), ["analytics.query"])
    // A raw KV value, which Wrangler sends without a JSON type.
    assert.deepStrictEqual(actionsOf({ method: "PUT", url: `${A}/storage/kv/namespaces/ns1/values/k`, body: "plain value", headers: { "content-type": "text/plain;charset=UTF-8" } }), ["kv.write"])
  })

  it("refuses a body on an operation that takes none, but the tail filters Wrangler sends", () => {
    assert.strictEqual(refused({ method: "DELETE", url: `${Z}/dns_records/r1`, body: { name: "a" } }), "unexpected-body")
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/workers/scripts/api/tails`, body: JSON.stringify({ filters: [{ sampling_rate: 0.5 }] }), headers: { "content-type": "text/plain;charset=UTF-8" } }), ["worker.tail"])
    assert.strictEqual(refused({ method: "POST", url: `${A}/workers/scripts/api/tails`, body: { filters: [], debug: true } }), "unknown-member")
  })

  it("reads the container application members Wrangler sends that the OpenAPI omits (C444)", () => {
    const modify = { configuration: { image: "registry.cloudflare.com/a/app:1" }, max_instances: 1, affinities: { colocation: "datacenter" }, scheduling_policy: "default" }
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${A}/containers/applications/app1`, body: modify }), ["worker.deploy"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/containers/applications`, body: { name: "app", ...modify } }), ["worker.deploy"])
    assert.strictEqual(refused({ method: "PATCH", url: `${A}/containers/applications/app1`, body: { ...modify, name: "other" } }), "unknown-member")
  })

  it("reads a Workers AI model's input with members the OpenAPI omits, still as one object (C388)", () => {
    // Clef's bodies (pydantic-ai's CloudflareClefModel._request_body): its inputs are not in the OpenAPI's union.
    const clef = (model: string, body: object): void => {
      const a = only({ method: "POST", url: `${A}/ai/run/@cf/cloudflare/${model}`, body })
      assert.deepStrictEqual([a.action, a.resource], ["ai.invoke", `model/@cf/cloudflare/${model}`])
    }
    clef("clef", { model: "clef", state: {}, questions: [] })
    clef("clef-flash", { state: {}, questions: [], images: [] })
    assert.strictEqual(refused({ method: "POST", url: `${A}/ai/run/@cf/cloudflare/clef`, body: [{ prompt: "hi" }] }), "bad-value")
    assert.strictEqual(refused({ method: "POST", url: `${A}/ai/run`, body: { model: "@cf/cloudflare/clef", state: {} } }), "unknown-member")
  })

  it("refuses JSON that is not strict and a body that is not the operation's object", () => {
    assert.strictEqual(refused({ method: "POST", url: `${Z}/dns_records`, body: '{"name":"a.example.com","name":"b.example.com"}', headers: { "content-type": "application/json" } }), "bad-json")
    assert.strictEqual(refused({ method: "POST", url: `${Z}/dns_records`, body: '{"name":"a.example.com","Name":"b.example.com"}', headers: { "content-type": "application/json" } }), "bad-json")
    assert.strictEqual(refused({ method: "POST", url: `${Z}/dns_records`, body: [{ name: "a.example.com" }] }), "bad-value")
  })

  it("takes an R2 object's own Content-Type", () => {
    assert.deepStrictEqual(actionsOf({ method: "PUT", url: `${A}/r2/buckets/assets/objects/a.json`, body: "{not json", headers: { "content-type": "application/json" } }), ["r2.object_write"])
  })
})

// ---------------------------------------------------------------- hostile requests (§14 step 2)

describe("hostile requests are Unclassified", () => {
  it("an empty segment, %2F outside a key, an encoded ., a second metadata part, an unknown query key, a GraphQL mutation", () => {
    assert.strictEqual(refused({ method: "GET", url: `${api}/zones//dns_records` }), "bad-encoding")
    assert.strictEqual(refused({ method: "PUT", url: `${A}/workers/scripts/a%2Fb`, body: form([metadata({ bindings: [] })]), headers: formHeaders }), "bad-encoding")
    assert.strictEqual(refused({ method: "PUT", url: `${A}/workers/scripts/%2E%2E`, body: form([metadata({ bindings: [] })]), headers: formHeaders }), "bad-encoding")
    assert.strictEqual(
      refused({ method: "PUT", url: `${A}/workers/scripts/api`, body: form([metadata({ bindings: [] }), metadata({ bindings: [] })]), headers: formHeaders }),
      "multipart",
    )
    assert.strictEqual(refused({ method: "DELETE", url: `${A}/workers/scripts/api?cascade=true` }), "unknown-member")
    assert.strictEqual(refused({ method: "POST", url: `${api}/graphql`, body: { query: "mutation { deleteZone }" } }), "graphql")
  })

  it("another host, a pass route, and a path no operation names", () => {
    assert.strictEqual(refused({ method: "GET", url: "https://api.cloudflare.net/client/v4/zones" }), "host")
    assert.strictEqual(refused({ method: "POST", url: `${A}/workers/assets/upload?base64=true`, body: form([{ name: "a".repeat(32), content: "x" }]), headers: formHeaders }), "pass-route")
    assert.strictEqual(refused({ method: "GET", url: `${A}/workers/scripts/api/secrets/K/value/extra` }), "no-operation")
  })
})

describe("the dogfood's requests", () => {
  // What the real cf 1.0.0-rc.6 and Wrangler 4.169.0 sent to the real Cloudflare in the dogfood
  // (docs/design/cloudflare.md §10), with the fixture's account id in place of the real one.
  it("reads wrangler deploy's workers.dev name check, which no operation names, as read", () => {
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${A}/workers/subdomains/scro-dogfood-5aa9cc` }), ["read"])
  })

  it("reads wrangler deploy's dashboard-drift downloads of a service environment as read on the Worker", () => {
    // fetchWorkerConfig in wrangler@4.169.0's cli.js, when the Worker was last
    // deployed from the dashboard: the environment, its bindings and its
    // subdomain status, none of which the OpenAPI names.
    for (const suffix of ["", "/bindings", "/subdomain"]) {
      const a = only({ method: "GET", url: `${A}/workers/services/scro-dogfood-worker/environments/production${suffix}` })
      assert.deepStrictEqual([a.action, a.resource], ["read", "worker/scro-dogfood-worker"])
    }
  })

  it("reads the empty query of wrangler pages deployment list as no query", () => {
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${A}/pages/projects/scro-dogfood-pages/deployments?` }), ["read"])
  })

  it("reads wrangler delete's dependency checks, and takes its delete of the service as the script delete it is", () => {
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${A}/workers/scripts/scro-dogfood-worker/references` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${A}/workers/tails/by-consumer/scro-dogfood-worker` }), ["read"])
    const remove = only({ method: "DELETE", url: `${A}/workers/services/scro-dogfood-worker?force=false` })
    assert.deepInclude(remove, { action: "worker.delete", resource: "worker/scro-dogfood-worker", unresolved: ["durableObjects"] })
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${A}/workers/services/scro-dogfood-worker?force=true` }), ["store.destroy"])
  })

  it("reads a Workers v2 version as read, as the scripts route's twin reads: its answer holds no assets.jwt", () => {
    // cf workers versions list and a version's read; the answers carried assets.config alone.
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${A}/workers/workers/scro-dogfood-worker/versions` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${A}/workers/workers/scro-dogfood-worker/versions/fee7c1c7-ba0a-4d88-aec4-133f73bc240d` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${A}/workers/scripts/scro-dogfood-worker/versions` }), ["read"])
  })

  it("reads a service environment's routes with show_zonename=true as read", () => {
    const routeRead = only({
      method: "GET",
      url: `${A}/workers/services/scro-dogfood-worker/environments/production/routes?show_zonename=true`,
    })
    assert.deepInclude(routeRead, { action: "read", resource: "worker/scro-dogfood-worker" })
  })
})

describe("Cache Reserve", () => {
  it("asks as spend.commit when it is set directly, and as no spend when it is read or cleared", () => {
    const cacheReserve = `${Z}/cache/cache_reserve`
    for (const value of ["on", "off"]) assert.deepStrictEqual(actionsOf({ method: "PATCH", url: cacheReserve, body: { value } }), ["spend.commit"])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: cacheReserve }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${cacheReserve}_clear` }), ["write.other"])
  })
})

describe("a zone's plan", () => {
  it("asks as spend.commit beside zone.write when an edit names a plan or its body is not read", () => {
    const edit = (body: object) => actionsOf({ method: "PATCH", url: Z, body })
    for (const plan of [{ id: "e592fd9519420ba7405e1307bff33214" }, {}, null]) assert.deepStrictEqual(edit({ plan }), ["zone.write", "spend.commit"])
    assert.deepStrictEqual(edit({ paused: true, plan: { id: "x" } }), ["zone.write", "spend.commit"])
    for (const body of [{}, { paused: true }, { vanity_name_servers: ["ns1.example.com"] }]) assert.deepStrictEqual(edit(body), ["zone.write"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: Z }), ["zone.write", "spend.commit"])
    const cut = classified({ method: "PATCH", url: Z, body: '{"paused":tr', headers: { "content-type": "application/json" }, truncated: true })
    assert.deepStrictEqual(cut.actions.map((a) => a.action), ["zone.write", "spend.commit"])
    assert.deepStrictEqual(cut.findings, [{ kind: "body-not-read" }])
    assert.deepStrictEqual(actionsOf({ method: "GET", url: Z }), ["read"])
  })
})

describe("smart_shield spend split", () => {
  it("classifies smart_routing and cache_reserve as spend.commit, leaves other members security.write, and fails closed on unread bodies", () => {
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/smart_shield`, body: { smart_routing: { value: "on" } } }), ["spend.commit"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/smart_shield`, body: { cache_reserve: { value: "on" } } }), ["spend.commit"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/smart_shield`, body: { smart_routing: { value: "off" } } }), ["spend.commit"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/smart_shield`, body: { smart_tiered_cache: { value: "on" } } }), ["security.write"])
    assert.deepStrictEqual(actionsOf({ method: "PATCH", url: `${Z}/smart_shield`, body: {} }), ["security.write"])
    assert.deepStrictEqual(
      [...actionsOf({ method: "PATCH", url: `${Z}/smart_shield`, body: { smart_routing: { value: "on" }, regional_tiered_cache: { value: "on" } } })].toSorted(),
      ["security.write", "spend.commit"],
    )

    const cut = classified({
      method: "PATCH",
      url: `${Z}/smart_shield`,
      body: '{"smart_routing":{"value":"o',
      headers: { "content-type": "application/json" },
      truncated: true,
    })
    assert.deepStrictEqual(cut.actions.map((a) => a.action).toSorted(), ["security.write", "spend.commit"])
    assert.deepStrictEqual(cut.findings, [{ kind: "body-not-read" }])

    for (const bad of ["[]", "null"]) {
      assert.strictEqual(
        refused({ method: "PATCH", url: `${Z}/smart_shield`, body: bad, headers: { "content-type": "application/json" } }),
        "bad-value",
      )
    }

    assert.deepStrictEqual(
      actionsOf({ method: "PATCH", url: `${Z}/smart_shield` }).toSorted(),
      ["security.write", "spend.commit"],
    )

    assert.deepStrictEqual(actionsOf({ method: "GET", url: `${Z}/smart_shield` }), ["read"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${Z}/smart_shield/cache_reserve_clear` }), ["security.write"])
  })
})

describe("api-schemas 194ec6f3 routes", () => {
  it("classifies DELETE purge_cache with the purge split", () => {
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${Z}/purge_cache`, body: { files: ["https://example.com/a.js"] } }), ["cache.purge"])
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${Z}/purge_cache`, body: { purge_everything: true } }), ["cache.purge_broad"])
  })

  it("extracts body.model on /ai/v1/messages and /ai/v1/responses and classifies browser-run", () => {
    const msg = only({ method: "POST", url: `${A}/ai/v1/messages`, body: { model: "@cf/meta/llama-3.1-8b-instruct", messages: [] } })
    assert.deepStrictEqual([msg.action, msg.operationId, msg.resource], ["ai.invoke", "workers-ai-post-anthropic-messages", "model/@cf/meta/llama-3.1-8b-instruct"])
    const resp = only({ method: "POST", url: `${A}/ai/v1/responses`, body: { model: "@cf/meta/llama-3.1-8b-instruct", input: "hi" } })
    assert.deepStrictEqual([resp.action, resp.operationId, resp.resource], ["ai.invoke", "workers-ai-post-openai-response", "model/@cf/meta/llama-3.1-8b-instruct"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/browser-run/content`, body: { url: "https://example.com" } }), ["ai.invoke"])
  })

  it("classifies media aliases, realtime secret rotation, warp hostnames, and session_identifier", () => {
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/media/keys` }), ["credential.mint"])
    assert.deepStrictEqual(actionsOf({ method: "DELETE", url: `${A}/media/keys/k1` }), ["credential.revoke"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/calls/apps/a1/secrets/rotate` }), ["app.secret_mint"])
    assert.deepStrictEqual(actionsOf({ method: "POST", url: `${A}/realtime/sfu_apps`, body: { name: "sfu" } }), ["app.secret_mint"])
    const warp = only({ method: "POST", url: `${A}/warp/t1/hostnames`, body: { hostname: "app.internal" } })
    assert.deepStrictEqual([warp.action, warp.resource], ["tunnel.write", "tunnel/t1"])
    assert.deepStrictEqual(actionsOf({ method: "PUT", url: `${Z}/session_identifier`, body: {} }), ["security.write"])
  })
})
