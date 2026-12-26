/**
 * The Cloudflare matcher (`docs/design/cloudflare.md` §7.7, §8.2): every
 * vendored operation and hand row matches its own template, the hand rows are
 * absent from the OpenAPI, the crossed template pairs resolve literal first,
 * and the hostile paths are `Unclassified`.
 */
import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { apiPrefix, cloudflareOperations, matchCloudflarePath, trieProblems } from "./match"
import { greedyTemplates } from "./model"
import { cloudflareModel } from "./models.gen"
import { handRowsInModel } from "./upkeep"
import vendored from "../../vendor/cloudflare/operations.json"

/** The template with each `{name}` as a distinct value no literal holds, and `{name+}` as two segments. */
const instantiate = (template: string): string => {
  let i = 0
  return template.replaceAll(/\{[^}]+\}/g, (p) => (p.endsWith("+}") ? `v${i++}/w${i}` : `v${i++}`))
}

const matched = (method: string, path: string) => {
  const r = matchCloudflarePath(method, path)
  return Result.isSuccess(r) ? r.success : undefined
}

const refused = (method: string, path: string): string | undefined => {
  const r = matchCloudflarePath(method, path)
  return Result.isFailure(r) ? r.failure.code : undefined
}

describe("the vendored model", () => {
  it("is the pinned commit without the generated account-or-zone copies", () => {
    assert.strictEqual(cloudflareModel.commit, "194ec6f335455631b89ae8d33a1ceb991831076b")
    assert.strictEqual(cloudflareModel.operations.length, 4022)
    assert.isFalse(cloudflareModel.operations.some((op) => op.template.startsWith("/{account_or_zone}")))
    assert.strictEqual(new Set(cloudflareModel.operations.map((op) => op.id)).size, 4022)
  })

  it("rewrites each greedy template's last parameter", () => {
    for (const [template, param] of Object.entries(greedyTemplates)) {
      const ops = cloudflareModel.operations.filter((op) => op.template === template.replace(`{${param}}`, `{${param}+}`))
      assert.isAbove(ops.length, 0, template)
    }
  })

  it("marks the upload-token operations by their security", () => {
    const upload = cloudflareOperations.filter((op) => op.security?.some((s) => s === "assets_jwt" || s === "pages_upload_token"))
    assert.deepStrictEqual(upload.map((op) => `${op.method} ${op.template}`).toSorted(), [
      "POST /accounts/{account_id}/workers/assets/upload",
      "POST /accounts/{account_id}/workers/assets/upload/{hash}",
      "POST /pages/assets/check-missing",
      "POST /pages/assets/upload",
      "POST /pages/assets/upsert-hashes",
    ])
  })

  it("is the vendored copy, so a regenerate at the pin is byte-identical in content", () => {
    assert.deepStrictEqual<unknown>(vendored, cloudflareModel)
  })

  it("flags the bare-string results the review counted", () => {
    assert.strictEqual(cloudflareModel.operations.filter((op) => op.secretMembers?.includes(".result")).length, 49)
  })
})

describe("the trie", () => {
  it("takes every operation", () => {
    assert.deepStrictEqual(trieProblems, [])
  })

  it("matches every operation at its own template", () => {
    const misses = cloudflareOperations.flatMap((op) => {
      const m = matched(op.method, `${apiPrefix}${instantiate(op.template)}`)
      return m?.operation.id === op.id ? [] : [`${op.id} (${op.method} ${op.template}) → ${m?.operation.id ?? "none"}`]
    })
    assert.deepStrictEqual(misses, [])
  })

  it("names each value under the operation's own parameter names", () => {
    const m = matched("PATCH", `${apiPrefix}/zones/z1/dns_records/r1`)
    assert.deepStrictEqual(m?.params, { zone_id: "z1", dns_record_id: "r1" })
  })

  it("holds no hand row the OpenAPI has", () => {
    assert.deepStrictEqual(handRowsInModel(cloudflareModel.operations), [])
  })

  it("prefers a literal at the first segment two templates differ in", () => {
    // /rulesets/phases/{phase}/entrypoint against /rulesets/{id}/versions/{v}: a ruleset named phases.
    assert.strictEqual(matched("GET", `${apiPrefix}/accounts/a/rulesets/phases/http_request_firewall_custom/entrypoint`)?.operation.template, "/accounts/{account_id}/rulesets/phases/{ruleset_phase}/entrypoint")
    assert.strictEqual(matched("GET", `${apiPrefix}/accounts/a/rulesets/r1/versions/2`)?.operation.template, "/accounts/{account_id}/rulesets/{ruleset_id}/versions/{ruleset_version}")
  })
})

/** Same-method template pairs one path can match, where each holds a literal the other holds a parameter at (the review's crossed pairs). */
const crossedPairs = (): number => {
  const segs = (t: string) => t.slice(1).split("/")
  const isParam = (s: string) => /^\{[^}]+\}$/.test(s)
  const ops = cloudflareModel.operations.filter((op) => !op.template.includes("+}") && !/[^/]\{|\}[^/]/.test(op.template))
  const groups = new Map<string, Array<(typeof ops)[number]>>()
  for (const op of ops) {
    const key = `${op.method} ${segs(op.template).length}`
    groups.set(key, [...(groups.get(key) ?? []), op])
  }
  let n = 0
  for (const group of groups.values()) for (const [i, a] of group.entries()) {
    for (const b of group.slice(i + 1)) {
      const x = segs(a.template)
      const y = segs(b.template)
      let ok = true
      let aParam = false
      let bParam = false
      for (const [k, s] of x.entries()) {
        const t = y[k] ?? ""
        if (!isParam(s) && !isParam(t) && s !== t) ok = false
        if (isParam(s) && !isParam(t)) aParam = true
        if (isParam(t) && !isParam(s)) bParam = true
      }
      if (ok && aParam && bParam) n++
    }
  }
  return n
}

describe("crossed template pairs", () => {
  it("number as the review counted them at the pin", () => {
    assert.strictEqual(crossedPairs(), 97)
  })
})

describe("paths", () => {
  it("decodes a segment once, as the proxy does", () => {
    assert.strictEqual(matched("PUT", `${apiPrefix}/accounts/a/workers/scripts/pro%64`)?.params["script_name"], "prod")
  })

  it("keeps an encoded / in a KV key", () => {
    assert.strictEqual(matched("GET", `${apiPrefix}/accounts/a/storage/kv/namespaces/n/values/dir%2Fkey`)?.params["key_name"], "dir/key")
  })

  it("takes raw slashes in an R2 object key and a Workers AI model", () => {
    assert.strictEqual(matched("PUT", `${apiPrefix}/accounts/a/r2/buckets/b/objects/dir/sub/file.txt`)?.params["object_key"], "dir/sub/file.txt")
    assert.strictEqual(matched("POST", `${apiPrefix}/accounts/a/ai/run/@cf/meta/llama-3.1-8b-instruct`)?.params["model_name"], "@cf/meta/llama-3.1-8b-instruct")
  })

  it("matches the hand rows", () => {
    assert.strictEqual(matched("POST", `${apiPrefix}/graphql`)?.operation.id, "scro:graphql")
    assert.strictEqual(matched("POST", `${apiPrefix}/accounts/a/workers/assets/upload/abc123`)?.operation.id, "scro:assets-upload-one")
    assert.strictEqual(matched("GET", `${apiPrefix}/accounts/a/workers/services/api`)?.operation.id, "scro:service-read")
    assert.strictEqual(matched("GET", `${apiPrefix}/accounts/a/containers/me`)?.operation.id, "scro:containers-account")
  })

  it("refuses the hostile paths", () => {
    const cases: ReadonlyArray<readonly [string, string, string]> = [
      ["GET", "/client/v3/zones", "bad-url"],
      ["GET", "/client/v4", "no-operation"],
      ["GET", `${apiPrefix}/zones//dns_records`, "bad-encoding"],
      ["GET", `${apiPrefix}/zones/z/dns_records/`, "bad-encoding"],
      ["GET", `${apiPrefix}/zones/z%2Fx/dns_records`, "bad-encoding"],
      ["PUT", `${apiPrefix}/accounts/a/workers/scripts/%2E%2E`, "bad-encoding"],
      ["PUT", `${apiPrefix}/accounts/a/workers/scripts/a%25b`, "bad-encoding"],
      ["PUT", `${apiPrefix}/accounts/a/workers/scripts/a%5Cb`, "bad-encoding"],
      ["GET", `${apiPrefix}/accounts/a/storage/kv/namespaces/n/values/%2Fkey`, "bad-encoding"],
      ["GET", `${apiPrefix}/zones/z/dns_records/r/extra`, "no-operation"],
      ["TRACE", `${apiPrefix}/zones`, "no-operation"],
    ]
    for (const [method, path, code] of cases) assert.strictEqual(refused(method, path), code, `${method} ${path}`)
  })
})
