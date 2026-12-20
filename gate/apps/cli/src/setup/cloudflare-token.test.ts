import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { fixture } from "../intake/fixtures"
import { runCli } from "../run-cli"
import { cloudflarePageSteps, cloudflareShortKeys, cloudflareTokenPage, cloudflareTokenUrl, parsePermissions } from "./cloudflare-token"

const Permission = Schema.Struct({ key: Schema.String, type: Schema.String })
const Pages = Schema.Struct({
  name: Schema.String,
  types: Schema.Array(Schema.String),
  max_permissions: Schema.Number,
  pages: Schema.Array(
    Schema.Struct({
      permissions: Schema.Array(Permission),
      name: Schema.String,
      account: Schema.String,
      user: Schema.optionalKey(Schema.String),
    }),
  ),
})
const pinned = Schema.decodeUnknownSync(Pages)(
  JSON.parse(readFileSync(new URL("../../../../../proxy/docs/testdata/cloudflare_token.json", import.meta.url), "utf8")),
)

const id = "82e64a83756745bbbb1c9c2701bf816b"

const run = (...args: Array<string>) => runCli({ url: "http://127.0.0.1:1", machine: fixture().layer() }, "cloudflare", "token-url", ...args)

describe("scro cloudflare token-url", () => {
  it("builds the pages the cloudflare preset builds, from cloudflare_token.json", () => {
    assert.deepStrictEqual(cloudflareTokenPage, { name: pinned.name, types: pinned.types, maxPermissions: pinned.max_permissions })
    for (const page of pinned.pages) {
      assert.strictEqual(cloudflareTokenUrl(page.permissions, { user: false, name: page.name }), page.account)
      if (page.user !== undefined) assert.strictEqual(cloudflareTokenUrl(page.permissions, { user: true, name: page.name }), page.user)
    }
    assert.strictEqual(cloudflareShortKeys.length, 28)
  })

  it("takes KEY:TYPE and ids, warns about an undocumented short key, and refuses a bad entry", () => {
    assert.deepStrictEqual(parsePermissions(["dns:edit", id, `${id}:edit`], false), {
      _tag: "Permissions",
      permissions: [{ key: "dns", type: "edit" }, { key: id, type: "read" }, { key: id, type: "edit" }],
      warnings: [],
    })
    const account = parsePermissions(["dns_records:edit"], false)
    const user = parsePermissions(["dns_records:edit"], true)
    assert.match(account._tag === "Permissions" ? (account.warnings[0] ?? "") : "", /names it in a notice\. A permission group id is exact\.$/)
    assert.match(user._tag === "Permissions" ? (user.warnings[0] ?? "") : "", /Cloudflare drops it without a word\.$/)
    const refusals: ReadonlyArray<readonly [ReadonlyArray<string>, boolean, RegExp]> = [
      [["dns:write"], false, /the type is one of read, edit, revoke, run, purge$/],
      [["dns:Edit"], false, /the type is one of/],
      [[`${id}:write`], false, /the type is one of/],
      [["dns"], false, /is not KEY:TYPE/],
      [[":edit"], false, /is not KEY:TYPE/],
      [["dns:edit:read"], false, /is not KEY:TYPE/],
      [["DNS:edit"], false, /is not KEY:TYPE/],
      [["dns-records:edit"], false, /is not KEY:TYPE/],
      [["dns&x=1:edit"], false, /is not KEY:TYPE/],
      [[`${id.slice(1)}`], false, /is not KEY:TYPE/],
      [[id], true, /a user token takes short keys only/],
      [Array.from({ length: 33 }, () => "dns:edit"), false, /at most 32 permissions/],
    ]
    for (const [flags, isUser, reason] of refusals) {
      const result = parsePermissions(flags, isUser)
      assert.strictEqual(result._tag, "Refused", flags.join(" "))
      assert.match(result._tag === "Refused" ? result.reason : "", reason)
    }
  })

  it.effect("prints the URL and what to set on the page, and the warnings on stderr", () =>
    Effect.gen(function* () {
      const ok = yield* run("--permission", "dns:edit", "--permission", "workers_scripts:edit")
      assert.deepStrictEqual([ok.code, ok.out, ok.err], [0, [pinned.pages[1]?.account ?? "", cloudflarePageSteps], []])
      const named = yield* run("--permission", "dns:read", "--user", "--name", "DNS Read Token")
      assert.deepStrictEqual([named.code, named.out[0]], [0, pinned.pages[3]?.user ?? ""])
      const warned = yield* run("--permission", "dns_records:edit")
      assert.strictEqual(warned.code, 0)
      assert.match(warned.err.join("\n"), /^warning: dns_records is not a short key Cloudflare documents/)
      const json = yield* run("--permission", "dns_records:edit", "--json")
      assert.deepStrictEqual([json.code, json.err], [0, []])
      const parsed = parsePermissions(["dns_records:edit"], false)
      assert.deepStrictEqual(JSON.parse(json.out.join("\n")), {
        url: cloudflareTokenUrl([{ key: "dns_records", type: "edit" }], { user: false, name: "scro" }),
        warnings: parsed._tag === "Permissions" ? parsed.warnings : [],
      })
      const bad = yield* run("--permission", id, "--user")
      assert.strictEqual(bad.code, 1)
      assert.match(bad.err.join("\n"), /^scro: --permission 82e64a83756745bbbb1c9c2701bf816b: a user token takes short keys only/)
      const empty = yield* run("--name", " ")
      assert.deepStrictEqual([empty.code, empty.err], [1, ["scro: --name is empty"]])
    }),
  )
})
