import { readFileSync } from "node:fs"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { fixture } from "../intake/fixtures"
import { runCli } from "../run-cli"
import { githubTokenPage, githubTokenUrl } from "./github-token"

const Page = Schema.Struct({ page: Schema.String, name: Schema.String, description: Schema.String, write: Schema.Array(Schema.String) })
const pinned = Schema.decodeUnknownSync(Page)(
  JSON.parse(readFileSync(new URL("../../../../../proxy/docs/testdata/github_token.json", import.meta.url), "utf8")),
)

const urlOf = (options: Parameters<typeof githubTokenUrl>[0]) => {
  const result = githubTokenUrl(options)
  assert.strictEqual(result._tag, "Url", result._tag === "Refused" ? result.reason : "")
  return new URL(result._tag === "Url" ? result.url : "https://invalid")
}

describe("scro github token-url", () => {
  it("builds the page the vault page's GitHub preset links, from github_token.json", () => {
    assert.deepStrictEqual(githubTokenPage, pinned)
    const url = urlOf({})
    assert.strictEqual(`${url.origin}${url.pathname}`, pinned.page)
    assert.deepStrictEqual(
      [...url.searchParams],
      [["name", pinned.name], ["description", pinned.description], ...pinned.write.map((p) => [p, "write"])],
    )
  })

  it("sets the owner and the lifetime, and refuses what GitHub would not take", () => {
    const url = urlOf({ owner: "acme-org", expiresDays: 90 })
    assert.strictEqual(url.searchParams.get("target_name"), "acme-org")
    assert.strictEqual(url.searchParams.get("expires_in"), "90")
    for (const owner of ["", "-acme", "acme-", "a--b", "acme/x", "a".repeat(40)]) {
      assert.strictEqual(githubTokenUrl({ owner })._tag, "Refused", owner)
    }
    for (const expiresDays of [0, 367, 1.5]) {
      assert.strictEqual(githubTokenUrl({ expiresDays })._tag, "Refused", String(expiresDays))
    }
  })

  it.effect("prints the URL, and fails on a bad owner", () =>
    Effect.gen(function* () {
      const f = fixture()
      const ok = yield* runCli({ url: "http://127.0.0.1:1", machine: f.layer() }, "github", "token-url", "--owner", "acme")
      assert.strictEqual(ok.code, 0, ok.err.join("\n"))
      assert.match(ok.out[0] ?? "", /^https:\/\/github\.com\/settings\/personal-access-tokens\/new\?name=scro&.*target_name=acme&contents=write&pull_requests=write&issues=write$/)
      const json = yield* runCli({ url: "http://127.0.0.1:1", machine: f.layer() }, "github", "token-url", "--json")
      assert.strictEqual(json.code, 0, json.err.join("\n"))
      assert.deepStrictEqual(JSON.parse(json.out.join("\n")), { url: urlOf({}).toString() })
      const bad = yield* runCli({ url: "http://127.0.0.1:1", machine: f.layer() }, "github", "token-url", "--owner", "acme/x")
      assert.notStrictEqual(bad.code, 0)
    }),
  )
})
