/**
 * The upkeep of the Cloudflare model data (`docs/design/cloudflare.md` §8.1,
 * §8.8): the weekly model job's report on two small hand-made models.
 * `decisions.test.ts` runs every check at the pin.
 */
import { assert, describe, it } from "@effect/vitest"
import setupLines from "../../../../../proxy/docs/testdata/setup_lines.json"
import type { CloudflareModel } from "./model"
import { floorRules, upkeepReport } from "./upkeep"

const floor = floorRules(setupLines.presets.find((p) => p.name === "cloudflare")?.deny ?? [])

const widget = "/accounts/{account_id}/widgets/{widget_id}"

const before: CloudflareModel = {
  commit: "a".repeat(40),
  operations: [
    { id: "zones-get", method: "GET", template: "/zones/{zone_id}" },
    { id: "widget-get", method: "GET", template: widget, query: ["page"], security: ["api_token", ""] },
    { id: "widget-delete", method: "DELETE", template: widget },
    { id: "widget-list", method: "GET", template: "/accounts/{account_id}/widgets", tokenGroups: ["Widgets Read"] },
  ],
}

const after: CloudflareModel = {
  commit: "b".repeat(40),
  operations: [
    { id: "zones-get", method: "GET", template: "/zones/{zone_id}" },
    { id: "widget-get", method: "GET", template: widget, query: ["page", "per_page"], security: ["api_token"], secretMembers: [".result.secret"] },
    { id: "widget-list", method: "GET", template: "/accounts/{account_id}/widgets", tokenGroups: ["Widgets Read", "Widgets Write"] },
    {
      id: "widget-token-create",
      method: "POST",
      template: `${widget}/token`,
      requestTypes: ["application/json"],
      requestMembers: ["name"],
      secretMembers: [".result.token"],
    },
  ],
}

describe("the report", () => {
  it("lists the new, changed and removed operations with the action each lands in", () => {
    const report = upkeepReport({ before, after, floor, trimProblems: [] }) ?? ""
    const [diff, checked] = report.split("### Upkeep checks on the newer model\n")
    assert.strictEqual(
      diff,
      [
        "## Cloudflare OpenAPI: api-schemas aaaaaaaa to bbbbbbbb",
        "",
        `Written by \`gate/packages/core/scripts/generate-cloudflare-models.ts --diff\` from \`openapi.json\` of \`cloudflare/api-schemas\` at \`${"b".repeat(40)}\`, trimmed as the vendored copy is. Each operation names the action \`operationAction\` gives it now.`,
        "",
        "1 new, 2 changed (1 in token groups only), 1 removed.",
        "",
        "#### Changed: `widget-get`",
        "",
        `- \`GET ${widget}\``,
        "- Action: `secret.read`, was `read`",
        "- Query: added `per_page`",
        "- Security: removed (none)",
        "- Secret sweep hits: added `.result.secret`",
        "",
        "#### New: `widget-token-create`",
        "",
        `- \`POST ${widget}/token\``,
        "- Action: `write.other`",
        "- Request types: `application/json`",
        "- Request members: `name`",
        "- Secret sweep hits: `.result.token`",
        "",
        "#### Removed: `widget-delete`",
        "",
        `- \`DELETE ${widget}\``,
        "- Action at the pin: `write.other`",
        "",
        "#### Token groups only",
        "",
        "- `widget-list`, `GET /accounts/{account_id}/widgets`: added `Widgets Write`",
        "",
        "",
      ].join("\n"),
    )
    assert.include(checked, "These checks fail until the pin bump decides them:")
    assert.include(checked, `- \`unplacedSecretHits\`:\n  - POST ${widget}/token in write.other\n`)
    assert.include(checked, `- \`lockedPrefixWrites\`:\n  - POST ${widget}/token\n`)
    assert.notInclude(checked, "`trim`")
  })

  it("is undefined when nothing changed, a list's order included", () => {
    const reordered: CloudflareModel = {
      commit: before.commit,
      operations: before.operations.map((op) => (op.security === undefined ? op : { ...op, security: op.security.toReversed() })),
    }
    assert.isUndefined(upkeepReport({ before, after: reordered, floor, trimProblems: [] }))
  })

  it("is undefined when only token groups changed", () => {
    const regrouped: CloudflareModel = {
      commit: after.commit,
      operations: before.operations.map((op) => (op.tokenGroups === undefined ? op : { ...op, tokenGroups: [...op.tokenGroups, "Widgets Write"] })),
    }
    assert.isUndefined(upkeepReport({ before, after: regrouped, floor, trimProblems: [] }))
  })

  it("names the trim's problems when no operation changed", () => {
    const problem = "/accounts/{account_id}/ai/run/{model_name}: a greedy template the document no longer has"
    const report = upkeepReport({ before, after: before, floor, trimProblems: [problem] }) ?? ""
    assert.include(report, "0 new, 0 changed (0 in token groups only), 0 removed.")
    assert.include(report, `- \`trim\`:\n  - ${problem}\n`)
  })
})
