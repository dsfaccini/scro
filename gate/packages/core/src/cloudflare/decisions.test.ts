/**
 * Where every Cloudflare operation lands (`docs/design/cloudflare.md` §8.5,
 * §8.8): each check of `upkeep.ts` passes at the pin, which the weekly model
 * job runs on the newest commit, and so do the checks that read no model: the
 * hand rows' rows, the locked and deny rows' grants, and the floor's size.
 */
import { assert, describe, it } from "@effect/vitest"
import setupLines from "../../../../../proxy/docs/testdata/setup_lines.json"
import { type CloudflareActionName, cloudflareActionNames, cloudflareActions } from "./actions"
import { handRows } from "./hand-rows"
import { cloudflareModel } from "./models.gen"
import { operationAction } from "./operation-actions"
import { checks, floorRules } from "./upkeep"

const floor = floorRules(setupLines.presets.find((p) => p.name === "cloudflare")?.deny ?? [])

type Check = (typeof checks)[keyof typeof checks]

/** Each upkeep check, with what it holds as its test names it. */
const named: ReadonlyArray<readonly [Check, string]> = [
  [checks.unplacedSecretHits, "places every secret sweep hit in a guarding, locked or deny row, or on the reviewed list"],
  [checks.flaggedReads, "sends every flagged GET no row names to secret.read, never read"],
  [checks.uploadTokenChanges, "makes the upload-token operations exactly the pass routes"],
  [checks.lockedPrefixWrites, "leaves no write under a locked prefix to write.other"],
  [checks.movedReviewedReads, "keeps each reviewed POST read and GET write where it was placed"],
  [checks.unreachedActions, "reaches every action through an operation, a hand row or a split"],
  [checks.floorStrays, "sends each operation the floor denies to a locked or deny row"],
  [checks.mintsOffFloor, "denies on the floor every credential.mint the path names, but those §7.2 leaves to the gate"],
  [checks.handRowsInModel, "keeps no hand row for a route the OpenAPI has"],
  [checks.unlistedZoneSettings, "puts every zone setting with a write route on exactly one settings list"],
]

describe("the upkeep checks at the pin", () => {
  for (const [check, text] of named) it(text, () => assert.deepStrictEqual(check(cloudflareModel.operations, floor), []))

  it("name every check of upkeep.ts", () => {
    assert.deepStrictEqual(
      Object.entries(checks).filter(([, c]) => !named.some(([n]) => n === c)).map(([name]) => name),
      [],
    )
  })
})

describe("the hand rows", () => {
  it("land in the rows §8.2 names", () => {
    const want: Readonly<Record<string, CloudflareActionName>> = {
      "scro:graphql": "analytics.query",
      "scro:edge-preview-session": "worker.preview",
      "scro:zone-edge-preview-session": "worker.preview",
      "scro:edge-preview-upload": "worker.preview",
      "scro:script-routes-put": "worker.route_write",
      "scro:script-domains-changeset": "worker.route_write",
      "scro:script-domains-records-put": "worker.route_write",
      "scro:domains-records-list": "read",
      "scro:domains-records-delete": "worker.route_write",
      "scro:service-read": "read",
      "scro:service-environment-routes": "read",
      "scro:service-environment-read": "read",
      "scro:service-environment-bindings": "read",
      "scro:service-environment-subdomain": "read",
      "scro:subdomain-check": "read",
      "scro:script-references": "read",
      "scro:tail-producers": "read",
      "scro:service-delete": "worker.delete",
      "scro:containers-account": "read",
      "scro:ai-chat-completions": "ai.invoke",
      "scro:ai-embeddings": "ai.invoke",
    }
    for (const h of handRows.filter((h) => h.pass !== true)) assert.strictEqual(operationAction(h).action, want[h.id], h.id)
  })
})

describe("the action table", () => {
  it("gives no grant to a locked or deny row", () => {
    for (const name of cloudflareActionNames) {
      const meta = cloudflareActions[name]
      if (meta.locked || meta.defaultMode === "deny") assert.strictEqual(meta.grantCap, "none", name)
    }
  })
})

describe("the floor", () => {
  it("is the cloudflare preset's deny rules", () => {
    assert.isAbove(floor.length, 40)
  })
})
