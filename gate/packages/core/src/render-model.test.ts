import { assert, describe, it } from "@effect/vitest"
import { Result } from "effect"
import { approvalTitle, bundleActivateView, decodeRenderModel, operationWords, renderBounds } from "./render-model"

describe("operation words", () => {
  it("read an operation's name as words, a capital first and acronyms in capitals", () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      ["DeleteSecret", "Delete secret"],
      ["PutSecretValue", "Put secret value"],
      ["CreateOpenIDConnectProvider", "Create open ID connect provider"],
      ["AssumeRoleWithSAML", "Assume role with SAML"],
      ["delete-repo-secret", "Delete repo secret"],
      ["create-or-update-repo-secret", "Create or update repo secret"],
      ["deleteLabel", "Delete label"],
      ["setIamPolicy", "Set IAM policy"],
      ["secrets-store-secret-delete-by-id", "Secrets store secret delete by ID"],
      ["d1-delete-database", "D1 delete database"],
    ]
    for (const [name, words] of cases) assert.strictEqual(operationWords(name), words, name)
  })

  it("title an approval with them, or with the action's description when the gate names no operation", () => {
    assert.strictEqual(approvalTitle("Delete repo secret", "Set or delete a secret"), "Delete repo secret")
    assert.strictEqual(approvalTitle(undefined, "Create or move a branch"), "Create or move a branch")
    assert.strictEqual(approvalTitle("", "Create or move a branch"), "Create or move a branch")
    assert.lengthOf(approvalTitle("x".repeat(200), ""), renderBounds.title)
  })
})

describe("a bundle activation's machine", () => {
  const labels = (groupId: string | null) =>
    (bundleActivateView({ groupId, members: [] })[0]?.items ?? []).filter((item) => item.ref === "/agentId" || item.ref === "/groupId").map((item) => item.label)

  it("is a cloud job and its run, or a machine and its session group (C-cloud-job-label)", () => {
    assert.deepStrictEqual(labels("jwt:ci:repo:octo/hello:run:42"), ["Cloud job", "Run"])
    assert.deepStrictEqual(labels("fw:AAECAwQFBgc:g_sess01"), ["Machine", "Session group"])
    assert.deepStrictEqual(labels(null), ["Machine"])
  })
})

describe("per-choice grant cap validation", () => {
  const baseModel = (overrides?: {
    readonly cap?: { readonly minutes: number; readonly uses: number }
    readonly chosen?: { readonly width: string; readonly minutes: number; readonly uses: number }
  }) => ({
    v: 1,
    gate: "cloudflare",
    ceremony: "approval",
    request_id: "req_AbCdEfGhIjKlMnOpQrStUv",
    signed: {
      change: JSON.stringify({
        actions: [{ action: "d1.query", mode: "ask" }],
        agentId: "laptop",
        request: { sentUrl: "https://api.cloudflare.com/client/v4/accounts/a/d1/database/db-1/query" },
        version: 3,
      }),
      nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    },
    view: [{ title: "Query D1 database", items: [{ ref: "/agentId", label: "Machine name", style: "code" }] }],
    context: [],
    grant: {
      action: "d1.query",
      cap: { minutes: 60, uses: 100 },
      choices: [
        {
          width: "anyResource",
          label: "Run any SQL on any D1 database",
          tone: "warning",
          scope: JSON.stringify({
            action: "d1.query",
            agentId: "laptop",
            targets: { account: "a", resource: "d1/*" },
            width: "anyResource",
          }),
          view: [{ ref: "/action", label: "Action", style: "code" }],
          cap: overrides?.cap ?? { minutes: 15, uses: 25 },
        },
      ],
      chosen: overrides?.chosen ?? { width: "anyResource", minutes: 15, uses: 25 },
    },
  })

  it("accepts choice.cap <= offer.cap and chosen within choice.cap", () => {
    assert.isTrue(Result.isSuccess(decodeRenderModel(baseModel())))
  })

  it("rejects choice.cap exceeding offer.cap", () => {
    assert.isTrue(Result.isFailure(decodeRenderModel(baseModel({ cap: { minutes: 61, uses: 25 } }))))
    assert.isTrue(Result.isFailure(decodeRenderModel(baseModel({ cap: { minutes: 15, uses: 101 } }))))
  })

  it("rejects chosen.minutes or chosen.uses exceeding choice.cap even when within offer.cap", () => {
    assert.isTrue(Result.isFailure(decodeRenderModel(baseModel({ chosen: { width: "anyResource", minutes: 16, uses: 25 } }))))
    assert.isTrue(Result.isFailure(decodeRenderModel(baseModel({ chosen: { width: "anyResource", minutes: 15, uses: 26 } }))))
  })
})
