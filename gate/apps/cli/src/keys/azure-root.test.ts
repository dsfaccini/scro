import { describe, expect, it } from "vitest"
import { checkAzureRoot } from "./azure-root"

const tenant = "11111111-2222-3333-4444-555555555555"
const client = "66666666-7777-8888-9999-000000000000"
const check = (root: Readonly<Record<string, unknown>>) => checkAzureRoot(new TextEncoder().encode(JSON.stringify(root)))

describe("checkAzureRoot", () => {
  it("takes what az ad sp create-for-rbac prints, with lowercased ids", () => {
    expect(check({ appId: client.toUpperCase(), password: "s3cret", tenant, displayName: "agents" })).toEqual({
      _tag: "Root",
      facts: { type: "client_secret", tenant_id: tenant, client_id: client },
    })
  })

  it("takes a certificate with its key", () => {
    expect(check({ tenant_id: tenant, client_id: client, private_key: "pem", certificate: "pem" })).toMatchObject({ facts: { type: "certificate" } })
  })

  it.each([
    [{ client_id: client, client_secret: "s" }, "tenant_id is not a GUID"],
    [{ tenant_id: tenant, client_id: client }, "no client_secret, and no private_key with its certificate"],
    [{ tenant_id: tenant, client_id: client, client_secret: "s", certificate: "pem" }, "it holds both a client secret and a certificate"],
    [{ tenant_id: tenant, tenant, client_id: client, client_secret: "s" }, "it holds both tenant_id and tenant"],
  ])("refuses %j", (root, reason) => {
    expect(check(root)).toEqual({ _tag: "Refused", reason })
  })
})
