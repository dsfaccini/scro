/**
 * Azure roots on this side: the check `scro key add azure` runs before it
 * seals one (`proxy/internal/azure` `ParseRoot`). The proxy process checks
 * the whole root again at the tap, the certificate's key pair included.
 */
import { Option } from "effect"
import { jsonObject } from "./google-root"

/** At most 8 KiB, as `azure.MaxRootBytes`. */
export const maxAzureRootBytes = 8 << 10

/** What a credential offer for the preset azure names of its root. No member is a secret. */
export interface AzureRootFacts {
  readonly type: "client_secret" | "certificate"
  readonly tenant_id: string
  readonly client_id: string
}

export type AzureRootCheck = { readonly _tag: "Root"; readonly facts: AzureRootFacts } | { readonly _tag: "Refused"; readonly reason: string }

const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

/**
 * One JSON object with a tenant id and a client id, both GUIDs, and either a
 * client secret, or a private key and its certificate. It also takes the
 * names `az ad sp create-for-rbac` prints: tenant, appId and password.
 */
export const checkAzureRoot = (bytes: Uint8Array): AzureRootCheck => {
  const refused = (reason: string): AzureRootCheck => ({ _tag: "Refused", reason })
  if (bytes.length === 0 || bytes.length > maxAzureRootBytes) return refused(`a root is 1 to ${maxAzureRootBytes} bytes`)
  const parsed = jsonObject(new TextDecoder().decode(bytes))
  if (Option.isNone(parsed)) return refused("not one JSON object")
  const m = parsed.value
  const read = (...names: ReadonlyArray<string>): { readonly value: string } | { readonly problem: string } => {
    const held = names.filter((name) => name in m)
    if (held.length > 1) return { problem: `it holds both ${names.join(" and ")}` }
    const [name] = held
    if (name === undefined) return { value: "" }
    const value = m[name]
    if (typeof value !== "string") return { problem: `${name} is not a string` }
    return value === "" ? { problem: `${name} is empty` } : { value }
  }
  const tenant = read("tenant_id", "tenant")
  const client = read("client_id", "appId")
  const secret = read("client_secret", "password")
  const key = read("private_key")
  const certificate = read("certificate")
  for (const field of [tenant, client, secret, key, certificate]) if ("problem" in field) return refused(field.problem)
  const of = (field: ReturnType<typeof read>) => ("value" in field ? field.value : "")
  const tenantId = of(tenant).toLowerCase()
  const clientId = of(client).toLowerCase()
  if (!guid.test(tenantId)) return refused("tenant_id is not a GUID")
  if (!guid.test(clientId)) return refused("client_id is not a GUID")
  const facts = (type: AzureRootFacts["type"]): AzureRootCheck => ({ _tag: "Root", facts: { type, tenant_id: tenantId, client_id: clientId } })
  const pair = of(key) !== "" || of(certificate) !== ""
  if (of(secret) !== "") return pair ? refused("it holds both a client secret and a certificate") : facts("client_secret")
  if (of(key) === "" && of(certificate) === "") return refused("no client_secret, and no private_key with its certificate")
  if (of(key) === "") return refused("no private_key for the certificate")
  if (of(certificate) === "") return refused("no certificate for the private_key")
  return facts("certificate")
}
