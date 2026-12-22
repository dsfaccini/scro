/**
 * The Key Vault data plane: the action of a method and path on
 * `{vault}.vault.azure.net`. The path is lower case. A path scro does not
 * know is refused, since any of them may answer with a secret.
 */
import type { AzureActionName } from "./actions"

export interface VaultOperation {
  readonly action: AzureActionName
  /** The operation as Azure's data roles name it, such as `Microsoft.KeyVault/vaults/secrets/getSecret/action`. */
  readonly operation: string
  /** What it acts on below the vault, such as `secrets/db-password`; a name's versions share it. */
  readonly resource: string
}

const kinds: ReadonlySet<string> = new Set(["secrets", "keys", "certificates"])
const deleted: Readonly<Record<string, string>> = { deletedsecrets: "secrets", deletedkeys: "keys", deletedcertificates: "certificates" }

const keyUses: Readonly<Record<string, string>> = {
  encrypt: "encrypt",
  decrypt: "decrypt",
  sign: "sign",
  verify: "verify",
  wrapkey: "wrap",
  unwrapkey: "unwrap",
}

export const vaultOperation = (method: string, segments: ReadonlyArray<string>): VaultOperation | undefined => {
  const [head = "", name, third, fourth] = segments
  const length = segments.length
  const reads = method === "GET" || method === "HEAD"
  const result = (action: AzureActionName, verb: string, resource: string, kind = head): VaultOperation => ({
    action,
    operation: `Microsoft.KeyVault/vaults/${kind}/${verb}`,
    resource,
  })
  const write = (verb: string, resource: string, kind = head) => result("secret.write", verb, resource, kind)

  const live = deleted[head]
  if (live !== undefined) {
    if (reads && length <= 2) return result("read", "read", name === undefined ? head : `${head}/${name}`, live)
    if (name === undefined) return undefined
    if (method === "DELETE" && length === 2) return result("secret.purge", "purge/action", `${head}/${name}`, live)
    return method === "POST" && third === "recover" && length === 3 ? write("recover/action", `${head}/${name}`, live) : undefined
  }
  if (!kinds.has(head)) return head === "rng" && method === "POST" && length === 1 ? result("key.use", "action", "rng") : undefined
  if (name === undefined) return reads ? result("read", "readMetadata/action", head) : undefined
  const resource = `${head}/${name}`

  if (method === "POST" && length === 2) {
    if (name === "restore") return write("restore/action", head)
    return undefined
  }
  if (head === "certificates" && (name === "contacts" || name === "issuers")) {
    if (reads && length <= 3) return result("read", "read", segments.join("/"))
    const issuer = name === "issuers" ? length === 3 : length === 2
    return issuer && (method === "PUT" || method === "PATCH" || method === "DELETE") ? write(method === "DELETE" ? "delete" : "write", segments.join("/")) : undefined
  }
  if (reads) {
    if (length === 3 && third === "versions") return result("read", "readMetadata/action", resource)
    if (head === "secrets") return length <= 3 ? result("secret.read", "getSecret/action", resource) : undefined
    return length <= 3 ? result("read", "read", resource) : undefined
  }
  if (method === "DELETE") {
    return length === 2 || (length === 3 && head === "certificates" && third === "pending") ? write("delete", resource) : undefined
  }
  if (method === "PUT" || method === "PATCH") {
    return length === 2 || length === 3 ? write(head === "secrets" ? "setSecret/action" : "write", resource) : undefined
  }
  if (method !== "POST" || third === undefined) return undefined
  const verb = fourth ?? third
  if (length === 3 && third === "backup") return result("secret.export", "backup/action", resource)
  if (head === "secrets") return undefined
  if (head === "keys" && length <= 4) {
    const use = Object.hasOwn(keyUses, verb) ? keyUses[verb] : undefined
    if (use !== undefined) return result("key.use", `${use}/action`, resource)
    if (verb === "release") return result("secret.export", "release/action", resource)
    if (length === 3 && (third === "create" || third === "rotate")) return write(third === "create" ? "create/action" : "rotate/action", resource)
    return undefined
  }
  if (length === 3 && (third === "create" || third === "import")) return write(`${third}/action`, resource)
  return length === 4 && third === "pending" && fourth === "merge" ? write("create/action", resource) : undefined
}
