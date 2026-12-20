/**
 * Which broker credential a request goes out with (D181, D182).
 *
 * A fine-grained GitHub token covers one owner. The proxy process vaults one per
 * owner in a credential group and offers every member as a candidate on each
 * authorize call; scro's `allow` names the one to attach. The policy maps
 * each credential id to the owner its token covers, and may name a read
 * credential for reads scro cannot route by owner. The same map tells the
 * read-through lookups which credential to read a repo with.
 */
import { Schema } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import { CredentialId } from "../credential"
import { decodeUtf8 } from "./classify/json"
import { type ClassifiedAction, Owner, ownerOf } from "./classified-action"
import { graphqlReadOwners } from "./graphql-read-owners"
import type { LookupCredentialSource } from "./resolver"

export { CredentialId } from "../credential"

/** A vaulted credential and the GitHub owner its token covers. */
export const CredentialOwner = Schema.Struct({
  credential: CredentialId,
  /** Exact login, lower-cased. */
  owner: Owner,
})
export type CredentialOwner = typeof CredentialOwner.Type

/** The policy's credential map. Both fields are absent in a policy that maps none. */
export interface CredentialMap {
  readonly credentials?: ReadonlyArray<CredentialOwner>
  /** The credential reads go out with when scro cannot route them by owner. */
  readonly readCredential?: CredentialId
}

/** Why the map is not a valid one: a credential or an owner named twice. */
export const credentialMapIssue = (map: CredentialMap): string | undefined => {
  const credentials = new Set<string>()
  const owners = new Set<string>()
  for (const { credential, owner } of map.credentials ?? []) {
    if (credentials.has(credential)) return `credential ${credential} is mapped twice`
    if (owners.has(owner)) return `two credentials are mapped to owner ${owner}`
    credentials.add(credential)
    owners.add(owner)
  }
  return undefined
}

/** The owner the map gives `credential`, if any. */
export const credentialOwner = (map: CredentialMap, credential: string): Owner | undefined =>
  map.credentials?.find((entry) => entry.credential === credential)?.owner

export type CredentialChoice =
  | { readonly _tag: "Chosen"; readonly credential: string; readonly owner?: Owner }
  | { readonly _tag: "Refused"; readonly message: string }

const chosen = (map: CredentialMap, credential: string): CredentialChoice => {
  const owner = credentialOwner(map, credential)
  return owner === undefined ? { _tag: "Chosen", credential } : { _tag: "Chosen", credential, owner }
}

/**
 * The candidate an `allow` names, in order:
 *
 * 1. every action acts under one known owner, and the candidate mapped to it;
 * 2. a request that only reads, and the read credential, if it is a candidate;
 * 3. the only candidate, when the map does not name it: a one-credential
 *    broker scro knows no owner for, whose token is the only limit.
 *
 * Anything else is refused with a message that names the owner. The choice is
 * always one of `candidates`.
 */
export const chooseCredential = (input: {
  /** What the proxy process offered: at least one. */
  readonly candidates: ReadonlyArray<string>
  readonly map: CredentialMap
  /** The owner each action acts under; `undefined` where scro cannot tell. */
  readonly owners: ReadonlyArray<Owner | undefined>
  /** Every action is a `read`. */
  readonly read: boolean
}): CredentialChoice => {
  const { candidates, map, owners, read } = input
  const offered = (credential: string | undefined): credential is string =>
    credential !== undefined && candidates.includes(credential)
  const known = owners.every((owner) => owner !== undefined)
  const distinct = [...new Set(owners.filter((owner) => owner !== undefined))].sort()
  const [only] = distinct
  const mapped = only === undefined ? undefined : map.credentials?.find((entry) => entry.owner === only)

  if (known && distinct.length === 1 && offered(mapped?.credential)) return chosen(map, mapped.credential)
  if (read && offered(map.readCredential)) return chosen(map, map.readCredential)
  const [single] = candidates
  if (candidates.length === 1 && single !== undefined && credentialOwner(map, single) === undefined) {
    return chosen(map, single)
  }

  const offeredList = candidates.join(", ")
  const readHint = !read
    ? ""
    : map.readCredential === undefined
      ? "\nName a read credential on the scro policy page to send reads like this one."
      : `\nThe read credential ${map.readCredential} is not one the proxy process offered (${offeredList}).`
  if (!known || only === undefined) {
    return {
      _tag: "Refused",
      message: `scro cannot tell which GitHub owner this request acts on, so it cannot pick a token${readHint}`,
    }
  }
  if (distinct.length > 1) {
    return {
      _tag: "Refused",
      message: `scro: denied a request on repos of several owners (${distinct.join(", ")}): one GitHub token covers one owner\nSend one request per owner.${readHint}`,
    }
  }
  if (mapped !== undefined) {
    return {
      _tag: "Refused",
      message: `scro: the token for owner ${only}, credential ${mapped.credential}, is not one the proxy process offered (${offeredList})\nAdd ${mapped.credential} to the proxy process's credential group for scro.${readHint}`,
    }
  }
  return {
    _tag: "Refused",
    message: `scro: no GitHub token is mapped to owner ${only}\nTo act on ${only} through scro, the person lists ${only} on the scro policy page and vaults a fine-grained token for ${only} in the proxy process, mapped to ${only}. Without such a token, this action is not available through scro for ${only}.${readHint}`,
  }
}

/** The classifier's canonical URL of a GraphQL request, which carries no query string. */
const graphqlUrl = "https://api.github.com/graphql"

/**
 * The owner each action acts under, for `chooseCredential`. A GraphQL query's
 * `read` names no repo (D78), so it takes the owners its document names
 * (`graphqlReadOwners`).
 */
export const requestOwners = (
  /** `url` is the classifier's canonical URL. */
  request: { readonly method: string; readonly url: string; readonly body: Uint8Array },
  actions: ReadonlyArray<ClassifiedAction>,
): ReadonlyArray<Owner | undefined> => {
  const text = request.method === "POST" && request.url === graphqlUrl ? decodeUtf8(request.body) : undefined
  const queried = text === undefined ? undefined : graphqlReadOwners(text)
  return actions.flatMap((action): ReadonlyArray<Owner | undefined> => {
    const owner = ownerOf(action.targets)
    if (owner !== undefined) return [owner]
    if (action.action === "read" && queried !== undefined && queried.length > 0) return queried
    return [undefined]
  })
}

/** `chooseCredential` among a broker call's candidates, for its classified actions and canonical URL. */
export const chooseCallCredential = (
  call: AuthorizeRequest,
  classified: { readonly url: string; readonly actions: ReadonlyArray<ClassifiedAction> },
  map: CredentialMap,
): CredentialChoice =>
  chooseCredential({
    candidates: call.credential_ids,
    map,
    owners: requestOwners({ method: call.method, url: classified.url, body: authorizeRequestBody(call) }, classified.actions),
    read: classified.actions.every((action) => action.action === "read"),
  })

/** Which credentials a read-through lookup reads with, in the order it tries them (D185). */
export interface LookupCredentials {
  /** For a lookup in a repo of `owner`. */
  readonly forOwner: (owner: Owner) => ReadonlyArray<string>
  /** For a lookup that names no repo: a node, label ids, the token's user. */
  readonly unrouted: ReadonlyArray<string>
  /** Where `credential` came from (`map`, `read`, or `fallback`), for structured lookup errors. */
  readonly source?: (credential: string, owner?: Owner) => LookupCredentialSource
}

/**
 * The lookup credentials of a map. A repo's owner reads with its mapped
 * credential, else the read credential. A lookup with no repo tries the read
 * credential, then every mapped one: a node id names one object, which only
 * the token of its owner may see. `fallback` (`SCRO_GATE_PROXY_CREDENTIAL_ID`,
 * else the proxy process's one GitHub credential: C149) serves every lookup
 * while the map names no credential.
 */
export const lookupCredentials = (map: CredentialMap, fallback: string | undefined): LookupCredentials => {
  const mapped = map.credentials ?? []
  const read = map.readCredential === undefined ? [] : [map.readCredential]
  if (mapped.length === 0 && read.length === 0) {
    const all = fallback === undefined ? [] : [fallback]
    return { forOwner: () => all, unrouted: all, source: () => "fallback" }
  }
  return {
    forOwner: (owner) => {
      const entry = mapped.find((e) => e.owner === owner)
      return entry === undefined ? read : [entry.credential]
    },
    unrouted: [...new Set([...read, ...mapped.map((e) => e.credential)])],
    source: (credential, owner) => {
      if (owner !== undefined && mapped.some((e) => e.owner === owner && e.credential === credential)) return "map"
      if (map.readCredential === credential) return "read"
      if (mapped.some((e) => e.credential === credential)) return "map"
      return "fallback"
    },
  }
}

/** A credential named in the policy's credential map that the vault does not hold. */
export interface MissingPolicyCredential {
  readonly credential: CredentialId
  readonly role: "read" | "owner"
  readonly owner?: Owner
}

/**
 * Distinct credentials `map` names that are not in `held`, read credential
 * first then mapped owners in map order.
 */
export const missingPolicyCredentials = (
  map: CredentialMap,
  held: ReadonlyArray<string>,
): ReadonlyArray<MissingPolicyCredential> => {
  const present = new Set(held)
  const seen = new Set<string>()
  const missing: Array<MissingPolicyCredential> = []
  if (map.readCredential !== undefined && !present.has(map.readCredential)) {
    seen.add(map.readCredential)
    missing.push({ credential: map.readCredential, role: "read" })
  }
  for (const entry of map.credentials ?? []) {
    if (!present.has(entry.credential) && !seen.has(entry.credential)) {
      seen.add(entry.credential)
      missing.push({ credential: entry.credential, role: "owner", owner: entry.owner })
    }
  }
  return missing
}

/** Deny detail naming why `credentialId` is not in the vault, by its role in `map`. */
export const missingCredentialDetail = (map: CredentialMap, credentialId: string): string => {
  if (map.readCredential === credentialId) {
    return `the policy's read credential ${credentialId} is not in the vault; the person changes it on the policy page (GitHub tokens)`
  }
  const entry = map.credentials?.find((c) => c.credential === credentialId)
  if (entry !== undefined) {
    return `the policy's credential ${credentialId} for ${entry.owner} is not in the vault; the person changes it on the policy page (GitHub tokens)`
  }
  return `the configured credential ${credentialId} is not in the vault`
}
