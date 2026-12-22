/**
 * The Azure gate's lookups: what it reads on Resource Manager through the
 * read-through fetch, with the credential the call would use. Each is one
 * `GET` the proxy process's allowlist for this gate admits.
 *
 * - The role a role assignment names, before a rule can match: a role that
 *   can assign roles is `access.grant_broad`.
 * - The subscription's name and the contents of a resource group a delete
 *   takes with it, for the approval.
 *
 * Fails closed: a role scro cannot look up leaves the assignment without its
 * role, which denies it; a group whose contents it cannot list gets no
 * approval. A subscription's name is only shown, so an approval goes on
 * without it.
 */
import { Context, Effect, Result, Schema } from "effect"
import type { AuthorizeRequest } from "../authorize-request"
import type { Unclassified } from "../gate-module"
import { decodeUtf8, type JsonValue, parseStrictJsonText } from "../github/classify/json"
import { asAdministrator, type AzureClassification, classifyAzureCall } from "./classify"
import { azureArmHost, type AzureScope, unclassified } from "./read"
import { type AzureRole, readRole } from "./roles"
import { member, text } from "./values"

/** Azure's answer, as the proxy process relays it inside its envelope. */
export interface AzureLookupAnswer {
  readonly status: number
  readonly body: Uint8Array
}

/** Why a lookup gave no answer: the status or the transport's failure, never a body. */
export class AzureLookupFailed extends Schema.TaggedError<AzureLookupFailed>()("AzureLookupFailed", { detail: Schema.String }) {}

/** One read-through fetch `GET` with a credential. Tests answer from a fake. */
export class AzureResolver extends Context.Service<
  AzureResolver,
  { readonly fetch: (credentialId: string, url: string) => Effect.Effect<AzureLookupAnswer, AzureLookupFailed> }
>()("@scro/core/azure/AzureResolver") {}

/** A resolver that fails every lookup: no proxy process to read through. */
export const unavailableAzureResolver: AzureResolver["Service"] = AzureResolver.of({
  fetch: () => Effect.fail(new AzureLookupFailed({ detail: "scro reads nothing through the proxy process" })),
})

/** The paths the gate `GET`s, for the proxy process's fetch allowlist. */
export const azureFetchPaths: ReadonlyArray<string> = [
  "/subscriptions/*",
  "/subscriptions/*/providers/Microsoft.Authorization/roleDefinitions/*",
  "/subscriptions/*/resourceGroups/*/resources",
]

const url = (path: string, apiVersion: string): string => `https://${azureArmHost}${path}?api-version=${apiVersion}`

const lookUp = (credentialId: string, address: string): Effect.Effect<JsonValue, AzureLookupFailed, AzureResolver> =>
  Effect.gen(function* () {
    const answer = yield* (yield* AzureResolver).fetch(credentialId, address)
    if (answer.status !== 200) return yield* new AzureLookupFailed({ detail: `Azure answered ${answer.status}` })
    const parsed = Result.flatMap(Result.fromNullishOr(decodeUtf8(answer.body), () => undefined), (body) => Result.mapError(parseStrictJsonText(body), () => undefined))
    return Result.isSuccess(parsed) ? parsed.success : yield* new AzureLookupFailed({ detail: "Azure's answer is not JSON scro can read" })
  })

export const lookUpRole = (credentialId: string, subscription: string, role: string): Effect.Effect<AzureRole, AzureLookupFailed, AzureResolver> =>
  Effect.gen(function* () {
    const answer = yield* lookUp(credentialId, url(`/subscriptions/${subscription}/providers/Microsoft.Authorization/roleDefinitions/${role}`, "2022-04-01"))
    return readRole(answer) ?? (yield* new AzureLookupFailed({ detail: "Azure's answer is no role definition" }))
  })

export const lookUpSubscriptionName = (credentialId: string, subscription: string): Effect.Effect<string, AzureLookupFailed, AzureResolver> =>
  Effect.gen(function* () {
    const answer = yield* lookUp(credentialId, url(`/subscriptions/${subscription}`, "2022-12-01"))
    return text(member(answer, "displayName")) ?? (yield* new AzureLookupFailed({ detail: "Azure's answer names no subscription" }))
  })

export interface GroupContents {
  /** `{type} {name}` of each resource on the first page. */
  readonly resources: ReadonlyArray<string>
  /** Azure has more than the first page. */
  readonly more: boolean
}

/** A resource group's name as the proxy process's fetch allowlist admits it. */
const fetchableGroup = /^[A-Za-z0-9_()-][A-Za-z0-9_.()-]*$/

export const lookUpGroup = (credentialId: string, scope: AzureScope): Effect.Effect<GroupContents, AzureLookupFailed, AzureResolver> =>
  Effect.gen(function* () {
    const { subscription, resourceGroup } = scope
    if (subscription === undefined || resourceGroup === undefined) return yield* new AzureLookupFailed({ detail: "the request names no one resource group" })
    if (!fetchableGroup.test(resourceGroup)) return yield* new AzureLookupFailed({ detail: "its name holds letters scro does not send in a lookup" })
    const answer = yield* lookUp(credentialId, url(`/subscriptions/${subscription}/resourceGroups/${resourceGroup}/resources`, "2021-04-01"))
    const list = member(answer, "value")
    if (!Array.isArray(list)) return yield* new AzureLookupFailed({ detail: "Azure's answer lists no resources" })
    return {
      resources: list.map((r) => `${text(member(r, "type")) ?? "(no type)"} ${text(member(r, "name")) ?? "(no name)"}`),
      more: text(member(answer, "nextLink")) !== undefined,
    }
  })

/** A classification with its roles looked up, by the role's id. */
export interface AzureClassified extends AzureClassification {
  readonly roles: ReadonlyMap<string, AzureRole>
}

/** The gate's classifier: the call read, then each role it assigns looked up. */
export const classifyAzure = (call: AuthorizeRequest): Effect.Effect<AzureClassified, Unclassified, AzureResolver> =>
  Effect.gen(function* () {
    const read = classifyAzureCall(call)
    if (Result.isFailure(read)) return yield* Effect.fail(read.failure)
    const classification = read.success
    const roles = new Map<string, AzureRole>()
    if (classification.pendingRoles.length === 0) return { ...classification, roles }
    const [credentialId] = call.credential_ids
    if (credentialId === undefined || call.credential_ids.length !== 1) {
      return yield* Effect.fail(unclassified("several-credentials", "scro cannot tell which of its credentials to look the role up with\nSend the placeholder of one credential."))
    }
    const actions = [...classification.actions]
    const failed = new Map<string, string>()
    for (const { index, subscription, role } of classification.pendingRoles) {
      const action = actions[index]
      if (action === undefined) continue
      if (!roles.has(role) && !failed.has(role)) {
        const looked = yield* Effect.result(lookUpRole(credentialId, subscription, role))
        if (Result.isSuccess(looked)) roles.set(role, looked.success)
        else failed.set(role, looked.failure.detail)
      }
      const known = roles.get(role)
      if (known === undefined) {
        actions[index] = {
          ...action,
          unresolved: ["role"],
          refusal: `scro could not look up role ${role}: ${failed.get(role) ?? "no answer"}\nCheck that the role exists in the subscription, then send the request again.`,
        }
      } else if (known.canAssign) actions[index] = asAdministrator(action, known.name)
    }
    return { ...classification, actions, roles }
  })
