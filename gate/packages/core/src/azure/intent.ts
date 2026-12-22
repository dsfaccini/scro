/**
 * The Azure gate's intent: intent version 3 over the Azure actions and
 * targets, plus
 *
 * - `request.userAgent` and `request.command`: the client's `user-agent` and
 *   the `az` command it says it runs, hints the agent sets;
 * - each action's RBAC operation, resource and the kinds it leaves `unknown`;
 * - `facts`: what the request holds that the person needs to judge it, the
 *   lookups, the findings, and the loophole warnings that apply.
 *
 * No secret's value reaches the intent: the approval names the body's other
 * members instead (`../unshown.ts`). A script a `code.run` action runs is
 * shown, up to a bound.
 */
import { Effect, Result, Schema } from "effect"
import { type AuthorizeRequest, authorizeRequestBody } from "../authorize-request"
import type { GatheredIntent, RetryRequest } from "../gate-module"
import { isJsonObject, type JsonObject, parseStrictJson } from "../github/classify/json"
import { canonicalJson } from "../intent"
import { actionLabel, AgentText, IntentFact, IntentRequestV3, intentVersion, parseIntentWith, revealInvisible } from "../intent-schema"
import { Mode } from "../mode"
import { boundText, loopholeText } from "../render-model"
import { truncatedFact, truncatedKey, type Unshown, unshownFact, unshownLimit, unshownOfBody } from "../unshown"
import { azureActions } from "./actions"
import { type AzureAction, type AzureFinding, azureTargetKinds } from "./classify"
import { type AzureClassified, type AzureResolver, classifyAzure, lookUpGroup, lookUpSubscriptionName } from "./lookup"
import { AzureActionNameSchema, AzureCredential, type AzureDecision, type AzurePolicy } from "./policy"
import { azureResourceText, type AzureSignedAction, azureSignedAction } from "./recheck"
import { member } from "./values"

const target = Schema.optionalKey(Schema.NonEmptyString)

export const AzureTargetsSchema = Schema.Struct({ subscription: target, resourceGroup: target, vault: target, role: target, principal: target })

export const AzureIntentAction = Schema.Struct({
  action: AzureActionNameSchema,
  /** Set on `write.other`. */
  operation: target,
  mode: Mode,
  /** The operation as Azure's roles name it. */
  rbacOperation: Schema.NonEmptyString,
  targets: AzureTargetsSchema,
  resource: Schema.String,
  /** The action reaches every resource under `resource`. */
  resourceSet: Schema.optionalKey(Schema.Literal(true)),
  /** The kinds the request names but scro cannot read. */
  unknown: Schema.Array(Schema.Literals(azureTargetKinds)),
})
export type AzureIntentAction = typeof AzureIntentAction.Type

export const AzureIntentRequest = Schema.Struct({
  ...IntentRequestV3.fields,
  /** The client's `user-agent`: the agent sets it, so it is a hint only. */
  userAgent: Schema.optionalKey(Schema.String),
  /** The command `az` says it runs: a hint only. */
  command: Schema.optionalKey(Schema.String),
})
export type AzureIntentRequest = typeof AzureIntentRequest.Type

export const AzureIntent = Schema.Struct({
  version: Schema.Literal(intentVersion),
  agentId: Schema.NonEmptyString,
  instanceId: Schema.optionalKey(Schema.NonEmptyString),
  credential: AzureCredential,
  request: AzureIntentRequest,
  actions: Schema.Array(AzureIntentAction),
  facts: Schema.Array(IntentFact),
  agentText: Schema.Array(AgentText),
})
export type AzureIntent = typeof AzureIntent.Type

export const parseAzureIntent = parseIntentWith(AzureIntent)

const maxHint = 1024
/** The most characters of one detail an approval shows, a script's included. */
export const maxDetailText = 4096

const perCallHeaders: ReadonlySet<string> = new Set(["user-agent", "x-ms-client-request-id", "commandname", "parametersetname"])

/** The Azure `retryRequest`: the headers `az` fills afresh on each call left out; the body by its `body_sha256`. */
export const azureRetryRequest = (call: Pick<AuthorizeRequest, "headers">): RetryRequest => ({
  headers: Object.fromEntries(Object.entries(call.headers).filter(([name]) => !perCallHeaders.has(name.toLowerCase()))),
  body: undefined,
})

export const azureFindingText = (finding: AzureFinding): { readonly label: string; readonly text: string } => {
  switch (finding.kind) {
    case "any-address":
      return { label: "Open to any address", text: "a rule lets in traffic from any address on the internet" }
    case "data-holder":
      return { label: "Holds data", text: "the resource holds data, which the delete can lose for good" }
    case "first-boot":
      return { label: "Runs at first boot", text: "it sets data or an extension that machines run, which this page does not show" }
    case "confidential-policy":
      return { label: "Confidential container policy", text: "it sets the policy that decides what may run in a confidential container" }
    case "complete-mode":
      return { label: "Complete mode", text: "the deployment deletes every resource in the resource group that the template leaves out" }
    case "stack-deletes":
      return { label: "Stack deletes", text: "the stack deletes what it managed before and no longer names" }
    case "template-reads-keys":
      return { label: "Template reads keys", text: `the template calls ${finding.calls.join(", ")}, so the deployment can hand out keys that work without scro` }
  }
}

/** The body's members the approval leaves unseen, those of `properties` by their own names while they fit. */
const unshownOfAzure = (call: AuthorizeRequest, shown: ReadonlyArray<string>): Unshown => {
  const top = unshownOfBody(call, shown)
  if (typeof top === "string" || !top.some((name) => name.toLowerCase() === "properties")) return top
  const body = parseStrictJson(authorizeRequestBody(call))
  const properties = Result.isSuccess(body) ? member(body.success, "properties") : undefined
  if (properties === undefined || !isJsonObject(properties)) return top
  const rest = top.filter((name) => name.toLowerCase() !== "properties")
  const lowShown = shown.map((name) => name.toLowerCase())
  const unseen = (object: JsonObject, prefix: string): ReadonlyArray<string> =>
    Object.entries(object).flatMap(([name, value]) => {
      const path = `${prefix}.${name}`
      const low = path.toLowerCase()
      if (lowShown.includes(low)) return []
      return isJsonObject(value) && lowShown.some((s) => s.startsWith(`${low}.`)) ? unseen(value, path) : [path]
    })
  const inner = [...unseen(properties, "properties")].sort()
  return rest.length + inner.length <= unshownLimit ? [...rest, ...inner] : top
}

const roleFacts = (classified: AzureClassified): ReadonlyArray<IntentFact> => [
  ...[...classified.roles].map(([id, role]): IntentFact => ({ key: `azure:role:${id}`, label: role.custom ? "Role name, a custom role" : "Role name", value: role.name, code: false })),
  ...(classified.actions.some((a) => a.targets.principal !== undefined)
    ? [{ key: "azure:principal-note", label: "About the principal", value: "scro knows it by its object id only. Check the id before you approve.", code: false } satisfies IntentFact]
    : []),
]

/** The facts an Azure approval signs that need no lookup of their own. */
export const azureFacts = (call: AuthorizeRequest, classified: AzureClassified): ReadonlyArray<IntentFact> => [
  ...unshownFact(unshownOfAzure(call, classified.shown)),
  ...truncatedFact(
    classified.details.filter((d) => d.value.length > maxDetailText).map((d) => d.key.replace(/^azure:/, "").replaceAll(":", ".")),
    maxDetailText,
  ),
  ...roleFacts(classified),
  ...classified.details.map(({ key, label, value, code }) => ({ key, label, value: boundText(value, maxDetailText), code })),
  ...classified.findings.map((finding, i): IntentFact => {
    const { label, text } = azureFindingText(finding)
    return { key: `finding:${i}:${finding.kind}`, label: `Finding: ${label}`, value: text, code: false }
  }),
  ...[...new Set(classified.actions.map((a) => a.action))].flatMap((action): ReadonlyArray<IntentFact> => {
    const { loophole } = azureActions[action]
    return loophole === undefined ? [] : [{ key: `loophole:${action}`, label: `Loophole warning: ${action}`, value: loopholeText(loophole), code: false }]
  }),
]

const refused = (message: string): GatheredIntent => ({ facts: [], agentText: [], unreviewable: [message] })

export const gatherAzureIntent = (call: AuthorizeRequest, _decision: AzureDecision, _policy: AzurePolicy): Effect.Effect<GatheredIntent, never, AzureResolver> =>
  Effect.gen(function* () {
    const read = yield* Effect.result(classifyAzure(call))
    if (Result.isFailure(read)) return refused(`scro: could not classify the request again: ${read.failure.message}`)
    const classified = read.success
    const [credentialId = ""] = call.credential_ids
    const names: Array<IntentFact> = []
    for (const id of new Set(classified.actions.flatMap((a) => a.targets.subscription ?? []))) {
      const name = yield* Effect.result(lookUpSubscriptionName(credentialId, id))
      names.push({
        key: `azure:subscription:${id}`,
        label: "Subscription name",
        value: Result.isSuccess(name) ? name.success : `not looked up: ${name.failure.detail}`,
        code: false,
      })
    }
    const contents: Array<IntentFact> = []
    for (const scope of classified.emptiedGroups) {
      const place = scope.resourceGroup ?? "a scope that is no one resource group"
      const group = yield* Effect.result(lookUpGroup(credentialId, scope))
      if (Result.isFailure(group)) {
        return refused(
          classified.actions.some((a) => a.action === "template.deploy")
            ? `scro: denied a Complete mode deployment to ${place}: it deletes what the template leaves out, and scro could not list what the group holds: ${group.failure.detail}\nDeploy in Incremental mode, or send the request again later.`
            : `scro: denied a delete of everything in ${place}: scro could not list what it holds, so the person cannot judge it: ${group.failure.detail}\nDelete its resources one by one, or send the request again later.`,
        )
      }
      const { resources, more } = group.success
      contents.push({
        key: `azure:group-count:${place}`,
        label: `Resources in ${place}`,
        value: `${resources.length}${more ? " or more" : ""}`,
        code: false,
      })
      if (resources.join("\n").length > maxDetailText) contents.push(...truncatedFact([`group-contents.${place}`], maxDetailText))
      if (resources.length > 0) {
        contents.push({ key: `azure:group-contents:${place}`, label: more ? `The first in ${place}` : `In ${place} now`, value: boundText(resources.join("\n"), maxDetailText), code: true })
      }
    }
    // One row names every field that is cut, the group's list among them.
    const facts = [...names, ...contents, ...azureFacts(call, classified)]
    const cut = facts.filter((f) => f.key === truncatedKey)
    const [first] = cut
    const merged = first === undefined ? facts : [...facts.filter((f) => f.key !== truncatedKey), { ...first, value: cut.map((f) => f.value).join(", ") }]
    return { facts: merged, agentText: [], unreviewable: [] }
  })

export const buildAzureIntent = (input: {
  readonly call: AuthorizeRequest
  readonly url: string
  readonly decision: AzureDecision
  readonly gathered: GatheredIntent
  readonly credential: AzureCredential
  readonly bodyHmac: string
}): AzureIntent => {
  const { call, decision, gathered } = input
  const userAgent = call.headers["user-agent"]
  const command = call.headers["commandname"]
  return {
    version: intentVersion,
    agentId: call.agent_id,
    ...(call.instance_id === undefined ? {} : { instanceId: call.instance_id }),
    credential: input.credential,
    request: {
      method: call.method.toUpperCase(),
      url: input.url,
      sentUrl: call.url,
      bodyHmac: input.bodyHmac,
      bodyTruncated: call.body_truncated,
      ...(userAgent === undefined ? {} : { userAgent: boundText(userAgent, maxHint) }),
      ...(command === undefined ? {} : { command: boundText(command, maxHint) }),
    },
    actions: decision.actions.map(({ action, mode }) => ({
      action: action.action,
      ...(action.operation === undefined ? {} : { operation: action.operation }),
      mode,
      rbacOperation: action.rbacOperation,
      targets: action.targets,
      resource: action.resource,
      ...(action.resourceSet === true ? { resourceSet: true } : {}),
      unknown: action.unknown,
    })),
    facts: gathered.facts,
    agentText: gathered.agentText,
  }
}

// ---------------------------------------------------------------- reading an intent back

/** An intent's action as the policy and grants read it, rebuilt from the signed bytes. */
export const azureIntentAction = ({ mode: _mode, ...action }: AzureIntentAction): AzureAction => ({ ...action, unresolved: [] })

/** The actions as the person signed them: what the re-check and the standing deny compare. */
export const azureIntentSignedActions = (intent: AzureIntent): ReadonlyArray<AzureSignedAction> => intent.actions.map(azureSignedAction)

export const azureIntentSubject = (intent: AzureIntent): string =>
  Result.getOrElse(
    canonicalJson({ agentId: intent.agentId, actions: azureIntentSignedActions(intent).map((a) => ({ action: actionLabel(a), targets: a.targets })) }),
    () => "",
  )

/** Where an action lands, in a few words: `microsoft.storage/storageaccounts/logs in web-dev`. */
export const azureWhere = ({ targets, resource, resourceSet }: Pick<AzureAction, "targets" | "resource" | "resourceSet">): string => {
  const place =
    targets.vault !== undefined
      ? `vault ${targets.vault}`
      : targets.resourceGroup !== undefined
        ? `resource group ${targets.resourceGroup}`
        : targets.subscription !== undefined
          ? `subscription ${targets.subscription}`
          : undefined
  const what = resource === "" ? (resourceSet === true ? "everything" : undefined) : azureResourceText(resource, resourceSet === true)
  return revealInvisible([what, place].filter((part) => part !== undefined).join(" in "))
}

/** An action and where it acts: `secret.read on secrets/db in vault web-dev`. */
export const azureActionWhere = (action: Pick<AzureAction, "action" | "operation" | "targets" | "resource" | "resourceSet">): string => {
  const where = azureWhere(action)
  return where === "" ? actionLabel(action) : `${actionLabel(action)} on ${where}`
}

export const azureIntentSummary = (intent: AzureIntent): string => {
  const asked = intent.actions.filter((a) => a.mode === "ask")
  const [first, ...rest] = asked.length > 0 ? asked : intent.actions
  if (first === undefined) return `${intent.request.method} ${intent.request.url}`
  return rest.length === 0 ? azureActionWhere(first) : `${azureActionWhere(first)} (+${rest.length} more)`
}

export const azureIntentMatchesCredential = (intent: AzureIntent, credential: AzureCredential): boolean => intent.credential.id === credential.id
